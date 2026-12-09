from contextlib import closing, contextmanager
import errno
import json
from pathlib import Path
import socket
import subprocess
import sys

from controller_cases import LOOPBACK, TIMEOUT, request
from dns_cases import dns_query, dns_upstream
from inbound_tcp_options_cases import process_sockets
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import round_trip, udp_socket


EXTRA_IP = '192.0.2.2'
PROXY_FIELDS = ('type', 'udp', 'interface', 'routing-mark', 'mptcp', 'tfo', 'dialer-proxy')
TCP_FASTOPEN_CONNECT = 30


def exercise_direct_node(binary):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()), str(Path(binary).resolve())]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if completed.returncode:
        raise RuntimeError(f'direct node cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def inspect_socket(process, *, local=None, remote=None):
    with closing(process_sockets(process)) as sockets:
        for sock in sockets:
            if remote is not None:
                try:
                    peer = sock.getpeername()
                except OSError as error:
                    if error.errno != errno.ENOTCONN:
                        raise
                    continue
                if sock.type != socket.SOCK_STREAM or peer[:2] != remote:
                    continue
            if local is not None:
                if sock.type != socket.SOCK_DGRAM or sock.getsockname()[1] != local:
                    continue
            return describe_socket(sock, tcp=remote is not None)
    raise AssertionError(f'no outbound socket for {local=} {remote=}')


def describe_socket(sock, *, tcp=False):
    result = {
        'protocol': sock.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL),
        'mark': sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK),
        'device': sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).rstrip(b'\0').decode(),
    }
    if tcp:
        result['fast-open'] = bool(sock.getsockopt(socket.IPPROTO_TCP, TCP_FASTOPEN_CONNECT))
    return result


@contextmanager
def established_tunnel(proxy, host, port, *, greeting=b''):
    destination = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    with socket.create_connection((LOOPBACK, proxy), timeout=TIMEOUT) as client, client.makefile('rb') as stream:
        client.sendall(f'CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\noptions'.encode())
        assert stream.readline().split()[1:2] == [b'200']
        while stream.readline() not in (b'', b'\r\n'):
            pass
        assert stream.read(len(greeting)) == greeting
        assert stream.read(7) == b'options'
        yield


def tcp_options(proxy, process, host, port, *, peer=None, greeting=b''):
    with established_tunnel(proxy, host, port, greeting=greeting):
        return inspect_socket(process, remote=peer or (host, port))


def configuration(proxy, api, ready, options):
    return {
        'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}', 'ipv6': True,
        'proxies': [{'name': 'Local', 'type': 'direct'} | options],
        'proxy-groups': [{'name': 'Choice', 'type': 'select', 'proxies': ['Local']}],
        'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Choice'],
    }


def observe(binary, running_process, check_config, socks_address):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{EXTRA_IP}/32', 'dev', 'lo'], check=True)
    multipath = Path('/proc/sys/net/mptcp/enabled')
    multipath.write_text('1')
    Path('/proc/sys/net/ipv4/tcp_fastopen').write_text('3')
    results = {}
    with (
        stream_origin() as ready, stream_origin() as origin, stream_origin('::1') as ipv6,
        stream_origin(EXTRA_IP) as extra, udp_socket(EXTRA_IP) as datagrams, dns_upstream() as upstream,
    ):
        for label, options in (
            ('plain', {}), ('tfo', {'tfo': True}), ('mptcp', {'mptcp': True}),
            ('both', {'tfo': True, 'mptcp': True}),
            ('ipv4', {'ip-version': 'ipv4'}), ('ipv6', {'ip-version': 'ipv6'}),
            ('unknown-ip-version', {'ip-version': 'unknown'}),
            ('marked', {'interface-name': 'lo', 'routing-mark': -1, 'udp': False, 'dialer-proxy': 'missing'}),
            ('mptcp-fallback', {'tfo': True, 'mptcp': True}),
        ):
            if label == 'mptcp-fallback':
                multipath.write_text('0')
            proxy, api = available_ports(2)
            config = configuration(proxy, api, ready, options)
            if label == 'marked':
                config['routing-mark'] = 717
            serialized = json.dumps(config)
            results[f'{label}-check'] = check_config(binary, serialized)
            with running_process(binary, serialized, proxy) as (_, process):
                wait_for_controller(api)
                wait_for_stream(proxy, ready)
                fields = request(api, '/proxies/Local')['body']
                results[f'{label}-view'] = {field: fields.get(field) for field in PROXY_FIELDS}
                for family, address, port in (('v4', LOOPBACK, origin), ('v6', '::1', ipv6)):
                    results[f'{label}-{family}'] = stream_probe(proxy, address, port, b'direct')
                if label not in ('ipv4', 'ipv6'):
                    results[f'{label}-socket'] = tcp_options(proxy, process, LOOPBACK, origin)
                if label in ('plain', 'marked', 'ipv6'):
                    address = socks_address(*datagrams.getsockname())
                    with udp_socket() as sender:
                        peer = round_trip(sender, proxy, datagrams, address, address)
                    results[f'{label}-udp'] = inspect_socket(process, local=peer[1])
                if label == 'marked':
                    results['marked-non-loopback'] = tcp_options(proxy, process, EXTRA_IP, extra)
        for network in ('tcp', 'udp'):
            proxy, api, dns = available_ports(3)
            config = configuration(proxy, api, ready, {})
            origin_port = upstream.server_address[1]
            config['dns'] = {
                'enable': True, 'listen': f'{LOOPBACK}:{dns}',
                'nameserver': [f'{network}://{LOOPBACK}:{origin_port}#Local'],
            }
            with running_process(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                observed = dns_query(dns, 'canonical.test.', 'A')
                results[f'dns-{network}-answer'] = [answer[-1] for answer in observed['answers']]
                results[f'dns-{network}-used'] = upstream.queries[(network, 'canonical.test.', 1)] > 0
    return {f'direct-node-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    print(json.dumps(observe(Path(sys.argv[1]), run.running_process, run.check_config, run.socks_address)))
