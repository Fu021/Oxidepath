from contextlib import closing
import json
from pathlib import Path
import socket
import subprocess
import sys

from controller_cases import LOOPBACK, request
from direct_node_cases import EXTRA_IP, describe_socket, established_tunnel
from inbound_tcp_options_cases import process_sockets
from reality_cases import COVER_NAME, cover_site
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from udp_cases import round_trip, udp_socket
from vless_xhttp_cases import PATH, SERVER_ENV, TARGET
from vless_xhttp_h3_cases import forwarder
from vmess_cases import UUID


def exercise_xhttp_h3_socket_options(binary, reference, fixture):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve())]
    command.extend(str(Path(executable).resolve()) for executable in (binary, reference, fixture))
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if completed.returncode:
        raise RuntimeError(f'XHTTP HTTP/3 socket options cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def carrier_options(process, mixed):
    unique = set()
    with closing(process_sockets(process)) as sockets:
        for sock in sockets:
            if sock.type == socket.SOCK_DGRAM and sock.getsockname()[1] not in (mixed, 0):
                unique.add(tuple(describe_socket(sock).items()))
    assert unique, 'no outbound QUIC sockets'
    return [dict(options) for options in sorted(unique)]


def observe(binary, reference, fixture, running_process, socks_address):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{EXTRA_IP}/32', 'dev', 'lo'], check=True)
    results = {}
    with (
        cover_site() as (_, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket() as echo,
    ):
        upstream, upstream_ready = available_ports(2)
        listener = {
            'name': 'Backend', 'type': 'vless', 'listen': LOOPBACK, 'port': upstream,
            'users': [{'uuid': UUID}], 'allow-insecure': True,
            'xhttp-config': {'mode': 'auto', 'path': PATH, 'host': COVER_NAME},
        }
        server = {'mixed-port': upstream_ready, 'listeners': [listener],
                  'hosts': {TARGET: LOOPBACK}, 'rules': ['MATCH,DIRECT']}
        with (
            running_process(reference, json.dumps(server), upstream_ready, environment=SERVER_ENV),
            forwarder(fixture, upstream, certificate, key, host=EXTRA_IP) as quic_port,
        ):
            wait_for_stream(upstream_ready, ready)
            node = {
                'name': 'Relay', 'type': 'vless', 'server': EXTRA_IP, 'port': quic_port,
                'uuid': UUID, 'network': 'xhttp', 'udp': True, 'alpn': ['h3'],
                'tls': True, 'servername': COVER_NAME,
                'xhttp-opts': {'mode': 'auto', 'path': PATH, 'host': COVER_NAME},
            }
            options = {'routing-mark': 863, 'interface-name': 'lo', 'mptcp': True, 'tfo': True}
            for mode, settings in (
                ('default', {}), ('marked', options), ('chained', options | {'dialer-proxy': 'DIRECT'}),
            ):
                proxy, api = available_ports(2)
                config = {
                    'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}',
                    'routing-mark': 763, 'proxies': [node | settings],
                    'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
                }
                trust = {'SSL_CERT_FILE': str(authority)}
                with running_process(binary, json.dumps(config), proxy, environment=trust) as (_, process):
                    wait_for_controller(api)
                    wait_for_stream(proxy, ready)
                    fields = request(api, '/proxies/Relay')['body']
                    results[f'{mode}-view'] = {field: fields[field] for field in (
                        'mptcp', 'tfo', 'interface', 'routing-mark', 'dialer-proxy',
                    )}
                    with established_tunnel(proxy, TARGET, origin):
                        results[f'{mode}-tcp-carrier'] = carrier_options(process, proxy)
                        with udp_socket() as sender:
                            address = socks_address(*echo.getsockname())
                            round_trip(sender, proxy, echo, address, address)
                            results[f'{mode}-udp-carrier'] = carrier_options(process, proxy)
    return {f'xhttp-h3-socket-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    binary, reference, fixture = map(Path, sys.argv[1:])
    print(json.dumps(observe(binary, reference, fixture, run.running_process, run.socks_address)))
