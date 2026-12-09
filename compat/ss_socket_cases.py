from contextlib import closing
import json
from pathlib import Path
import socket
import subprocess
import sys

from controller_cases import LOOPBACK, request
from direct_node_cases import EXTRA_IP, PROXY_FIELDS, inspect_socket, tcp_options
from inbound_tcp_options_cases import process_sockets
from reload_cases import available_ports, wait_for_controller
from shadowsocks2022_cases import password
from shadowsocks_cases import PASSWORD, stream_origin, wait_for_stream
from udp_cases import round_trip, udp_socket


def exercise_ss_socket_options(binary, reference):
    command = [
        'unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()),
        str(Path(binary).resolve()), str(Path(reference).resolve()),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if completed.returncode:
        raise RuntimeError(f'Shadowsocks socket options cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def datagram_port(process, mixed):
    with closing(process_sockets(process)) as sockets:
        ports = [sock.getsockname()[1] for sock in sockets if sock.type == socket.SOCK_DGRAM]
    outbound = {port for port in ports if port not in (mixed, 0)}
    assert len(outbound) == 1, ports
    return outbound.pop()


def observe(binary, reference, running_process, check_config, socks_address):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{EXTRA_IP}/32', 'dev', 'lo'], check=True)
    Path('/proc/sys/net/mptcp/enabled').write_text('1')
    Path('/proc/sys/net/ipv4/tcp_fastopen').write_text('3')
    results = {}
    with stream_origin() as origin, stream_origin() as ready, udp_socket() as echo:
        for cipher, secret in (('aes-128-gcm', PASSWORD), ('2022-blake3-aes-128-gcm', password(16, 1))):
            upstream, server_ready = available_ports(2)
            server = {
                'mixed-port': server_ready,
                'listeners': [{'name': 'backend', 'type': 'shadowsocks', 'listen': EXTRA_IP, 'port': upstream,
                               'cipher': cipher, 'password': secret, 'udp': True}],
                'rules': ['MATCH,DIRECT'],
            }
            with running_process(reference, json.dumps(server), server_ready):
                wait_for_stream(server_ready, ready)
                for mode, extra in (
                    ('native-udp', {}), ('uot', {'udp-over-tcp': True, 'udp-over-tcp-version': 2}),
                    ('chained', {'dialer-proxy': 'DIRECT'}),
                ):
                    proxy, api = available_ports(2)
                    node = {
                        'name': 'Relay', 'type': 'ss', 'server': EXTRA_IP, 'port': upstream,
                        'cipher': cipher, 'password': secret, 'udp': True,
                        'mptcp': True, 'tfo': True, 'interface-name': 'lo', 'routing-mark': 814,
                    } | extra
                    config = {
                        'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}', 'routing-mark': 716,
                        'proxies': [node], 'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
                    }
                    serialized = json.dumps(config)
                    prefix = f'{cipher}-{mode}'
                    results[f'{prefix}-config'] = check_config(binary, serialized)
                    with running_process(binary, serialized, proxy) as (_, process):
                        wait_for_controller(api)
                        wait_for_stream(proxy, ready)
                        fields = request(api, '/proxies/Relay')['body']
                        results[f'{prefix}-view'] = {field: fields.get(field) for field in PROXY_FIELDS}
                        results[f'{prefix}-tcp'] = tcp_options(
                            proxy, process, LOOPBACK, origin, peer=(EXTRA_IP, upstream),
                        )
                        address = socks_address(*echo.getsockname())
                        with udp_socket() as sender:
                            round_trip(sender, proxy, echo, address, address)
                            if mode == 'uot':
                                observed = inspect_socket(process, remote=(EXTRA_IP, upstream))
                            else:
                                observed = inspect_socket(process, local=datagram_port(process, proxy))
                        results[f'{prefix}-udp'] = observed
    return {f'ss-socket-options-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    print(json.dumps(observe(Path(sys.argv[1]), Path(sys.argv[2]), run.running_process, run.check_config, run.socks_address)))
