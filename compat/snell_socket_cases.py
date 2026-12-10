import json
from pathlib import Path
import subprocess
import sys

from controller_cases import LOOPBACK, request
from direct_node_cases import EXTRA_IP, PROXY_FIELDS, inspect_socket, tcp_options
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from snell_cases import PSK
from udp_cases import round_trip, udp_socket


def exercise_snell_socket_options(binary, reference):
    command = [
        'unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()),
        str(Path(binary).resolve()), str(Path(reference).resolve()),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if completed.returncode:
        raise RuntimeError(f'Snell socket options cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def observe(binary, reference, running_process, check_config, socks_address):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{EXTRA_IP}/32', 'dev', 'lo'], check=True)
    Path('/proc/sys/net/mptcp/enabled').write_text('1')
    Path('/proc/sys/net/ipv4/tcp_fastopen').write_text('3')
    results = {}
    with stream_origin() as origin, stream_origin() as ready, udp_socket() as echo:
        upstream, upstream_ready = available_ports(2)
        server = {
            'mixed-port': upstream_ready, 'rules': ['MATCH,DIRECT'],
            'listeners': [{'name': 'Backend', 'type': 'snell', 'listen': EXTRA_IP, 'port': upstream,
                           'version': 3, 'psk': PSK, 'udp': True}],
        }
        with running_process(reference, json.dumps(server), upstream_ready):
            wait_for_stream(upstream_ready, ready)
            options = {'routing-mark': 867, 'interface-name': 'lo', 'mptcp': True, 'tfo': True}
            for label, dialing in (
                ('default', {}), ('options', options), ('chained', options | {'dialer-proxy': 'DIRECT'}),
            ):
                proxy, api = available_ports(2)
                node = {'name': 'Relay', 'type': 'snell', 'server': EXTRA_IP, 'port': upstream,
                        'version': 3, 'psk': PSK, 'udp': True} | dialing
                config = {
                    'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}',
                    'routing-mark': 767, 'proxies': [node],
                    'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
                }
                serialized = json.dumps(config)
                results[f'{label}-config'] = check_config(binary, serialized)
                with running_process(binary, serialized, proxy) as (_, process):
                    wait_for_controller(api)
                    wait_for_stream(proxy, ready)
                    fields = request(api, '/proxies/Relay')['body']
                    results[f'{label}-view'] = {field: fields.get(field) for field in PROXY_FIELDS}
                    results[f'{label}-tcp'] = tcp_options(proxy, process, LOOPBACK, origin, peer=(EXTRA_IP, upstream))
                    with udp_socket() as sender:
                        address = socks_address(*echo.getsockname())
                        round_trip(sender, proxy, echo, address, address)
                        results[f'{label}-udp'] = inspect_socket(process, remote=(EXTRA_IP, upstream))
    return {f'snell-socket-options-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    print(json.dumps(observe(Path(sys.argv[1]), Path(sys.argv[2]), run.running_process, run.check_config, run.socks_address)))
