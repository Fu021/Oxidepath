import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, request
from direct_node_cases import EXTRA_IP, PROXY_FIELDS, inspect_socket, tcp_options
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_tls_proxy_socket_options(binary, reference):
    command = [
        'unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()),
        str(Path(binary).resolve()), str(Path(reference).resolve()),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if completed.returncode:
        raise RuntimeError(f'TLS proxy socket options cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def observe(binary, reference, running_process, check_config, socks_address):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{EXTRA_IP}/32', 'dev', 'lo'], check=True)
    Path('/proc/sys/net/mptcp/enabled').write_text('1')
    Path('/proc/sys/net/ipv4/tcp_fastopen').write_text('3')
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready, udp_socket() as echo:
        directory = Path(temporary)
        ca = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, ca, 'socket-options',
            'subjectAltName=DNS:socket-opts.invalid\nextendedKeyUsage=serverAuth\n',
        )
        auth = 'fixture-test-password'
        trust = {'SSL_CERT_FILE': str(ca[0])}
        for kind in ('trojan', 'anytls'):
            upstream, wrapped, server_ready = available_ports(3)
            users = [{'username': 'fixture', 'password': auth}] if kind == 'trojan' else {'fixture': auth}
            listener = {
                'name': 'backend', 'type': kind, 'listen': EXTRA_IP, 'port': upstream, 'users': users,
                'certificate': certificate.read_text(), 'private-key': key.read_text(),
            }
            server = {'mixed-port': server_ready, 'listeners': [listener], 'rules': ['MATCH,DIRECT']}
            options = {'mptcp': True, 'tfo': True, 'interface-name': 'lo', 'routing-mark': 826}
            cases = [('native', options), ('chained', options | {'dialer-proxy': 'DIRECT'})]
            if kind == 'trojan':
                server['listeners'].append(listener | {
                    'name': 'http', 'port': wrapped, 'ws-path': '/ws', 'grpc-service-name': 'Tunnel',
                })
                cases.extend([
                    ('ws', options | {'alpn': ['http/1.1'], 'network': 'ws', 'ws-opts': {'path': '/ws'}}),
                    ('grpc', options | {'alpn': ['h2'], 'network': 'grpc', 'grpc-opts': {'grpc-service-name': 'Tunnel'}}),
                ])
            with running_process(reference, json.dumps(server), server_ready):
                wait_for_stream(server_ready, ready)
                for mode, flags in cases:
                    proxy, api = available_ports(2)
                    port = wrapped if mode in ('ws', 'grpc') else upstream
                    config = {
                        'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}', 'routing-mark': 743,
                        'proxies': [{
                            'name': 'Relay', 'type': kind, 'server': EXTRA_IP, 'port': port,
                            'sni': 'socket-opts.invalid', 'password': auth, 'udp': True,
                        } | flags],
                        'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
                    }
                    serialized = json.dumps(config)
                    prefix = f'{kind}-{mode}'
                    results[f'{prefix}-config'] = check_config(binary, serialized)
                    with running_process(binary, serialized, proxy, environment=trust) as (_, process):
                        wait_for_controller(api)
                        wait_for_stream(proxy, ready)
                        fields = request(api, '/proxies/Relay')['body']
                        results[f'{prefix}-view'] = {field: fields.get(field) for field in PROXY_FIELDS}
                        try:
                            results[f'{prefix}-tcp'] = tcp_options(
                                proxy, process, LOOPBACK, origin, peer=(EXTRA_IP, port),
                            )
                            address = socks_address(*echo.getsockname())
                            with udp_socket() as sender:
                                round_trip(sender, proxy, echo, address, address)
                                results[f'{prefix}-udp'] = inspect_socket(process, remote=(EXTRA_IP, port))
                        except Exception as error:
                            error.add_note(prefix)
                            raise
    return {f'tls-proxy-socket-options-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    print(json.dumps(observe(Path(sys.argv[1]), Path(sys.argv[2]), run.running_process, run.check_config, run.socks_address)))
