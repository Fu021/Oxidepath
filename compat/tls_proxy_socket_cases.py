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
from vless_xhttp_cases import SERVER_ENV
from vmess_cases import UUID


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
        for kind in ('trojan', 'anytls', 'vmess', 'vless'):
            upstream, wrapped, xhttp, server_ready = available_ports(4)
            if kind in ('vmess', 'vless'):
                users = [{'username': 'fixture', 'uuid': UUID}]
                credentials = {'uuid': UUID, 'tls': True, 'servername': 'socket-opts.invalid'}
                if kind == 'vmess':
                    credentials |= {'alterId': 0, 'cipher': 'aes-128-gcm'}
            else:
                users = [{'username': 'fixture', 'password': auth}] if kind == 'trojan' else {'fixture': auth}
                credentials = {'password': auth, 'sni': 'socket-opts.invalid'}
            listener = {
                'name': 'backend', 'type': kind, 'listen': EXTRA_IP, 'port': upstream, 'users': users,
                'certificate': certificate.read_text(), 'private-key': key.read_text(),
            }
            server = {'mixed-port': server_ready, 'listeners': [listener], 'rules': ['MATCH,DIRECT']}
            options = {'mptcp': True, 'tfo': True, 'interface-name': 'lo', 'routing-mark': 826}
            cases = [('native', options), ('chained', options | {'dialer-proxy': 'DIRECT'})]
            if kind != 'anytls':
                server['listeners'].append(listener | {
                    'name': 'http', 'port': wrapped, 'ws-path': '/ws', 'grpc-service-name': 'Tunnel',
                })
                cases.extend([
                    ('ws', options | {'alpn': ['http/1.1'], 'network': 'ws', 'ws-opts': {'path': '/ws'}}),
                    ('grpc', options | {'alpn': ['h2'], 'network': 'grpc', 'grpc-opts': {'grpc-service-name': 'Tunnel'}}),
                ])
            if kind == 'vless':
                path = '/xhttp/socket-options'
                server['listeners'].append(listener | {
                    'name': 'xhttp', 'port': xhttp, 'xhttp-config': {'mode': 'auto', 'path': path},
                })
                cases.extend([
                    (mode, options | {'alpn': [alpn], 'network': 'xhttp',
                                      'xhttp-opts': {'mode': 'stream-one', 'path': path}})
                    for mode, alpn in (('xhttp-h1', 'http/1.1'), ('xhttp-h2', 'h2'))
                ])
            with running_process(reference, json.dumps(server), server_ready, environment=SERVER_ENV):
                wait_for_stream(server_ready, ready)
                for mode, flags in cases:
                    proxy, api = available_ports(2)
                    port = {'ws': wrapped, 'grpc': wrapped, 'xhttp-h1': xhttp, 'xhttp-h2': xhttp}.get(mode, upstream)
                    config = {
                        'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}', 'routing-mark': 743,
                        'proxies': [{
                            'name': 'Relay', 'type': kind, 'server': EXTRA_IP, 'port': port,
                            'udp': True,
                        } | credentials | flags],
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
