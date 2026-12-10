import json
from pathlib import Path
import subprocess
import sys
import tempfile

from controller_cases import LOOPBACK, request
from direct_node_cases import EXTRA_IP, established_tunnel
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tuic_cases import PASSWORD, UUID
from udp_cases import round_trip, udp_socket
from xhttp_h3_socket_cases import carrier_options


VIEW_FIELDS = ('type', 'udp', 'interface', 'routing-mark', 'mptcp', 'tfo', 'dialer-proxy')


def exercise_quic_socket_options(binary, reference):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve())]
    command.extend(str(Path(executable).resolve()) for executable in (binary, reference))
    completed = subprocess.run(command, capture_output=True, text=True, timeout=150)
    if completed.returncode:
        raise RuntimeError(f'QUIC socket options cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def nodes(hysteria2, tuic):
    return {
        'hysteria2': {
            'name': 'Relay', 'type': 'hysteria2', 'server': EXTRA_IP, 'port': hysteria2,
            'password': PASSWORD, 'sni': 'quic.test',
        },
        'tuic': {
            'name': 'Relay', 'type': 'tuic', 'server': 'quic.test', 'ip': EXTRA_IP, 'port': tuic,
            'uuid': UUID, 'password': PASSWORD,
        },
    }


def observe(binary, reference, running_process, socks_address):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{EXTRA_IP}/32', 'dev', 'lo'], check=True)
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin() as ready, udp_socket() as echo,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, 'quic-server',
            'subjectAltName=DNS:quic.test\nextendedKeyUsage=serverAuth\n',
        )
        tls = {'certificate': certificate.read_text(), 'private-key': key.read_text()}
        hysteria2, tuic, server_ready = available_ports(3, udp=True)
        server = {
            'mixed-port': server_ready, 'rules': ['MATCH,DIRECT'],
            'listeners': [
                {'name': 'Hysteria2In', 'type': 'hysteria2', 'listen': EXTRA_IP, 'port': hysteria2,
                 'users': {'fixture': PASSWORD}} | tls,
                {'name': 'TuicIn', 'type': 'tuic', 'listen': EXTRA_IP, 'port': tuic,
                 'users': {UUID: PASSWORD}} | tls,
            ],
        }
        trust = {'SSL_CERT_FILE': str(authority[0])}
        with running_process(reference, json.dumps(server), server_ready):
            wait_for_stream(server_ready, ready)
            options = {'routing-mark': 865, 'interface-name': 'lo', 'mptcp': True, 'tfo': True}
            for protocol, node in nodes(hysteria2, tuic).items():
                for mode, settings in (
                    ('default', {}), ('options', options), ('chained', options | {'dialer-proxy': 'DIRECT'}),
                ):
                    proxy, api = available_ports(2)
                    config = {
                        'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}',
                        'routing-mark': 765, 'proxies': [node | settings],
                        'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
                    }
                    label = f'{protocol}-{mode}'
                    with running_process(binary, json.dumps(config), proxy, environment=trust) as (_, process):
                        wait_for_controller(api)
                        wait_for_stream(proxy, ready)
                        fields = request(api, '/proxies/Relay')['body']
                        results[f'{label}-view'] = {field: fields.get(field) for field in VIEW_FIELDS}
                        with established_tunnel(proxy, LOOPBACK, origin):
                            results[f'{label}-tcp-carrier'] = carrier_options(process, proxy)
                        with udp_socket() as sender:
                            address = socks_address(*echo.getsockname())
                            round_trip(sender, proxy, echo, address, address)
                            results[f'{label}-udp-carrier'] = carrier_options(process, proxy)
    return {f'quic-socket-options-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    binary, reference = map(Path, sys.argv[1:])
    print(json.dumps(observe(binary, reference, run.running_process, run.socks_address)))
