import json
from pathlib import Path
import subprocess
import sys
import tempfile

from controller_cases import LOOPBACK, request
from direct_node_cases import EXTRA_IP
from hysteria_v1_cases import PASSWORD as HYSTERIA_PASSWORD, serve_hysteria_v1
from quic_socket_cases import VIEW_FIELDS
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from wireguard_cases import IPV4, PRIVATE, PUBLIC, b64, capture_datagrams, wait_for_wireguard, wireguard_echo
from xhttp_h3_socket_cases import carrier_options


def exercise_datagram_socket_options(binary, hysteria_v1, wireguard_fixture):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve())]
    command.extend(str(Path(executable).resolve()) for executable in (binary, hysteria_v1, wireguard_fixture))
    completed = subprocess.run(command, capture_output=True, text=True, timeout=150)
    if completed.returncode:
        raise RuntimeError(f'Datagram socket options cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def observe_node(binary, running_process, node, probe, environment=None):
    results = {}
    options = {'routing-mark': 866, 'interface-name': 'lo', 'mptcp': True, 'tfo': True}
    with stream_origin() as ready:
        for mode, settings in (
            ('default', {}), ('options', options), ('chained', options | {'dialer-proxy': 'DIRECT'}),
        ):
            proxy, api = available_ports(2)
            config = {
                'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}',
                'routing-mark': 766, 'proxies': [node | settings],
                'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Relay'],
            }
            with running_process(binary, json.dumps(config), proxy, environment=environment) as (_, process):
                wait_for_controller(api)
                wait_for_stream(proxy, ready)
                fields = request(api, '/proxies/Relay')['body']
                results[f'{mode}-view'] = {field: fields.get(field) for field in VIEW_FIELDS}
                results[f'{mode}-forwarded'] = probe(proxy)
                results[f'{mode}-carrier'] = carrier_options(process, proxy)
    return results


def observe(binary, hysteria_v1, wireguard_fixture, running_process):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{EXTRA_IP}/32', 'dev', 'lo'], check=True)
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        wireguard_echo(wireguard_fixture) as (port, echo), capture_datagrams(port, EXTRA_IP) as (relayed, _),
    ):
        node = {
            'name': 'Relay', 'type': 'wireguard', 'server': EXTRA_IP, 'port': relayed,
            'private-key': b64(PRIVATE), 'public-key': b64(PUBLIC), 'ip': '10.88.0.2', 'udp': True,
        }

        def tunnel(proxy):
            wait_for_wireguard(proxy, echo)
            return stream_probe(proxy, IPV4, echo, b'wireguard-socket')

        for key, value in observe_node(binary, running_process, node, tunnel).items():
            results[f'wireguard-{key}'] = value

        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, 'hysteria-v1',
            'subjectAltName=DNS:hysteria-v1.test\nextendedKeyUsage=serverAuth\n',
        )
        upstream, = available_ports(1)
        with (
            serve_hysteria_v1(hysteria_v1, directory, upstream, certificate, key),
            capture_datagrams(upstream, EXTRA_IP) as (relayed, _),
        ):
            node = {
                'name': 'Relay', 'type': 'hysteria', 'server': EXTRA_IP, 'port': relayed,
                'sni': 'hysteria-v1.test', 'up': 30, 'down': 30, 'auth-str': HYSTERIA_PASSWORD,
            }
            trust = {'SSL_CERT_FILE': str(authority[0])}
            for key, value in observe_node(
                binary, running_process, node, lambda proxy: stream_probe(proxy, LOOPBACK, origin, b'hysteria-v1'),
                environment=trust,
            ).items():
                results[f'hysteria-v1-{key}'] = value
    return {f'datagram-socket-options-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    binary, hysteria_v1, wireguard_fixture = map(Path, sys.argv[1:])
    print(json.dumps(observe(binary, hysteria_v1, wireguard_fixture, run.running_process)))
