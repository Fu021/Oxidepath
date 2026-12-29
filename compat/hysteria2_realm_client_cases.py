import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from controller_cases import LOOPBACK, TIMEOUT
from hysteria2_realm_cases import TOKEN, stun_server
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_hysteria2_realm_client(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {'name': 'Relay', 'type': 'hysteria2', 'server': LOOPBACK, 'port': 443, 'password': 'data-plane-password'}
    control = {
        'enable': True, 'server-url': f'http://{LOOPBACK}:12345', 'token': TOKEN,
        'realm-id': 'loopback', 'stun-servers': [f'{LOOPBACK}:12346'],
    }
    for label, options, realm in (
        ('plain', {}, control), ('disabled', {}, {'enable': False}),
        ('no-url', {}, control | {'server-url': ''}), ('invalid-url', {}, control | {'server-url': 'invalid'}),
        ('no-id', {}, control | {'realm-id': ''}), ('no-stun', {}, control | {'stun-servers': []}),
        ('no-port', {'port': 0}, control), ('hopping', {'ports': '443-444'}, control),
    ):
        results[f'hysteria2-realm-client-config-{label}'] = check_config(
            binary, json.dumps({'proxies': [base | options | {'realm-opts': realm}]}),
        )
    with TemporaryDirectory() as temp, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temp)
        ca = certificate_authority(directory)
        backend_cert, backend_key = issue_certificate(
            directory, ca, 'realm-client-backend',
            'subjectAltName=DNS:realm-tunnel.test\nextendedKeyUsage=serverAuth\n',
        )
        signal_cert, signal_key = issue_certificate(
            directory, ca, 'realm-client-signaling',
            'subjectAltName=DNS:realm-signaling.test\nextendedKeyUsage=serverAuth\n',
        )
        trust = {'SSL_CERT_FILE': str(ca[0])}
        for label, mode, data_host in (
            ('http', 'http', LOOPBACK), ('https', 'https', LOOPBACK), ('ipv6', 'http', '::1'),
            ('unresolved-stun', 'http', LOOPBACK),
        ):
            signaling, backend, backend_ready, proxy = available_ports(4)
            signal = {'name': 'Signaling', 'type': 'hysteria2-realm', 'listen': LOOPBACK, 'port': signaling, 'token': TOKEN}
            if mode == 'https':
                signal |= {'certificate': signal_cert.read_text(), 'private-key': signal_key.read_text()}
            with (
                running_service(reference, json.dumps({'listeners': [signal]}), signaling),
                stun_server(data_host, drop_first=label == 'ipv6') as stun,
                udp_socket(timeout=TIMEOUT) as echo, udp_socket(timeout=TIMEOUT) as sender,
            ):
                stun_host = f'[{data_host}]' if ':' in data_host else data_host
                realm = control | {
                    'server-url': f'{mode}://{LOOPBACK}:{signaling}',
                    'stun-servers': [f'{stun_host}:{stun.server_address[1]}'],
                    'sni': 'realm-signaling.test' if mode == 'https' else '',
                }
                backend_config = {'mixed-port': backend_ready, 'ipv6': True, 'listeners': [{
                    'name': 'Backend', 'type': 'hysteria2', 'listen': data_host, 'port': backend,
                    'certificate': backend_cert.read_text(), 'private-key': backend_key.read_text(),
                    'users': {'fixture': 'data-plane-password'}, 'realm-opts': realm,
                }], 'rules': ['MATCH,DIRECT']}
                client_realm = realm
                if label == 'unresolved-stun':
                    # The port is out of range, so resolving the first server fails without a DNS query.
                    client_realm = realm | {'stun-servers': [f'{LOOPBACK}:99999', *realm['stun-servers']]}
                client_config = {'mixed-port': proxy, 'ipv6': True, 'proxies': [base | {
                    'server': 'unresolved-realm-data.invalid', 'port': backend,
                    'sni': 'realm-tunnel.test', 'skip-cert-verify': False, 'realm-opts': client_realm,
                }], 'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay']}
                with (
                    running_service(reference, json.dumps(backend_config), backend_ready, environment=trust) as live,
                    running_service(binary, json.dumps(client_config), proxy, environment=trust),
                ):
                    wait_for_stream(proxy, ready)
                    deadline = time.monotonic() + TIMEOUT
                    log = live / 'proxy.log'
                    while 're-registered with control' not in log.read_text() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert 're-registered with control' in log.read_text(), log.read_text()
                    prefix = f'hysteria2-realm-client-{label}'
                    results[f'{prefix}-tcp'] = stream_probe(proxy, LOOPBACK, origin, b'realm outbound')
                    if label == 'unresolved-stun':
                        continue
                    address = socks_address(*echo.getsockname())
                    results[f'{prefix}-udp'] = bool(round_trip(sender, proxy, echo, address, address, b'realm udp'))
                    results[f'{prefix}-stun'] = len(stun.peers) >= 2
    return results
