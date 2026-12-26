import json
from pathlib import Path
import signal
from tempfile import TemporaryDirectory
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT
from controller_restart_cases import restart
from hysteria2_realm_cases import TOKEN, register, stun_server
from reload_cases import available_ports, update, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_hysteria2_realm_inbound(binary, reference, running_process, check_config, socks_address):
    results = {}
    with (
        TemporaryDirectory() as temporary, stream_origin() as ready,
        stream_origin() as realm_origin, stream_origin() as direct_origin,
        udp_socket(timeout=TIMEOUT) as echo,
    ):
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, 'realm-inbound',
            'subjectAltName=DNS:realm-inbound.test\nextendedKeyUsage=serverAuth\n',
        )
        trust = {'SSL_CERT_FILE': str(ca[0])}
        base = {
            'name': 'Hysteria', 'type': 'hysteria2', 'listen': LOOPBACK,
            'certificate': cert.read_text(), 'private-key': key.read_text(),
            'users': {'fixture': 'data-plane-password'},
        }
        for name, realm in (
            ('disabled', {'enable': False}), ('missing-url', {'enable': True, 'realm-id': 'backend'}),
            ('missing-id', {'enable': True, 'server-url': 'http://127.0.0.1:12345'}),
        ):
            config = {'listeners': [base | {'port': 14011, 'realm-opts': realm}]}
            results[f'hysteria2-realm-inbound-config-{name}'] = check_config(binary, json.dumps(config))
        for label, backend_host, obfuscation in (
            ('plain', LOOPBACK, {}),
            ('salamander', LOOPBACK, {'obfs': 'salamander', 'obfs-password': 'realm-obfuscation'}),
            ('ipv6', '::1', {}),
            ('reload', LOOPBACK, {}),
            ('interrupt', LOOPBACK, {}),
            ('restart', LOOPBACK, {}),
        ):
            with stun_server(backend_host, drop_first=label == 'ipv6') as stun:
                signaling, backend, backend_ready, proxy, controller = available_ports(5, dualstack=label == 'ipv6')
                stun_host = f'[{backend_host}]' if ':' in backend_host else backend_host
                realm = {
                    'enable': True, 'server-url': f'http://{LOOPBACK}:{signaling}',
                    'token': TOKEN, 'realm-id': 'backend',
                    'stun-servers': [f'{stun_host}:{stun.server_address[1]}'],
                }
                signaling_config = {'listeners': [{
                    'name': 'Signaling', 'type': 'hysteria2-realm', 'listen': LOOPBACK,
                    'port': signaling, 'token': TOKEN,
                }]}
                server = {
                    'mixed-port': backend_ready, 'ipv6': True,
                    'listeners': [base | {'port': backend, 'listen': backend_host, 'realm-opts': realm} | obfuscation],
                    'rules': ['MATCH,DIRECT'],
                }
                if label in ('reload', 'restart'):
                    server |= {'external-controller': f'{LOOPBACK}:{controller}', 'secret': SECRET}
                settings = {
                    'type': 'hysteria2', 'server': backend_host, 'port': backend,
                    'sni': 'realm-inbound.test', 'password': 'data-plane-password',
                } | obfuscation
                client = {
                    'mixed-port': proxy, 'ipv6': True, 'proxies': [
                        settings | {'name': 'Relay', 'realm-opts': realm}, settings | {'name': 'DirectHysteria'},
                    ],
                    'rules': [f'DST-PORT,{ready},DIRECT', f'DST-PORT,{direct_origin},DirectHysteria', 'MATCH,Relay'],
                }
                prefix = f'hysteria2-realm-inbound-{label}'
                with running_process(reference, json.dumps(signaling_config), signaling):
                    with (
                        running_process(binary, json.dumps(server), backend_ready, environment=trust) as (state, process),
                        running_process(reference, json.dumps(client), proxy, environment=trust),
                        udp_socket(timeout=TIMEOUT) as sender,
                    ):
                        wait_for_stream(proxy, ready)
                        deadline = time.monotonic() + TIMEOUT
                        while not stun.peers and time.monotonic() < deadline:
                            time.sleep(0.02)
                        assert stun.peers, 'Realm inbound STUN did not start'
                        results[f'{prefix}-ordinary-quic'] = stream_probe(proxy, LOOPBACK, direct_origin, b'direct QUIC')
                        deadline = time.monotonic() + TIMEOUT
                        while time.monotonic() < deadline:
                            try:
                                if stream_probe(proxy, LOOPBACK, realm_origin, b'via Realm', timeout=0.8):
                                    break
                            except (ConnectionError, TimeoutError):
                                pass
                            time.sleep(0.1)
                        else:
                            raise AssertionError(f'Realm inbound did not relay TCP in {label} mode')
                        results[f'{prefix}-realm-tcp'] = True
                        address = socks_address(*echo.getsockname())
                        results[f'{prefix}-realm-udp'] = bool(round_trip(sender, proxy, echo, address, address, b'inbound UDP'))
                        results[f'{prefix}-listener-source-port'] = any(peer[1] == backend for peer in stun.peers)
                        if label == 'reload':
                            wait_for_controller(controller)
                            results[f'{prefix}-controller'] = update(
                                controller, payload=json.dumps(server | {'listeners': []}),
                            )['status']
                            results[f'{prefix}-registration-after-removal'] = register(signaling, 'backend')[0]
                        elif label == 'interrupt':
                            process.send_signal(signal.SIGINT)
                            results[f'{prefix}-exit'] = process.wait(timeout=TIMEOUT)
                        elif label == 'restart':
                            # The replacement has no Realm listener. Wait for its new port
                            # to answer before checking the old registration.
                            replacement, = available_ports(1)
                            (state / 'config.yaml').write_text(json.dumps({
                                'mixed-port': replacement, 'rules': ['MATCH,DIRECT'],
                            }), encoding='utf-8')
                            results[f'{prefix}-controller'] = restart(controller, '/restart')[0]
                            wait_for_stream(replacement, ready)
                    if label != 'reload':
                        results[f'{prefix}-registration-after-exit'] = register(signaling, 'backend')[0]
    return results
