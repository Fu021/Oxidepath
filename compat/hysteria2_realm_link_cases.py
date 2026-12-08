import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from urllib.parse import quote, urlencode

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_realm_cases import stun_server
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_hysteria2_realm_links(binary, reference, running_service, socks_address):
    token, password = 'realm@share:signal', 'share@transport:password'
    results = {}
    with (
        TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready,
        stun_server() as first, stun_server() as second,
        udp_socket(timeout=TIMEOUT) as echo,
    ):
        directory = Path(temporary)
        ca = certificate_authority(directory)
        realm_cert, realm_key = issue_certificate(
            directory, ca, 'realm-share',
            'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n',
        )
        cert, key = issue_certificate(
            directory, ca, 'realm-share-data',
            'subjectAltName=DNS:realm-share.test\nextendedKeyUsage=serverAuth\n',
        )
        trust = {'SSL_CERT_FILE': str(ca[0])}
        signaling, backend, backend_ready, proxy, controller = available_ports(5)
        stun = [f'{LOOPBACK}:{server.server_address[1]}' for server in (first, second)]
        signal = {'listeners': [{
            'name': 'Signaling', 'type': 'hysteria2-realm', 'listen': LOOPBACK, 'port': signaling,
            'token': token, 'certificate': realm_cert.read_text(), 'private-key': realm_key.read_text(),
        }]}
        realm_id = 'demo_shared'
        backend_config = {'mixed-port': backend_ready, 'listeners': [{
            'name': 'Backend', 'type': 'hysteria2', 'listen': LOOPBACK, 'port': backend,
            'certificate': cert.read_text(), 'private-key': key.read_text(), 'users': {'fixture': password},
            'realm-opts': {
                'enable': True, 'server-url': f'https://{LOOPBACK}:{signaling}',
                'token': token, 'realm-id': realm_id, 'stun-servers': stun,
            },
        }], 'rules': ['MATCH,DIRECT']}
        with (
            running_service(reference, json.dumps(signal), signaling),
            running_service(reference, json.dumps(backend_config), backend_ready, environment=trust) as live,
        ):
            log = live / 'proxy.log'
            deadline = time.monotonic() + TIMEOUT
            while 're-registered with control' not in log.read_text() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert 're-registered with control' in log.read_text(), log.read_text()
            for label, scheme in (('plain', 'hysteria2+realm'), ('base64', 'hy2+realm')):
                params = urlencode([('auth', password), ('sni', 'realm-share.test'), ('stun', stun[0]), ('stun', stun[1])])
                link = f'{scheme}://{quote(token, safe="")}@{LOOPBACK}:{signaling}/demo%5Fshared?{params}#Realm%20Link\n'
                if label == 'base64':
                    link = base64.b64encode(link.encode()).decode()
                config = {
                    'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{controller}', 'secret': SECRET,
                    'proxy-providers': {'Shares': {'type': 'file', 'path': './shares.txt'}},
                    'proxy-groups': [{'name': 'Select', 'type': 'select', 'use': ['Shares']}],
                    'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Select'],
                }
                prefix = f'hysteria2-realm-link-{label}'
                with running_service(binary, json.dumps(config), proxy, files={'shares.txt': link}, environment=trust):
                    wait_for_stream(proxy, ready)
                    wait_for_controller(controller)
                    provider = request(controller, '/providers/proxies/Shares')['body']
                    results[f'{prefix}-inventory'] = [[item['name'], item['type']] for item in provider['proxies']]
                    results[f'{prefix}-tcp'] = stream_probe(proxy, LOOPBACK, origin, b'realm share TCP')
                    address = socks_address(*echo.getsockname())
                    with udp_socket(timeout=TIMEOUT) as sender:
                        results[f'{prefix}-udp'] = bool(round_trip(sender, proxy, echo, address, address, b'realm share UDP'))
            results['hysteria2-realm-link-repeated-stun'] = all(len(server.peers) >= 3 for server in (first, second))
    return results
