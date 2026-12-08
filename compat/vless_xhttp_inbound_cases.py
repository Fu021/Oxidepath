import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_cases import UUID


HOST = 'xhttp-inbound.test'
PATH = '/named/xhttp/'


def http_response(port, method, path, headers, data=None):
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
    try:
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        response.read()
        return {
            'status': response.status,
            'cache': response.getheader('Cache-Control'),
            'buffering': response.getheader('X-Accel-Buffering'),
            'cors-origin': response.getheader('Access-Control-Allow-Origin'),
            'cors-method': response.getheader('Access-Control-Allow-Methods'),
            'cors-headers': response.getheader('Access-Control-Allow-Headers'),
            'padding': len(response.getheader('X-Padding', '')),
        }
    finally:
        connection.close()


def exercise_vless_xhttp_inbound(binary, reference, running_service, check_config, socks_address):
    results = {}
    with (
        TemporaryDirectory() as temp, stream_origin() as ready, stream_origin() as origin,
        udp_socket(timeout=TIMEOUT) as echo,
    ):
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, 'vless-xhttp-inbound',
            f'subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n',
        )
        trust = {'SSL_CERT_FILE': str(ca[0])}
        upstream, proxy = available_ports(2)
        options = {'mode': 'stream-one', 'path': PATH, 'host': HOST, 'x-padding-bytes': '32'}
        listener = {
            'name': 'XHttp', 'type': 'vless', 'listen': LOOPBACK, 'port': upstream,
            'allow-insecure': True, 'xhttp-config': options, 'users': [{'uuid': UUID}],
        }
        for label, overrides in (
            ('stream-one', {}), ('auto', {'mode': 'auto'}), ('unknown-mode', {'mode': 'invalid'}),
            ('bad-padding', {'x-padding-bytes': 'invalid'}),
        ):
            config = {'listeners': [listener | {'xhttp-config': options | overrides}]}
            results[f'vless-xhttp-inbound-config-{label}'] = check_config(binary, json.dumps(config))
        base = {
            'name': 'Relay', 'type': 'vless', 'server': LOOPBACK, 'port': upstream,
            'uuid': UUID, 'network': 'xhttp', 'udp': True, 'servername': HOST, 'xhttp-opts': options,
        }
        for label, secure in (('clear', False), ('tls', True)):
            tls = {'certificate': cert.read_text(), 'private-key': key.read_text()} if secure else {}
            server = {'listeners': [listener | tls], 'rules': ['MATCH,DIRECT']}
            with running_service(binary, json.dumps(server), upstream):
                if not secure:
                    headers = {'Host': HOST, 'Referer': f'http://{HOST}{PATH}?x_padding=' + 'X' * 32}
                    for name, method, path, fields in (
                        ('bad-host', 'POST', PATH, headers | {'Host': 'wrong.invalid'}),
                        ('bad-path', 'POST', '/wrong/', headers),
                        ('bad-padding', 'POST', PATH, headers | {'Referer': 'bad'}),
                        ('get-without-session', 'GET', PATH, headers),
                        ('stream-post', 'POST', PATH, headers | {'Host': f'{HOST.upper()}:234'}),
                        ('stream-patch', 'PATCH', PATH, headers),
                        ('options', 'OPTIONS', PATH, {
                            'Host': HOST, 'Origin': 'https://other.invalid',
                            'Access-Control-Request-Method': 'PATCH', 'Access-Control-Request-Headers': 'X-Test',
                        }),
                    ):
                        payload = b'bad VLESS payload' if method in ('POST', 'PATCH') else None
                        results[f'vless-xhttp-inbound-http-{name}'] = http_response(upstream, method, path, fields, payload)
                for http in ('h2', 'http/1.1'):
                    client = {
                        'mixed-port': proxy, 'proxies': [base | {'tls': secure, 'alpn': [http]}],
                        'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
                    }
                    with running_service(reference, json.dumps(client), proxy, environment=trust), udp_socket(timeout=TIMEOUT) as sender:
                        wait_for_stream(proxy, ready)
                        prefix = f'vless-xhttp-inbound-{label}-{http}'
                        results[f'{prefix}-tcp'] = stream_probe(proxy, LOOPBACK, origin, b'stream one payload' * 1024)
                        address = socks_address(*echo.getsockname())
                        results[f'{prefix}-udp'] = bool(round_trip(sender, proxy, echo, address, address, b'udp over stream one'))
    return results
