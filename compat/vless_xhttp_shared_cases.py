import json
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_cases import UUID
from vless_xhttp_inbound_cases import HOST, PATH, http_response


def exercise_vless_xhttp_shared(binary, reference, running_service, socks_address):
    operations = {
        'grpc': {'network': 'grpc', 'grpc-opts': {'grpc-service-name': '/transport/tun'}},
        'ws': {'network': 'ws', 'ws-opts': {'path': '/transport/ws?ed=8'}},
        'upgrade': {'network': 'ws', 'ws-opts': {
            'path': '/transport/ws?upgrade=1', 'v2ray-http-upgrade': True,
            'v2ray-http-upgrade-fast-open': True,
        }},
        'xhttp': {'network': 'xhttp', 'xhttp-opts': {
            'mode': 'stream-one', 'host': HOST, 'path': PATH, 'x-padding-bytes': '32',
        }},
    }
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin() as origin, udp_socket() as echo:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, 'vless-xhttp-shared',
            f'subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n',
        )
        trust = {'SSL_CERT_FILE': str(authority[0])}
        port, proxy = available_ports(2)
        listener = {
            'name': 'Shared', 'type': 'vless', 'listen': LOOPBACK, 'port': port,
            'users': [{'uuid': UUID}], 'ws-path': '/transport/ws',
            'grpc-service-name': '/transport/tun', 'xhttp-config': operations['xhttp']['xhttp-opts'],
        }
        domains = {f'{name}.shared.invalid': LOOPBACK for name in operations}
        base = {'type': 'vless', 'server': LOOPBACK, 'port': port, 'uuid': UUID, 'udp': True}
        for transport in ('clear', 'tls'):
            secure = transport == 'tls'
            security = (
                {'certificate': certificate.read_text(), 'private-key': key.read_text()}
                if secure else {'allow-insecure': True}
            )
            server = {'listeners': [listener | security], 'hosts': domains, 'rules': ['IN-NAME,Shared,DIRECT']}
            config = {
                'mixed-port': proxy,
                'proxies': [
                    base | {'name': name, 'tls': secure, 'servername': HOST} | options
                    for name, options in operations.items()
                ],
                'rules': [
                    *(f'DOMAIN,{name}.shared.invalid,{name}' for name in operations),
                    f'DST-PORT,{ready},DIRECT', 'MATCH,grpc',
                ],
            }
            with (
                running_service(binary, json.dumps(server), port),
                running_service(reference, json.dumps(config), proxy, environment=trust),
                udp_socket() as sender,
            ):
                wait_for_stream(proxy, ready)
                prefix = f'vless-xhttp-shared-{transport}'
                for name in operations:
                    results[f'{prefix}-{name}-tcp'] = stream_probe(
                        proxy, f'{name}.shared.invalid', origin, name.encode() * 10000,
                    )
                address = socks_address(*echo.getsockname())
                results[f'{prefix}-grpc-udp'] = bool(round_trip(
                    sender, proxy, echo, address, address, b'udp over gRPC fallback',
                ))
                if not secure:
                    results[f'{prefix}-missing'] = http_response(port, 'GET', '/missing', {'Host': HOST})['status']
        shared = listener | {
            'allow-insecure': True,
            'xhttp-config': operations['xhttp']['xhttp-opts'] | {'path': '/transport/'},
        }
        with running_service(binary, json.dumps({'listeners': [shared]}), port):
            for name, method, path, headers, payload in (
                ('grpc', 'POST', '/transport/tun', {'Content-Type': 'application/grpc'}, b''),
                ('websocket', 'GET', '/transport/ws', {'Upgrade': 'websocket'}, None),
            ):
                reply = http_response(port, method, path, {'Host': HOST} | headers, payload)
                results[f'vless-xhttp-shared-overlap-{name}'] = reply['status']
    return results
