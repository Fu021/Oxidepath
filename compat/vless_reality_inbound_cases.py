import json
import socket
import ssl

from controller_cases import LOOPBACK, TIMEOUT
from reality_cases import COVER_NAME, PREFACE, SHORT_ID, TARGET, cover_site, keypair
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from trojan_transport_cases import rejected
from udp_cases import round_trip, udp_socket
from vless_vision_cases import FLOW, SERVER_NAME, asymmetric_round_trip, inner_tls_round_trip, tls_origin, AsymmetricOrigin
from vmess_cases import UUID


def transparent_cover(port, authority, name):
    context = ssl.create_default_context(cafile=str(authority))
    context.set_alpn_protocols(['h2', 'http/1.1'])
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as conn:
        with context.wrap_socket(conn, server_hostname=name) as tls:
            tls.sendall(PREFACE)
            return tls.version(), tls.selected_alpn_protocol()


def exercise_vless_reality_inbound(binary, reference, running_service, check_config, socks_address):
    results = {}
    private, public = keypair()
    _, foreign = keypair()
    with (
        cover_site() as (cover, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as echo,
    ):
        upstream, proxy = available_ports(2)
        trust = {'SSL_CERT_FILE': str(authority)}
        reality = {
            'dest': f'{LOOPBACK}:{cover.server_address[1]}', 'private-key': private,
            'short-id': [SHORT_ID, ''], 'server-names': [COVER_NAME],
        }
        listener = {
            'name': 'Reality', 'type': 'vless', 'listen': LOOPBACK, 'port': upstream,
            'users': [{'uuid': UUID, 'username': 'Test'}], 'reality-config': reality,
        }
        for label, fields in (
            ('private', {}), ('invalid-key', {'private-key': 'not-a-key'}),
            ('invalid-id', {'short-id': ['z']}),
        ):
            selected = listener | {'reality-config': reality | fields}
            results[f'vless-reality-inbound-config-{label}'] = check_config(binary, json.dumps({'listeners': [selected]}))
        base = {
            'name': 'Relay', 'type': 'vless', 'server': LOOPBACK, 'port': upstream,
            'uuid': UUID, 'tls': True, 'servername': COVER_NAME, 'udp': True,
            'client-fingerprint': 'chrome', 'reality-opts': {'public-key': public, 'short-id': SHORT_ID},
        }
        for label, server_options, client_options in (
            ('tcp', {}, {}),
            ('vision', {'users': [{'uuid': UUID, 'flow': FLOW}]}, {'flow': FLOW}),
            ('grpc', {'grpc-service-name': 'RealityTun'},
             {'network': 'grpc', 'grpc-opts': {'grpc-service-name': 'RealityTun'}}),
            ('xhttp', {'xhttp-config': {'mode': 'stream-one', 'path': '/reality-tun/'}},
             {'network': 'xhttp', 'xhttp-opts': {'mode': 'stream-one', 'path': '/reality-tun/'}}),
        ):
            server = {
                'listeners': [listener | server_options], 'hosts': {TARGET: LOOPBACK},
                'rules': [f'DST-PORT,{cover.server_address[1]},DIRECT', 'IN-NAME,Reality,DIRECT', 'MATCH,REJECT'],
            }
            with running_service(binary, json.dumps(server), upstream):
                if label == 'tcp':
                    for name in (COVER_NAME, SERVER_NAME):
                        result = transparent_cover(upstream, authority, name)
                        results[f'vless-reality-inbound-fallback-{name}'] = [
                            *result, cover.requests.get(timeout=TIMEOUT),
                        ]
                variants = [('standard', {})]
                if label == 'tcp':
                    variants.extend((
                        ('hybrid', {'reality-opts': base['reality-opts'] | {'support-x25519mlkem768': True}}),
                        ('firefox', {'client-fingerprint': 'firefox'}),
                        ('empty-short-id', {'reality-opts': base['reality-opts'] | {'short-id': ''}}),
                        ('wrong-key', {'reality-opts': base['reality-opts'] | {'public-key': foreign}}),
                        ('wrong-short-id', {'reality-opts': base['reality-opts'] | {'short-id': 'aa'}}),
                        ('wrong-sni', {'servername': SERVER_NAME}),
                    ))
                for variant, overrides in variants:
                    client = {
                        'mixed-port': proxy, 'proxies': [base | client_options | overrides],
                        'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
                    }
                    with running_service(reference, json.dumps(client), proxy, environment=trust), udp_socket() as sender:
                        wait_for_stream(proxy, ready)
                        prefix = f'vless-reality-inbound-{label}-{variant}'
                        if variant.startswith('wrong'):
                            results[f'{prefix}-rejected'] = rejected(proxy, TARGET, origin)
                            continue
                        results[f'{prefix}-tcp'] = stream_probe(proxy, TARGET, origin, b'authenticated')
                        address = socks_address(*echo.getsockname())
                        try:
                            results[f'{prefix}-udp'] = bool(round_trip(sender, proxy, echo, address, address, b'reality-inbound'))
                        except (TimeoutError, ConnectionError, AssertionError) as error:
                            error.add_note(f'{prefix} TCP={results[f"{prefix}-tcp"]}')
                            raise
                        if label == 'vision':
                            with tls_origin(certificate, key) as inner, tls_origin(certificate, key, AsymmetricOrigin) as asymmetric:
                                results[f'{prefix}-inner'] = inner_tls_round_trip(proxy, inner, authority, ssl.TLSVersion.TLSv1_3)
                                results[f'{prefix}-asymmetric'] = asymmetric_round_trip(proxy, asymmetric, authority)
        clock = listener | {'reality-config': reality | {'max-time-difference': -1}}
        config = {
            'listeners': [clock], 'rules': ['MATCH,DIRECT'],
            'hosts': {TARGET: LOOPBACK},
        }
        client = {
            'mixed-port': proxy, 'proxies': [base],
            'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
        }
        with (
            running_service(binary, json.dumps(config), upstream),
            running_service(reference, json.dumps(client), proxy, environment=trust),
        ):
            wait_for_stream(proxy, ready)
            results['vless-reality-inbound-time-window-rejected'] = rejected(proxy, TARGET, origin)
        for label, overrides in (
            ('rule-rejects-cover', {}),
            ('proxy-overrides-rule', {'proxy': 'DIRECT'}),
        ):
            selected = listener | {'reality-config': reality | overrides}
            config = {'listeners': [selected], 'rules': ['MATCH,REJECT']}
            with running_service(binary, json.dumps(config), upstream):
                try:
                    reply = transparent_cover(upstream, authority, COVER_NAME)
                except (ConnectionError, ssl.SSLError):
                    results[f'vless-reality-inbound-{label}'] = None
                else:
                    results[f'vless-reality-inbound-{label}'] = [
                        *reply, cover.requests.get(timeout=TIMEOUT),
                    ]
    return results
