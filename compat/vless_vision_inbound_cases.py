import json
from pathlib import Path
import select
import socket
from socketserver import BaseRequestHandler
import ssl
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_cases import UUID
from vless_vision_cases import FLOW, SERVER_NAME, AsymmetricOrigin, asymmetric_round_trip, forwards, inner_tls_round_trip, tls_origin


STANDARD_UUID = 'cdd61010-755a-49fc-a686-660407cd3238'


class TlsTap(BaseRequestHandler):
    def handle(self):
        with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
            sent, received = bytearray(), bytearray()
            self.server.requests.put((sent, received))
            peers = {self.request: (upstream, sent), upstream: (self.request, received)}
            while peers:
                readable, _, _ = select.select(peers, [], [], TIMEOUT)
                if not readable:
                    return
                for source in readable:
                    destination, captured = peers[source]
                    try:
                        packet = source.recv(65536)
                        if packet:
                            captured.extend(packet)
                            destination.sendall(packet)
                        else:
                            peers.pop(source)
                            destination.shutdown(socket.SHUT_WR)
                    except OSError:
                        return


def direct_record(inner, outer):
    offset = 0
    while len(inner) >= offset + 5:
        length = int.from_bytes(inner[offset + 3:offset + 5], "big")
        if length >= 4096 and inner[offset] == 23 and len(inner) >= offset + 69:
            if inner[offset + 5:offset + 69] in outer:
                return True
        offset += 5 + length
    return False


def exercise_vless_vision_inbound(binary, reference, running_service, check_config, socks_address):
    results = {}
    with (
        TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin() as origin,
        stream_origin() as without_flow, stream_origin() as standard, stream_origin() as forced,
        udp_socket(timeout=TIMEOUT) as echo, udp_socket(timeout=TIMEOUT) as other_udp,
    ):
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, 'vless-vision-inbound',
            f'subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n',
        )
        trust = {'SSL_CERT_FILE': str(ca[0])}
        upstream, proxy = available_ports(2)
        listener = {
            'type': 'vless', 'name': 'Vision', 'listen': LOOPBACK, 'port': upstream,
            'certificate': cert.read_text(), 'private-key': key.read_text(),
            'users': [
                {'uuid': UUID, 'username': 'Vision User', 'flow': FLOW},
                {'uuid': STANDARD_UUID, 'username': 'Standard User'},
            ],
        }
        for label, user_flow in (('vision', FLOW), ('suffix', f'{FLOW}-udp443'), ('unknown', 'unsupported-flow')):
            selected = listener | {'users': [{'uuid': UUID, 'flow': user_flow}]}
            results[f'vless-vision-inbound-config-{label}'] = check_config(binary, json.dumps({'listeners': [selected]}))
        base = {
            'type': 'vless', 'server': LOOPBACK, 'port': upstream, 'uuid': UUID,
            'flow': FLOW, 'tls': True, 'servername': SERVER_NAME, 'udp': True,
        }
        client = {
            'mixed-port': proxy, 'proxies': [
                base | {'name': 'Relay'},
                base | {'name': 'NoFlow', 'flow': ''},
                base | {'name': 'Standard', 'flow': '', 'uuid': STANDARD_UUID},
                base | {'name': 'UnexpectedFlow', 'uuid': STANDARD_UUID},
            ],
            'rules': [
                f'DST-PORT,{ready},DIRECT', f'DST-PORT,{without_flow},NoFlow', f'DST-PORT,{standard},Standard',
                f'DST-PORT,{forced},UnexpectedFlow', 'MATCH,Relay',
            ],
        }
        domain = 'vision-inbound-origin.invalid'
        with (
            tls_origin(cert, key) as inner, tls_origin(cert, key, AsymmetricOrigin) as asymmetric,
            running_service(binary, json.dumps({'listeners': [listener], 'hosts': {domain: LOOPBACK}, 'rules': ['MATCH,DIRECT']}), upstream),
            running_service(reference, json.dumps(client), proxy, environment=trust),
            udp_socket(timeout=TIMEOUT) as sender,
        ):
            wait_for_stream(proxy, ready)
            prefix = 'vless-vision-inbound'
            results[f'{prefix}-plain-target'] = stream_probe(proxy, domain, origin, b'Vision TCP inbound')
            results[f'{prefix}-missing-flow'] = forwards(proxy, LOOPBACK, without_flow)
            results[f'{prefix}-standard-user'] = forwards(proxy, LOOPBACK, standard)
            results[f'{prefix}-unexpected-flow'] = forwards(proxy, LOOPBACK, forced)
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                results[f'{prefix}-inner-{version.name}'] = inner_tls_round_trip(proxy, inner, ca[0], version)
            results[f'{prefix}-inner-asymmetric'] = asymmetric_round_trip(proxy, asymmetric, ca[0])
            first = socks_address(*echo.getsockname())
            second = socks_address(*other_udp.getsockname())
            peer = round_trip(sender, proxy, echo, first, first, b'vision inbound UDP')
            results[f'{prefix}-udp'] = round_trip(sender, proxy, echo, first, first, b'same association') == peer
            results[f'{prefix}-udp-second-target'] = round_trip(sender, proxy, other_udp, second, second, b'second target') == peer
        with (
            tls_origin(cert, key) as inner,
            forward_relay(TlsTap) as outer_wire,
            forward_relay(TlsTap) as inner_wire,
            running_service(binary, json.dumps({'listeners': [listener], 'rules': ['MATCH,DIRECT']}), upstream),
        ):
            outer_wire.upstream = upstream
            inner_wire.upstream = inner
            config = client | {'proxies': [base | {'name': 'Relay', 'port': outer_wire.server_address[1]}],
                               'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay']}
            with running_service(reference, json.dumps(config), proxy, environment=trust):
                wait_for_stream(proxy, ready)
                protocol = inner_tls_round_trip(proxy, inner_wire.server_address[1], ca[0], ssl.TLSVersion.TLSv1_3)
                assert protocol == 'TLSv1.3'
                outgoing, incoming = outer_wire.requests.get(timeout=TIMEOUT)
                upload, download = inner_wire.requests.get(timeout=TIMEOUT)
                results['vless-vision-inbound-direct-upload'] = direct_record(upload, outgoing)
                results['vless-vision-inbound-direct-download'] = direct_record(download, incoming)
    return results
