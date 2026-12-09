import json
import socket
import struct

from controller_cases import LOOPBACK, request
from dns_cases import decode_dns_reply, dns_upstream, wire_name
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from udp_cases import udp_socket


NAME = 'canonical.test.'
PAYLOAD = struct.pack('!6H', 243, 0x0100, 1, 0, 0, 0) + wire_name(NAME) + struct.pack('!HH', 1, 1)
TARGET_PORT = 1053
PROXY_FIELDS = ('type', 'udp', 'tfo', 'mptcp', 'interface', 'routing-mark', 'dialer-proxy')


def summarize(payload):
    answer = decode_dns_reply(payload, NAME, 'A', 243)
    return {'flags': answer['flags'], 'addresses': [record[-1] for record in answer['answers']]}


def probe_tcp(proxy, host, open_local, socks_request):
    with open_local(proxy) as client, client.makefile('rb') as stream:
        handshake = socks_request(client, stream, 1, host, TARGET_PORT)
        try:
            client.sendall(struct.pack('!H', len(PAYLOAD)) + PAYLOAD)
            size = stream.read(2)
        except (BrokenPipeError, ConnectionResetError):
            size = b''
        response = summarize(stream.read(struct.unpack('!H', size)[0])) if size else None
        return {'reply': handshake['header'], 'dns': response}


def probe_udp(proxy, host, socks_address):
    with udp_socket(timeout=.55) as sender:
        sender.sendto(b'\x00\x00\x00' + socks_address(host, TARGET_PORT) + PAYLOAD, (LOOPBACK, proxy))
        try:
            response, source = sender.recvfrom(65535)
        except TimeoutError:
            return None
        assert source == (LOOPBACK, proxy)
        assert response[:4] == b'\x00\x00\x00\x01'
        origin = socket.inet_ntoa(response[4:8])
        assert struct.unpack('!H', response[8:10])[0] == TARGET_PORT
        return {'origin': origin, 'dns': summarize(response[10:])}


def exercise_local_nodes(binary, running_process, check_config, open_local, socks_request, socks_address):
    results = {}
    with stream_origin() as ready, dns_upstream() as upstream:
        for label, kind, dns_enabled in (('dns', 'dns', True), ('dns-disabled', 'dns', False), ('reject', 'reject', True)):
            proxy, api = available_ports(2)
            node = {
                'name': 'Local', 'type': kind, 'tfo': True, 'mptcp': True,
                'interface-name': 'unknown', 'routing-mark': 991, 'udp': False, 'drop': True,
            }
            config = {
                'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}', 'proxies': [node],
                'dns': {'enable': dns_enabled, 'nameserver': [f'{LOOPBACK}:{upstream.server_address[1]}']},
                'proxy-groups': [{'name': 'Choice', 'type': 'select', 'proxies': ['Local']}],
                'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Choice'],
            }
            serialized = json.dumps(config)
            results[f'{label}-config'] = check_config(binary, serialized)
            with running_process(binary, serialized, proxy):
                wait_for_controller(api)
                wait_for_stream(proxy, ready)
                fields = request(api, '/proxies/Local')['body']
                results[f'{label}-view'] = {field: fields.get(field) for field in PROXY_FIELDS}
                for target, host in (('ip', '127.0.0.3'), ('host', 'unresolved-origin.invalid')):
                    results[f'{label}-{target}-tcp'] = probe_tcp(proxy, host, open_local, socks_request)
                    results[f'{label}-{target}-udp'] = probe_udp(proxy, host, socks_address)
    return {f'local-node-{key}': value for key, value in results.items()}
