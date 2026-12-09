import base64
import json
import struct
import subprocess

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo, tag
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket
from wireguard_cases import IPV4, IPV6, b64, capture_datagrams, echo_udp, wait_for_wireguard

KEY = bytes(range(1, 33))
UP = b'amnezia-v3-udp'


def read_type(packet, offset, key):
    if len(packet) < offset + 4:
        return None
    header = packet[offset:offset + 4]
    if key:
        nonce = bytes(4) + packet[:12]
        header = subprocess.run(
            ['openssl', 'enc', '-chacha20', '-K', key.hex(), '-iv', nonce.hex()],
            input=header, stdout=subprocess.PIPE, check=True,
        ).stdout
    return struct.unpack('<I', header)[0]


def v3_wire(trace, options, label):
    key = base64.b64decode(options.get('header-protection-key', ''))
    padding = [options.get(f's{kind}', 0) for kind in (1, 2, 3, 4)]
    types = [tag(options.get(f'h{kind}', kind)) for kind in (1, 2, 3, 4)]
    sent = [packet for direction, packet in trace if direction == 'out']
    received = [packet for direction, packet in trace if direction == 'in']
    sizes = (148, 92, 64, 32)
    by_kind = {}
    for name, packets, kind in (('initiation', sent, 0), ('response', received, 1),
                                ('data-sent', sent, 3), ('data-received', received, 3)):
        minimum = sizes[kind] + padding[kind]
        by_kind[name] = [
            packet for packet in packets if len(packet) >= minimum and read_type(packet, padding[kind], key) in types[kind]
        ]
    shape = {name: bool(packets) for name, packets in by_kind.items()}
    if key:
        shape['protected'] = all(
            read_type(packet, padding[kind], None) not in types[kind]
            for name, kind in (('initiation', 0), ('response', 1), ('data-sent', 3), ('data-received', 3))
            for packet in by_kind[name]
        )
    if label == 'protected':
        shape['response-max-header'] = any(
            read_type(packet, padding[1], key) == types[1].stop - 1
            for packet in by_kind['response']
        )
    if label == 'trailers':
        shape['handshake-window'] = all(
            len(packet) < 500 for name in ('initiation', 'response') for packet in by_kind[name]
        )
    if label == 'content-padding':
        shape['udp-content-padding'] = any(
            len(packet) == padding[3] + 32 + 20 + 8 + len(UP) + 17 for packet in by_kind['data-sent']
        )
    if options.get('i3'):
        index = next((i for i, frame in enumerate(sent) if frame in by_kind['initiation']), None)
        shape['ipacket'] = index == 3 and sent[0].startswith(b'\xc3\x45\0') and (
            len(sent[0]) == 10 and sent[0][3:7].isalpha() and sent[0][7:].isdigit()
        )
        shape['junk'] = index == 3 and all(len(packet) == 38 for packet in sent[1:3])
    return shape


def exercise_amnezia_wireguard_v3(binary, fixture, running_service, check_config, socks_address):
    result = {}
    headers = {'h1': '31000000-31000001', 'h2': 32000000, 'h3': 33000000, 'h4': 34000000}
    padded = {'s1': 13, 's2': 21, 's3': 17, 's4': 16}
    with stream_origin() as ready:
        for label, overrides in (
            ('invalid-key', {'header-protection-key': '*'}),
            ('short-key', {'header-protection-key': 'AQ=='}),
            ('old-template', {'j1': '<b 0xaf>'}),
            ('random-trailers', {'random-trailers': True, 'disable-cookies': True}),
        ):
            node = LEGACY_NODE | {'amnezia-wg-option': {'version': 3} | overrides}
            result[f'wireguard-amnezia-v3-config-{label}'] = check_config(binary, json.dumps({'proxies': [node]}))
        for label, overrides in (
            ('default', {}),
            ('protected', padded | headers | {'s2': 69, 'h2': '32000000-32000001', 'header-protection-key': b64(KEY)}),
            ('content-padding', padded | headers | {'header-protection-key': b64(KEY), 'content-padding-addition': '17'}),
            ('trailers', padded | headers | {'header-protection-key': b64(KEY), 'random-trailers': True, 'disable-cookies': True}),
            ('ipackets', padded | headers | {'jc': 2, 'jmin': 38, 'jmax': 38, 'i3': '<b 0xc345><dz 1><d><rc 4><rd 3>'}),
        ):
            options = {'version': 3} | overrides
            prefix = f'wireguard-amnezia-v3-{label}'
            peer_options = options | {'h2': 32000001} if label == 'protected' else options
            with amnezia_echo(fixture, peer_options) as (upstream, echo), capture_datagrams(upstream) as (endpoint, trace):
                proxy, = available_ports(1, udp=True)
                settings = {
                    'mixed-port': proxy,
                    'proxies': [LEGACY_NODE | {'port': endpoint, 'amnezia-wg-option': options}],
                    'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Amnezia'],
                }
                with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=2) as sender:
                    wait_for_stream(proxy, ready)
                    wait_for_wireguard(proxy, echo)
                    for family, host in [('ipv4', IPV4), ('ipv6', IPV6)]:
                        result[f'{prefix}-tcp-{family}'] = stream_probe(proxy, host, echo, b'amnezia v3 peer')
                        result[f'{prefix}-udp-{family}'] = echo_udp(sender, proxy, socks_address(host, echo), UP)
                result[f'{prefix}-wire'] = v3_wire(trace, options, label)
    return result

