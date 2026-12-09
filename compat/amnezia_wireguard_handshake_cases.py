from contextlib import contextmanager
import json
import socket
import struct
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from wireguard_cases import IPV4, PRIVATE, PUBLIC, b64


@contextmanager
def unanswered_handshake(binary, running_service, node, ready, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind((LOOPBACK, 0))
        proxy, = available_ports(1)
        settings = {
            'mixed-port': proxy,
            'proxies': [node | {'port': peer.getsockname()[1]}],
            'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy):
            wait_for_stream(proxy, ready)
            with socket.create_connection((LOOPBACK, proxy)) as client:
                target = f'{IPV4}:8888'
                client.sendall(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nprobe'.encode())
                peer.settimeout(timeout)
                yield peer


def handshake_groups(peer, attempts):
    groups, packets = [], []
    try:
        while len(groups) < attempts:
            frame = peer.recv(65535)
            if len(frame) == 161 and frame[13:17] == struct.pack('<I', 31000000):
                groups.append((True, packets))
                packets = []
            else:
                packets.append(frame)
    except TimeoutError:
        groups.append((False, packets))
    return groups


def classify_special(groups):
    now = int(time.time())
    results = []
    for initiation, group in groups:
        packets = []
        for frame in group:
            if len(frame) >= 38:
                packets.append(['junk', len(frame) < 42])
                continue
            content = frame[2:]
            match frame[:2]:
                case b'\xd1\x01':
                    packets.append(['i1', int.from_bytes(content, 'big')])
                case b'\xd2\x02':
                    packets.append(['i2', int.from_bytes(content, 'big')])
                case b'\xd3\x03':
                    packets.append(['i3', len(content) == 8 and abs(now - int.from_bytes(content, 'big')) < 15])
                case b'\xd4\x04':
                    packets.append(['i4', len(content) == 8, content.isalnum()])
                case b'\xd5\x05':
                    packets.append(['i5', len(content) == 9, content.isdigit()])
                case b'\xdc\x01':
                    packets.append(['j1', int.from_bytes(content, 'big')])
                case b'\xdc\x02':
                    packets.append(['j2', len(content) == 7])
                case b'\xdc\x03':
                    packets.append(['j3', len(content) == 3 and content.isalnum()])
                case _:
                    packets.append(['unexpected', len(frame)])
        results.append({'initiation': initiation, 'packets': packets})
    return results


def observe_special(binary, running_service, check_config, base, ready):
    standard = {'jc': 2, 'jmin': 38, 'jmax': 42, 's1': 13, 'h1': 31000000}
    tags = {
        'i1': '<b 0xd101><c>', 'i2': '<b 0xd202><c>', 'i3': '<b 0xd303><t>',
        'i4': '<b 0xd404><rc 8>', 'i5': '<b 0xd505><rd 9>',
        'j1': '<b 0xdc01><c>', 'j2': '<b 0xdc02><wt 60><r 7>', 'j3': '<b 0xdc03><rc 3>',
    }
    observed = {}
    for label, fields in [('controlled', tags | {'itime': 3600}), ('repeat-special', tags)]:
        node = base | {'amnezia-wg-option': standard | fields}
        with unanswered_handshake(binary, running_service, node, ready, 8) as peer:
            observed[label] = classify_special(handshake_groups(peer, 2))
    for label, fields in [
        ('missing-i1', {'i2': tags['i2']}), ('unknown-tag', {'i1': '<wr>'}),
        ('duplicate-counter', {'i1': '<c><c>'}), ('invalid-random-size', {'i1': '<r 1001>'}),
        ('odd-hex', {'i1': '<b 0xabc>'}),
    ]:
        node = base | {'amnezia-wg-option': standard | fields}
        with unanswered_handshake(binary, running_service, node, ready, 2) as peer:
            initiation, packets = handshake_groups(peer, 1)[0]
        observed[label] = {
            'config': check_config(binary, json.dumps({'proxies': [node]})),
            'outbound': [packet.hex() if len(packet) < 10 else 38 <= len(packet) < 42 for packet in packets],
            'initiation': initiation,
        }
    return observed


def observe_limits(binary, running_service, check_config, base, ready):
    observed = {}
    for label, options, packet_count in (
        ('narrow-ranges', {'jc': 8, 'jmin': 38, 'jmax': 39, 's1': 13, 'h1': '31000000-31000001'}, 9),
        ('equal-junk', {'jc': 2, 'jmin': 38, 'jmax': 38}, 3),
        ('low-header', {'s1': 13, 'h1': '3-100'}, 1),
        ('negative-count', {'jc': -1}, 1),
        ('colliding-lengths', {'s2': 56}, 1),
        ('overlapping-headers', {'h1': '10-20', 'h2': '20-30'}, 1),
        ('invalid-junk-interval', {'jc': 2, 'jmin': 40, 'jmax': 39}, 1),
        ('string-integers', {'s1': '13', 'h1': 31000000}, 1),
    ):
        node = base | {'amnezia-wg-option': options}
        packets = []
        with unanswered_handshake(binary, running_service, node, ready, 1.2) as peer:
            try:
                for _ in range(packet_count):
                    packet = peer.recv(65535)
                    header = struct.unpack_from('<I', packet, len(packet) - 148)[0] if len(packet) >= 148 else None
                    packets.append({'size': len(packet), 'header': header})
            except TimeoutError:
                pass
        observed[label] = {
            'config': check_config(binary, json.dumps({'proxies': [node]})),
            'wire': packets,
        }
    return observed


def exercise_amnezia_wireguard_handshake(binary, running_service, check_config):
    base = {
        'name': 'Amnezia', 'type': 'wireguard', 'server': LOOPBACK, 'port': 51820,
        'private-key': b64(PRIVATE), 'public-key': b64(PUBLIC), 'ip': '10.88.0.2', 'udp': True,
    }
    observed = {}
    with stream_origin() as ready:
        for name, run_cases in (('special', observe_special), ('limits', observe_limits)):
            cases = run_cases(binary, running_service, check_config, base, ready)
            observed.update({f'wireguard-amnezia-{name}-{label}': result for label, result in cases.items()})
    return observed
