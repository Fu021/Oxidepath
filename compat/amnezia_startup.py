"""在回环中分开观测 AmneziaWG v3 客户端与对端的首个 s4 前缀。"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import partial
import json
import os
from pathlib import Path
import select
from tempfile import TemporaryDirectory
from threading import Event

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from amnezia_wireguard_v3_cases import KEY
from run import ROOT, install_reference, running_service, socks_address
from wireguard_cases import (
    IPV4, IPV6, LOOPBACK, PUBLIC, SECOND_PRIVATE, SECOND_PUBLIC, available_ports, b64,
    probe_udp, udp_socket, wait_for_udp, wait_for_wireguard,
)


PREFIX = 9
PADDING = 17
PAYLOAD = 20
# Transport overhead, IPv4 header, UDP header, payload and encrypted padding.
DATA_SIZE = 32 + 20 + 8 + PAYLOAD + PADDING
MODES = {'control': (0, 0), 'pair': (PREFIX, PREFIX), 'client': (PREFIX, 0), 'fixture': (0, PREFIX)}


def options(prefix):
    return BASE | {'content-padding-addition': str(PADDING), 's4': prefix}


@contextmanager
def relay(upstream, client_prefix, fixture_prefix, *, data_size=DATA_SIZE):
    with udp_socket() as client, udp_socket() as server, ThreadPoolExecutor(max_workers=1) as workers:
        server.connect((LOOPBACK, upstream))
        trace = []
        stop = Event()

        def forward():
            peer = None
            while not stop.is_set():
                for sock in select.select([client, server], [], [], 0.03)[0]:
                    if sock is client:
                        packet, peer = client.recvfrom(65535)
                        direction, target = 'out', fixture_prefix
                    else:
                        packet = server.recv(65535)
                        direction, target = 'in', client_prefix
                    frame = {'direction': direction, 'length': len(packet)}
                    offset = len(packet) - data_size if data_size is not None else None
                    if offset in (0, PREFIX) and packet[offset:offset + 4] == b'\x04\0\0\0':
                        data = packet[offset:]
                        frame.update(prefix=offset, counter=int.from_bytes(data[8:16], 'little'))
                        # Only the two asymmetric controls adapt the outer prefix.
                        # The recorded values always describe the original packet.
                        if client_prefix != fixture_prefix:
                            packet = os.urandom(target) + data
                    trace.append(frame)
                    if sock is client:
                        server.send(packet)
                    else:
                        client.sendto(packet, peer)

        worker = workers.submit(forward)
        try:
            yield client.getsockname()[1], trace
        finally:
            stop.set()
            worker.result()


def probe(binary, fixture, mode):
    if mode == 'protected':
        a = b = 16
        client_options = peer_options = options(a) | {
            's2': 21, 's3': 17, 'header-protection-key': b64(KEY),
        }
    else:
        a, b = MODES[mode]
        client_options, peer_options = options(a), options(b)
    peer_events = []
    steps = []
    with (
        amnezia_echo(fixture, peer_options, udp_trace=peer_events) as (peer, echo),
        relay(peer, a, b, data_size=None if mode == 'protected' else DATA_SIZE) as (port, trace),
    ):
        proxy, = available_ports(1, udp=True)
        settings = {
            'mixed-port': proxy,
            'proxies': [LEGACY_NODE | {'port': port, 'amnezia-wg-option': client_options}],
            'rules': [f'IP-CIDR,{LOOPBACK}/32,DIRECT,no-resolve', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=0.4) as client:
            with udp_socket() as origin, udp_socket() as check:
                wait_for_udp(check, proxy, origin, socks_address(*origin.getsockname()))
            for index in range(5):
                start = len(trace)
                status = probe_udp(client, proxy, socks_address(IPV4, echo), bytes([index + 1]) * PAYLOAD)
                steps.append({'result': status, 'start': start, 'end': len(trace)})
    return {'mode': mode, 'steps': steps, 'raw': trace, 'peer': peer_events}


def probe_peers(binary, fixture, mode, *, reverse=False):
    # Only the first device read can have started before s4 was configured.
    # Probe both address families on independent peers in either order.
    warm = mode == 'tcp-first'
    prefix4 = PREFIX if warm else 0
    events4, events6, steps = [], [], []
    with (
        amnezia_echo(fixture, options(prefix4), udp_trace=events4) as (peer4, echo4),
        amnezia_echo(fixture, options(0), private=SECOND_PRIVATE, udp_trace=events6) as (peer6, echo6),
        relay(peer4, PREFIX, prefix4) as (port4, trace4),
        relay(peer6, PREFIX, 0, data_size=DATA_SIZE + 20) as (port6, trace6),
    ):
        proxy, = available_ports(1, udp=True)
        node = {k: v for k, v in LEGACY_NODE.items() if k not in ('server', 'port', 'public-key')}
        node.update({'amnezia-wg-option': options(PREFIX), 'peers': [
            {'server': LOOPBACK, 'port': port4, 'public-key': b64(PUBLIC), 'allowed-ips': [IPV4 + '/32']},
            {'server': LOOPBACK, 'port': port6, 'public-key': b64(SECOND_PUBLIC), 'allowed-ips': [IPV6 + '/128']},
        ]})
        if reverse:
            node['peers'].reverse()
        settings = {
            'mixed-port': proxy, 'proxies': [node],
            'rules': [f'IP-CIDR,{LOOPBACK}/32,DIRECT,no-resolve', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=0.4) as client:
            with udp_socket() as origin, udp_socket() as check:
                wait_for_udp(check, proxy, origin, socks_address(*origin.getsockname()))
            if warm:
                wait_for_wireguard(proxy, echo4)
            targets = {4: (IPV4, echo4, trace4), 6: (IPV6, echo6, trace6)}
            order = (4, 6) if mode == 'ipv4-first' else (6, 4)
            for index, family in enumerate(order * 3):
                host, echo, trace = targets[family]
                start = len(trace)
                status = probe_udp(client, proxy, socks_address(host, echo), bytes([index + 1]) * PAYLOAD)
                steps.append({'family': family, 'result': status, 'start': start, 'end': len(trace)})
    return {'mode': mode, 'steps': steps, 'raw': {4: trace4, 6: trace6}, 'peer': {4: events4, 6: events6}}


def check_peer_steps(row):
    counters = Counter()
    warm = row['mode'] == 'tcp-first'
    for index, step in enumerate(row['steps']):
        family = step['family']
        frames = row['raw'][family][step['start']:step['end']]
        cold = index == 0 and not warm
        if cold and not frames and step['result'] == 'timeout':
            continue
        sent = [f for f in frames if f['direction'] == 'out' and 'prefix' in f]
        if step['result'] != 'ok' or len(sent) != 1:
            raise AssertionError(f'UDP exchange {index + 1} failed on IPv{family}: {step}, {frames}')
        if not cold and sent[0]['prefix'] != PREFIX:
            raise AssertionError(f'Unexpected prefix after first read: {sent[0]}')
        # The TCP warm-up shares the IPv4 peer and consumes its own counters.
        if not (warm and family == 4) and sent[0]['counter'] != counters[family]:
            raise AssertionError(f'Unexpected IPv{family} transport counter: {sent[0]}')
        counters[family] += 1
    for family, events in row['peer'].items():
        if sum(event.startswith('udp-write ') for event in events) != counters[family]:
            raise AssertionError(f'Unexpected IPv{family} UDP writes: {events}')


def observe_peers(label, binary, fixture, samples, *, reverse=False):
    for trial in range(samples):
        for mode in ('ipv4-first', 'ipv6-first', 'tcp-first'):
            row = probe_peers(binary, fixture, mode, reverse=reverse)
            if reverse:
                row['peer_order'] = [6, 4]
            print(json.dumps({'run': label, 'sample': trial + 1, **row}), flush=True)
            check_peer_steps(row)


def observe_protected(label, binary, fixture, samples):
    for trial in range(samples):
        row = probe(binary, fixture, 'protected')
        print(json.dumps({'run': label, 'sample': trial + 1, **row}), flush=True)
        # The response and a prefixed transport packet are both 113 bytes.
        # Keep the encrypted header opaque and separate the handshake by order.
        if row['raw'][:2] != [{'direction': 'out', 'length': 161}, {'direction': 'in', 'length': 113}]:
            raise AssertionError('Unexpected protected handshake')
        for direction in ('out', 'in'):
            sizes = [f['length'] for f in row['raw'][2:] if f['direction'] == direction]
            if not sizes or sizes[0] not in (97, 113) or any(n != 113 for n in sizes[1:]):
                raise AssertionError(f'Unexpected protected {direction} packet sizes: {sizes}')
        if row['steps'][-1]['result'] != 'ok':
            raise AssertionError('No final protected echo')


def observe(label, binary, fixture, samples):
    counts = {mode: Counter() for mode in MODES}
    for trial in range(samples):
        modes = list(MODES)
        shift = trial % len(modes)
        for mode in modes[shift:] + modes[:shift]:
            row = probe(binary, fixture, mode)
            stats = counts[mode]
            stats['first-echo'] += row['steps'][0]['result'] == 'ok'
            stats['first-no-frame'] += row['steps'][0]['end'] == row['steps'][0]['start']
            stats['last-echo'] += row['steps'][-1]['result'] == 'ok'
            for direction in ('out', 'in'):
                frames = [f for f in row['raw'] if f['direction'] == direction and 'prefix' in f]
                prefix = frames[0]['prefix'] if frames else 'missing'
                stats[f'{direction}-first-{prefix}'] += 1
            print(json.dumps({'run': label, 'sample': trial + 1, **row}), flush=True)
    print(json.dumps({'run': label, 'summary': counts}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-archive', type=Path)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--wireguard-fixture', type=Path, default=ROOT.parent / 'target/debug/wireguard_fixture')
    parser.add_argument('--samples', type=int, default=8, help='每组每轮独立启动次数')
    probes = parser.add_mutually_exclusive_group()
    probes.add_argument('--peers', action='store_const', dest='observer', const=observe_peers,
                        help='交替探测两个对端，含 TCP 预热对照')
    probes.add_argument('--peers-reversed', action='store_const', dest='observer',
                        const=partial(observe_peers, reverse=True),
                        help='沿用双对端探测顺序，只将 IPv6 对端移至配置首位')
    probes.add_argument('--protected', action='store_const', dest='observer', const=observe_protected,
                        help='双端启用头保护，仅按方向检查原始包长')
    parser.set_defaults(observer=observe)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error('采样次数必须为正数')
    if not args.wireguard_fixture.is_file():
        parser.error('请先构建 wireguard_fixture 或指定 --wireguard-fixture')
    with TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory), loopback_fixture=True)
        for label, binary in (('reference', reference), ('candidate', args.candidate)):
            if binary is not None:
                for number in (1, 2):
                    args.observer(f'{label}-{number}', binary.resolve(), args.wireguard_fixture.resolve(), args.samples)


if __name__ == '__main__':
    main()
