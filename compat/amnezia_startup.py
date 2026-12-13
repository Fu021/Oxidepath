"""在回环中分开观测 AmneziaWG v3 客户端与对端的首个 s4 前缀。"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
from tempfile import TemporaryDirectory
from threading import Event

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from run import ROOT, install_reference, running_service, socks_address
from wireguard_cases import IPV4, LOOPBACK, available_ports, probe_udp, udp_socket, wait_for_udp


PREFIX = 9
PADDING = 17
PAYLOAD = 20
# Transport overhead, IPv4 header, UDP header, payload and encrypted padding.
DATA_SIZE = 32 + 20 + 8 + PAYLOAD + PADDING
MODES = {'control': (0, 0), 'pair': (PREFIX, PREFIX), 'client': (PREFIX, 0), 'fixture': (0, PREFIX)}


def options(prefix):
    return BASE | {'content-padding-addition': str(PADDING), 's4': prefix}


@contextmanager
def relay(upstream, client_prefix, fixture_prefix):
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
                    offset = len(packet) - DATA_SIZE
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
    a, b = MODES[mode]
    peer_events = []
    steps = []
    with (
        amnezia_echo(fixture, options(b), udp_trace=peer_events) as (peer, echo),
        relay(peer, a, b) as (port, trace),
    ):
        proxy, = available_ports(1, udp=True)
        settings = {
            'mixed-port': proxy,
            'proxies': [LEGACY_NODE | {'port': port, 'amnezia-wg-option': options(a)}],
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
                    observe(f'{label}-{number}', binary.resolve(), args.wireguard_fixture.resolve(), args.samples)


if __name__ == '__main__':
    main()
