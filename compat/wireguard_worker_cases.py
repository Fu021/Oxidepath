"""Check device-wide worker groups while two peers exchange traffic."""

import json
import os
import re

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from wireguard_cases import (
    FIXTURE_PRIVATE, IPV4, IPV6, LOOPBACK, PUBLIC, SECOND_PRIVATE, SECOND_PUBLIC,
    available_ports, b64, udp_socket, wait_for_wireguard, wireguard_echo,
)


def worker_groups(log, workers):
    cpus = len(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else os.cpu_count()
    expected = list(range(1, (workers or cpus or 1) + 1))
    groups = {}
    for kind in ('encryption', 'decryption', 'handshake'):
        ids = sorted(map(int, re.findall(rf'Routine: {kind} worker (\d+) - started', log)))
        groups[kind] = 'ok' if ids == expected else ids
    return groups


def worker_probe(binary, fixture, running_service, socks_address, options, workers):
    def echo(private):
        if options is None:
            return wireguard_echo(fixture, private=private)
        return amnezia_echo(fixture, options, private=private)

    with (
        echo(FIXTURE_PRIVATE) as (first, echo4),
        echo(SECOND_PRIVATE) as (second, echo6),
        udp_socket(timeout=2) as client4, udp_socket(timeout=2) as client6,
    ):
        proxy, = available_ports(1, udp=True)
        node = {k: v for k, v in LEGACY_NODE.items() if k not in ('server', 'port', 'public-key')}
        node['peers'] = [
            {'server': LOOPBACK, 'port': first, 'public-key': b64(PUBLIC), 'allowed-ips': [IPV4 + '/32']},
            {'server': LOOPBACK, 'port': second, 'public-key': b64(SECOND_PUBLIC), 'allowed-ips': [IPV6 + '/128']},
        ]
        if options is not None:
            node['amnezia-wg-option'] = options
        if workers is not None:
            node['workers'] = workers
        settings = {'mixed-port': proxy, 'log-level': 'debug', 'proxies': [node], 'rules': ['MATCH,Amnezia']}
        with running_service(binary, json.dumps(settings), proxy) as root:
            wait_for_wireguard(proxy, echo4)
            clients = [(client4, socks_address(IPV4, echo4)), (client6, socks_address(IPV6, echo6))]
            for i in range(4):
                requests = [(client, bytes(3) + addr + bytes([i]) * (64 + i)) for client, addr in clients]
                for client, packet in requests:
                    client.sendto(packet, (LOOPBACK, proxy))
                for client, packet in requests:
                    if client.recvfrom(65535) != (packet, (LOOPBACK, proxy)):
                        raise AssertionError('Unexpected WireGuard worker UDP reply')
            return worker_groups((root / 'proxy.log').read_text(), workers)


def exercise_wireguard_workers(binary, fixture, running_service, socks_address):
    results = {}
    for name, options in [('plain', None), ('legacy', {'s1': 13, 'h1': 31000000}), ('v3', BASE)]:
        for workers in (None, 0, 1, 4, 8):
            key = f'wireguard-workers-{name}-{workers if workers is not None else "default"}'
            results[key] = worker_probe(binary, fixture, running_service, socks_address, options, workers)
    return results
