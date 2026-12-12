import json
import time

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from controller_cases import LOOPBACK
from reload_cases import available_ports
from udp_cases import udp_socket, wait_for_udp
from wireguard_cases import (
    IPV4, IPV6, PUBLIC, SECOND_PUBLIC, b64, capture_datagrams, probe_udp, wireguard_echo,
)


def transport(trace, options):
    # Relate each transport packet to the sender index in the corresponding
    # handshake response. Counters restart for each key pair.
    prefix = options.get('s4', 0)
    sessions = {}
    for direction, frame in trace:
        if direction == 'in' and frame[:4] == b'\x02\0\0\0':
            sessions[frame[4:8]] = []
        if direction == 'out' and frame[prefix:prefix + 4] == b'\x04\0\0\0':
            packet = frame[prefix:]
            sessions[packet[4:8]].append([int.from_bytes(packet[8:16], 'little'), len(packet)])
    return list(sessions.values())


def scenario(binary, fixture, running_service, socks_address, options, mode, family=IPV4):
    peer = amnezia_echo(fixture, options) if options else wireguard_echo(fixture)
    with peer as (upstream, echo), capture_datagrams(upstream) as (port, trace), udp_socket() as other:
        proxy, = available_ports(1, udp=True)
        node = LEGACY_NODE | {'port': port}
        if options:
            node['amnezia-wg-option'] = options
        if mode == 'idle':
            # Bring up the device by routing one datagram to a separate peer.
            # The observed peer has no queued data when its handshake completes.
            node['persistent-keepalive'] = 5
            node['peers'] = [
                {'server': LOOPBACK, 'port': port, 'public-key': b64(PUBLIC), 'allowed-ips': [IPV4 + '/32']},
                {'server': LOOPBACK, 'port': other.getsockname()[1], 'public-key': b64(SECOND_PUBLIC),
                 'allowed-ips': [IPV6 + '/128']},
            ]
        elif mode in ('rekey-after-time', 'reject-after-time'):
            node['amnezia-wg-option'] = options | {mode: '1', 'rekey-timeout': '1'}
        settings = {
            'mixed-port': proxy, 'proxies': [node],
            'rules': [f'IP-CIDR,{LOOPBACK}/32,DIRECT,no-resolve', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=0.65) as client:
            with udp_socket() as origin, udp_socket() as check:
                wait_for_udp(check, proxy, origin, socks_address(*origin.getsockname()))
            if mode == 'idle':
                client.sendto(bytes(3) + socks_address(IPV6, echo) + b'activate', (LOOPBACK, proxy))
                deadline = time.monotonic() + 1.5
                while not any(transport(trace, options)) and time.monotonic() < deadline:
                    time.sleep(0.01)
            before = transport(trace, options)
            target = socks_address(family, echo)
            payload = bytes(20 if family == IPV4 else 16)
            for index in range(3):
                status = probe_udp(client, proxy, target, bytes([index]) + payload[1:])
                if status == 'ok':
                    break
                if trace or status != 'timeout':
                    raise RuntimeError(f'{mode} first exchange: {status}, {transport(trace, options)}, {[(side, len(p)) for side, p in trace]}')
            else:
                raise RuntimeError(f'{mode} did not initiate a handshake')
            if mode in ('rekey-after-time', 'reject-after-time'):
                time.sleep(1.35)
            second = probe_udp(client, proxy, target, b'B' + payload[1:])
            if mode in ('rekey-after-time', 'reject-after-time'):
                deadline = time.monotonic() + 0.8
                while time.monotonic() < deadline:
                    sessions = transport(trace, options)
                    if len(sessions) >= 2 and sessions[-1]:
                        break
                    time.sleep(0.01)
            third = probe_udp(client, proxy, target, b'C' + payload[1:])
            return {'before': before, 'echo': [status, second, third], 'sessions': transport(trace, options)}


def exercise_wireguard_confirmation(binary, fixture, running_service, socks_address):
    results = {}
    profiles = {
        'plain': {},
        'legacy': {'s1': 13, 'h1': 31000000, 's4': 9},
        'v3': BASE,
        'padded': BASE | {'content-padding-addition': '17'},
    }
    for label, options in profiles.items():
        modes = ['queued', 'queued6', 'idle']
        if options.get('version') == 3:
            modes.extend(['rekey-after-time', 'reject-after-time'])
        for mode in modes:
            key = f'wireguard-confirmation-{label}-{mode}'
            results[key] = scenario(
                binary, fixture, running_service, socks_address, options, mode, IPV6 if mode == 'queued6' else IPV4,
            )
    return results
