"""Observe tunnel activation and replacement of the outer SOCKS5 association."""

import json
import queue
import socket
import time
from threading import Event

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from connection_cases import snapshot
from controller_cases import SECRET, TIMEOUT
from reload_cases import wait_for_controller
from wireguard_bind_cases import observe_bind
from wireguard_refresh_cases import open_echo
from wireguard_cases import (
    FIXTURE_PRIVATE, IPV4, IPV6, LOOPBACK, PUBLIC, SECOND_PRIVATE, SECOND_PUBLIC,
    available_ports, b64, probe_udp, udp_socket, wait_for_wireguard, wireguard_echo,
)


class PendingRelay:
    def __init__(self, relay):
        self.relay = relay
        self.requested = Event()
        self.release = Event()

    def getsockname(self):
        self.requested.set()
        assert self.release.wait(TIMEOUT)
        return self.relay.getsockname()


def activation(binary, fixture, running_service, socks_address, options, multiple):
    def echo(private):
        if options is None:
            return wireguard_echo(fixture, private=private)
        return amnezia_echo(fixture, options, private=private)

    with (
        echo(FIXTURE_PRIVATE) as (first, echo4),
        echo(SECOND_PRIVATE) as (second, echo6),
        udp_socket() as replacement,
        observe_bind((LOOPBACK, LOOPBACK), (first, second), True, socks_address,
                     False, replacement) as (endpoints, control, sources),
        udp_socket() as client, udp_socket(timeout=2) as check,
    ):
        pending = PendingRelay(control.udp_relay)
        control.udp_relay = pending
        control.relay_address = LOOPBACK
        proxy, controller = available_ports(2, udp=True)
        node = LEGACY_NODE | {'port': endpoints[0][1], 'dialer-proxy': 'Relay'}
        if multiple:
            for key in ('server', 'port', 'public-key'):
                del node[key]
            node['peers'] = [
                {'server': host, 'port': port, 'public-key': b64(key), 'allowed-ips': [prefix]}
                for (host, port), key, prefix in zip(endpoints, (PUBLIC, SECOND_PUBLIC), (IPV4 + '/32', IPV6 + '/128'))
            ]
        if options is not None:
            node['amnezia-wg-option'] = options
        dialer = {'name': 'Relay', 'type': 'socks5', 'server': LOOPBACK,
                  'port': control.server_address[1], 'udp': True}
        settings = {'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{controller}', 'secret': SECRET,
                    'proxies': [node, dialer], 'rules': ['MATCH,Amnezia']}
        with running_service(binary, json.dumps(settings), proxy):
            wait_for_controller(controller)
            address = socks_address(IPV4, echo4)
            packets = [b'first', b'second', b'third']
            prefix = bytes(3) + address
            client.sendto(prefix + packets[0], (LOOPBACK, proxy))
            try:
                assert pending.requested.wait(TIMEOUT)
                for payload in packets[1:]:
                    client.sendto(prefix + payload, (LOOPBACK, proxy))
                total = sum(map(len, packets))
                deadline = time.monotonic() + 0.6
                while True:
                    rows = [c for c in snapshot(controller)['connections'] or []
                            if c['metadata']['network'] == 'udp'
                            and str(c['metadata']['sourcePort']) == str(client.getsockname()[1])]
                    uploads = [c['upload'] for c in rows]
                    if uploads == [total] or time.monotonic() >= deadline:
                        break
                    time.sleep(0.02)
                assert not any(sources)
            finally:
                pending.release.set()
            wait_for_wireguard(proxy, echo4)
            destination = socks_address(IPV6, echo6) if multiple else address
            after = probe_udp(check, proxy, destination, b'after')
            startup = {'pending': uploads, 'after': after, 'associations': control.associations.qsize()}
            with open_echo(proxy, echo4) as existing:
                original = control.associations.get(timeout=TIMEOUT)
                control.udp_relay = replacement
                original.shutdown(socket.SHUT_RDWR)
                # No new inner traffic until the proxy sees a replacement.
                try:
                    control.associations.get(timeout=TIMEOUT)
                except queue.Empty:
                    return startup, {'redial': False}
                udp = probe_udp(check, proxy, destination, b'new-relay')
                tcp = existing(b'preserve-stream')
                return startup, {'redial': True, 'udp': udp, 'tcp': tcp, 'extra': control.associations.qsize()}


def exercise_wireguard_activation(binary, fixture, running_service, socks_address):
    results = {}
    for name, options in [('plain', None), ('legacy', {'s1': 13, 'h1': 31000000}), ('v3', BASE)]:
        for multiple in (False, True):
            key = f'{name}-{"multi" if multiple else "single"}'
            startup, redial = activation(binary, fixture, running_service, socks_address, options, multiple)
            results[f'wireguard-activation-{key}'] = startup
            results[f'wireguard-redial-{key}'] = redial
    return results
