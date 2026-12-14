"""Observe the UDP bind seen by two distinct WireGuard peers."""

from contextlib import contextmanager, nullcontext
import json
import select
import socket
import time
from threading import Event, Thread

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from dns_cases import dns_upstream, upstream_response
from outbound_cases import socks_upstream
from shadowsocks_cases import stream_probe
from wireguard_refresh_cases import ALIAS, NAME, open_echo
from wireguard_cases import (
    FIXTURE_PRIVATE, IPV4, IPV6, LOOPBACK, PUBLIC, SECOND_PRIVATE, SECOND_PUBLIC,
    available_ports, b64, probe_udp, udp_socket, wait_for_wireguard, wireguard_echo,
)


@contextmanager
def observe_bind(hosts, ports, socks, socks_address, migrate, replacement=None):
    # The two fixtures only speak IPv4. Map the advertised addresses to
    # separate local sockets and preserve the reply path of each request.
    with (
        udp_socket(hosts[0]) as first, udp_socket(hosts[1]) as second,
        udp_socket() as upstream4, udp_socket() as upstream6,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if migrate else nullcontext() as alias,
        udp_socket() if socks else nullcontext() as relay_socket,
        socks_upstream(udp_relay=relay_socket) if socks else nullcontext() as control,
    ):
        destinations = [first, second]
        if migrate:
            alias.bind((ALIAS, second.getsockname()[1]))
            destinations.append(alias)
        endpoints = [sock.getsockname()[:2] for sock in destinations]
        headers = [bytes(3) + socks_address(*addr) for addr in endpoints]
        listeners = [relay_socket] if socks else destinations
        if replacement is not None:
            listeners.append(replacement)
        servers = [upstream4, upstream6]
        for server, port in zip(servers, ports):
            server.connect((LOOPBACK, port))
        clients = [None, None]
        sources = [set() for _ in destinations]
        stop = Event()

        def relay():
            while not stop.is_set():
                for sock in select.select(listeners + servers, [], [], 0.05)[0]:
                    packet, source = sock.recvfrom(65535)
                    if sock in servers:
                        i, client, listener = clients[servers.index(sock)]
                        header = headers[i] if socks else b''
                        listener.sendto(header + packet, client)
                    else:
                        if socks:
                            # Once the proxy advertises its new UDP port the old
                            # port no longer forwards, even for existing clients.
                            if replacement is not None and control.udp_relay is replacement and sock is not replacement:
                                continue
                            i = next(i for i, header in enumerate(headers) if packet.startswith(header))
                            packet = packet[len(headers[i]):]
                        else:
                            i = listeners.index(sock)
                        # Both addresses of the second peer use the same fixture.
                        peer = 0 if i == 0 else 1
                        clients[peer] = i, source, sock
                        sources[i].add(source[1])
                        servers[peer].send(packet)

        thread = Thread(target=relay, daemon=True)
        thread.start()
        try:
            yield endpoints[:2], control, sources
        finally:
            stop.set()
            thread.join()


def bind_probe(binary, fixture, running_service, socks_address, options, hosts, socks, migrate=False):
    def echo(private):
        if options is None:
            return wireguard_echo(fixture, private=private)
        return amnezia_echo(fixture, options, private=private)

    record = {NAME: LOOPBACK}

    def respond(packet, queries, protocol):
        return upstream_response(packet, queries, protocol, {(NAME, 1): (record[NAME], 1)})

    with (
        dns_upstream(respond) if migrate else nullcontext() as dns,
        echo(FIXTURE_PRIVATE) as (first, echo4),
        echo(SECOND_PRIVATE) as (second, echo6),
        observe_bind(hosts, (first, second), socks, socks_address, migrate) as (endpoints, control, sources),
        udp_socket(timeout=2) as sender,
    ):
        proxy, = available_ports(1, udp=True)
        node = {k: v for k, v in LEGACY_NODE.items() if k not in ('server', 'port', 'public-key')}
        node['peers'] = [
            {'server': host, 'port': port, 'public-key': b64(key), 'allowed-ips': [prefix]}
            for (host, port), key, prefix in zip(endpoints, (PUBLIC, SECOND_PUBLIC), (IPV4 + '/32', IPV6 + '/128'))
        ]
        if options is not None:
            node['amnezia-wg-option'] = options
        proxies = [node]
        if socks:
            control.relay_address = LOOPBACK
            node['dialer-proxy'] = 'Relay'
            proxies.append({'name': 'Relay', 'type': 'socks5', 'server': LOOPBACK,
                            'port': control.server_address[1], 'udp': True})
        settings = {'mixed-port': proxy, 'proxies': proxies, 'rules': ['MATCH,Amnezia']}
        if migrate:
            nameserver = f'{LOOPBACK}:{dns.server_address[1]}'
            settings['dns'] = {'enable': True, 'nameserver': [nameserver], 'proxy-server-nameserver': [nameserver]}
            node['peers'][1]['server'] = NAME[:-1]
            node['refresh-server-ip-interval'] = 1
        with running_service(binary, json.dumps(settings), proxy):
            wait_for_wireguard(proxy, echo4)
            replies = []
            for i, target in enumerate([(IPV6, echo6), (IPV4, echo4)] * 2):
                replies.append(probe_udp(sender, proxy, socks_address(*target), b'outer-port-' + bytes([i])))
            if migrate:
                assert not sources[2] and sources[1]
                with open_echo(proxy, echo4) as existing:
                    record[NAME] = ALIAS
                    # The first expired lookup can return the stale address.
                    for i in range(2):
                        time.sleep(1.3)
                        assert stream_probe(proxy, IPV4, echo4, bytes([i]) + b'refresh')
                        replies.append(probe_udp(sender, proxy, socks_address(IPV6, echo6), b'move-' + bytes([i])))
                    assert existing(b'first-peer-still-connected')
            return {
                'shared': all(sources) and len(set.union(*sources)) == 1,
                'replies': replies,
                'associations': control.associations.qsize() if socks else 0,
            }


def exercise_wireguard_bind(binary, fixture, running_service, socks_address):
    results = {}
    for name, options in [('plain', None), ('legacy', {'s1': 13, 'h1': 31000000}), ('v3', BASE)]:
        for label, hosts in [('44', (LOOPBACK, LOOPBACK)), ('46', (LOOPBACK, '::1')),
                             ('64', ('::1', LOOPBACK)), ('66', ('::1', '::1'))]:
            for socks in (False, True):
                key = f'wireguard-bind-{name}-{label}-{"socks" if socks else "direct"}'
                results[key] = bind_probe(binary, fixture, running_service, socks_address, options, hosts, socks)
        for socks in (False, True):
            key = f'wireguard-bind-{name}-refresh-{"socks" if socks else "direct"}'
            results[key] = bind_probe(binary, fixture, running_service, socks_address, options,
                                      (LOOPBACK, LOOPBACK), socks, migrate=True)
    return results
