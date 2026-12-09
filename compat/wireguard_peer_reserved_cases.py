from contextlib import contextmanager, nullcontext
import json
import select
import socket
from threading import Event, Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket
from wireguard_cases import (
    IPV4, IPV6, PRIVATE, PUBLIC, RESERVED, SECOND_PRIVATE, SECOND_PUBLIC, b64,
    echo_udp, wireguard_echo,
)


PEER_RESERVED = bytes((7, 23, 131))


@contextmanager
def capture(endpoint, host):
    family = socket.AF_INET6 if host == '::1' else socket.AF_INET
    with (
        socket.socket(family, socket.SOCK_DGRAM) as inbound,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outbound,
    ):
        inbound.bind((host, 0))
        outbound.connect((LOOPBACK, endpoint))
        trace = []
        exit_signal = Event()

        def loop():
            peer = None
            while not exit_signal.is_set():
                incoming, _, _ = select.select([inbound, outbound], [], [], 0.05)
                for sock in incoming:
                    if sock is inbound:
                        packet, peer = inbound.recvfrom(65535)
                        trace.append(('send', packet[:4].hex(), len(packet)))
                        outbound.send(packet)
                    elif peer is not None:
                        packet = outbound.recv(65535)
                        trace.append(('recv', packet[:4].hex(), len(packet)))
                        inbound.sendto(packet, peer)

        worker = Thread(target=loop, daemon=True)
        worker.start()
        try:
            yield inbound.getsockname()[1], trace
        finally:
            exit_signal.set()
            worker.join()


def exercise_wireguard_peer_reserved(binary, reference, fixture, running_service, check_config, socks_address):
    results = {}
    template = {
        'name': 'Reserved', 'type': 'wireguard', 'private-key': b64(PRIVATE),
        'ip': '10.88.0.2/32', 'ipv6': 'fd88::2/128', 'udp': True,
        'reserved': list(RESERVED),
    }
    first_template = {'server': LOOPBACK, 'public-key': b64(PUBLIC), 'allowed-ips': [IPV4 + '/32']}
    second_template = {'server': LOOPBACK, 'public-key': b64(SECOND_PUBLIC), 'allowed-ips': [IPV6 + '/128']}
    prefix = 'wireguard-peer-reserved'
    for label, reserve in (
        ('empty', []), ('valid', list(PEER_RESERVED)), ('short', [7]), ('negative', [-1, 0, 1]),
        ('overflow', [0, 1, 257]),
    ):
        node = template | {'peers': [
            first_template | {'port': 51820, 'reserved': reserve},
            second_template | {'port': 51821},
        ]}
        results[f'{prefix}-config-{label}'] = check_config(binary, json.dumps({'proxies': [node]}))
    with stream_origin() as ready:
        for mode in ('single', 'multi', 'native-ipv6', 'socks'):
            with (
                wireguard_echo(fixture, reserved=RESERVED) as (first, echo4),
                wireguard_echo(fixture, private=SECOND_PRIVATE, reserved=PEER_RESERVED) as (second, echo6),
            ):
                proxy, dialer = available_ports(2, udp=True)
                config = {
                    'mixed-port': proxy,
                    'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Reserved'],
                }
                first_peer = first_template | {'port': first}
                second_peer = second_template | {'port': second, 'reserved': list(PEER_RESERVED)}
                if mode == 'single':
                    peers = [second_peer | {'allowed-ips': [IPV4 + '/32']}]
                    tests = [('ipv4', IPV4, echo6)]
                else:
                    peers = [first_peer, second_peer]
                    tests = [('ipv4', IPV4, echo4), ('ipv6', IPV6, echo6)]
                node = template | {'peers': peers}
                proxies = [node]
                relay_server = nullcontext()
                if mode == 'socks':
                    settings = {'mixed-port': dialer, 'rules': ['MATCH,DIRECT']}
                    relay_server = running_service(reference, json.dumps(settings), dialer)
                    node['dialer-proxy'] = 'Socks'
                    proxies.append({'name': 'Socks', 'type': 'socks5', 'server': LOOPBACK, 'port': dialer, 'udp': True})
                address = '::1' if mode == 'native-ipv6' else LOOPBACK
                with relay_server, capture(second, address) as (relay, trace):
                    peers[-1].update(server=address, port=relay)
                    with (
                        running_service(binary, json.dumps(config | {'proxies': proxies}), proxy),
                        udp_socket(timeout=3) as client,
                    ):
                        wait_for_stream(proxy, ready)
                        for ip, target, port in tests:
                            label = f'{prefix}-{mode}'
                            deadline = time.monotonic() + TIMEOUT
                            while time.monotonic() < deadline:
                                try:
                                    if stream_probe(proxy, target, port, b'per-peer reserved', timeout=0.5):
                                        results[f'{label}-tcp-{ip}'] = True
                                        break
                                except (ConnectionError, TimeoutError):
                                    continue
                            else:
                                results[f'{label}-tcp-{ip}'] = False
                            results[f'{label}-udp-{ip}'] = echo_udp(
                                client, proxy, socks_address(target, port), b'per-peer reserved',
                            )
                    for message, kind in (('initiation', '01'), ('transport', '04')):
                        results[f'{prefix}-{mode}-{message}-bytes'] = sorted({
                            header[2:] for direction, header, _ in trace
                            if direction == 'send' and header.startswith(kind)
                        })
    return results
