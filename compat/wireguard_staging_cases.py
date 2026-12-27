"""Hold the second peer's handshake response while its transport queue fills."""

import json
import select
import socket
import time

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from connection_cases import wait_snapshot
from controller_cases import SECRET
from reload_cases import wait_for_controller
from wireguard_cases import (
    FIXTURE_PRIVATE, IPV4, IPV6, LOOPBACK, PUBLIC, SECOND_PRIVATE, SECOND_PUBLIC,
    available_ports, b64, udp_socket, wait_for_wireguard, wireguard_echo,
)


def staged_packets(binary, fixture, running_service, socks_address, options, count, size):
    def echo(private, trace=None):
        if options is not None:
            return amnezia_echo(fixture, options, private=private, udp_trace=trace)
        return wireguard_echo(fixture, private=private, udp_trace=trace)

    events, counters, replies = [], [], []
    with (
        echo(FIXTURE_PRIVATE) as (first, echo4),
        echo(SECOND_PRIVATE, events) as (second, echo6),
        udp_socket(timeout=2) as relay, udp_socket(timeout=2) as server,
        udp_socket() as client,
    ):
        for sock in (relay, server, client):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        server.connect((LOOPBACK, second))
        proxy, controller = available_ports(2, udp=True)
        node = {k: v for k, v in LEGACY_NODE.items() if k not in ('server', 'port', 'public-key')}
        node['peers'] = [
            {'server': LOOPBACK, 'port': first, 'public-key': b64(PUBLIC), 'allowed-ips': [IPV4 + '/32']},
            {'server': LOOPBACK, 'port': relay.getsockname()[1], 'public-key': b64(SECOND_PUBLIC),
             'allowed-ips': [IPV6 + '/128']},
        ]
        if options is not None:
            node['amnezia-wg-option'] = options
        settings = {'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{controller}', 'secret': SECRET,
                    'proxies': [node], 'rules': ['MATCH,Amnezia']}
        with running_service(binary, json.dumps(settings), proxy):
            wait_for_controller(controller)
            # Start the device without establishing a session with the IPv6 peer.
            wait_for_wireguard(proxy, echo4)
            prefix = bytes(3) + socks_address(IPV6, echo6)

            def datagram(index):
                return prefix + bytes([index]) * (size + index)

            client.sendto(datagram(0), (LOOPBACK, proxy))
            init, source = relay.recvfrom(65535)
            if len(init) != (161 if options else 148):
                raise AssertionError('Unexpected WireGuard initiation')
            server.send(init)
            response = server.recv(65535)
            if len(response) != 92 or response[:4] != b'\x02\0\0\0':
                raise AssertionError('Unexpected WireGuard response')
            for i in range(1, count):
                client.sendto(datagram(i), (LOOPBACK, proxy))
                time.sleep(0.003)
            # 先确认这一批都到达了被测程序。只按发送时刻等待，最后几个数据报
            # 可能在放行应答后才进入隧道，实际测试就不再是同一批排队的数据。
            source_port = str(client.getsockname()[1])
            total = sum(size + i for i in range(count))

            def uploaded(state):
                return [entry['upload'] for entry in state['connections'] or []
                        if entry['metadata']['network'] == 'udp'
                        and str(entry['metadata']['sourcePort']) == source_port] == [total]

            wait_snapshot(controller, uploaded)
            sockets = [relay, server, client]
            if select.select(sockets, [], [], 0.12)[0]:
                raise AssertionError('Unexpected packet before handshake completion')
            relay.sendto(response, source)
            # Capture the whole outbound burst first. The fixture can
            # otherwise drop a request before logging its plaintext length.
            frames = []
            while select.select([relay], [], [], 0.15)[0]:
                frame, addr = relay.recvfrom(65535)
                if source != addr or frame[:4] != b'\x04\0\0\0':
                    raise AssertionError('Unexpected WireGuard transport packet')
                counters.append(int.from_bytes(frame[8:16], 'little'))
                frames.append(frame)
                if len(frames) > count:
                    raise AssertionError('Unexpected extra transport packet')
            # Collect a single reply per request, without retransmission.
            # Release them together to test the client's UDP receive buffer.
            batch = []
            for frame in frames:
                server.send(frame)
                batch.append(server.recv(65535))
            for response in batch:
                relay.sendto(response, source)
            while select.select([client], [], [], 0.3)[0]:
                packet, addr = client.recvfrom(65535)
                index = len(packet) - len(prefix) - size
                if addr != (LOOPBACK, proxy) or not 0 <= index < count or packet != datagram(index):
                    raise AssertionError('Unexpected staged UDP reply')
                replies.append(index)
                if len(replies) > count:
                    raise AssertionError('Unexpected extra UDP reply')
            if select.select([relay, server], [], [], 0)[0]:
                raise AssertionError('Unexpected late transport packet')
    received = [int(line.split()[2]) - size for line in events if line.startswith('udp-read ')]
    # Compress only verified consecutive runs, keeping any gaps visible in diffs.
    def sequence(values):
        if values and values == list(range(values[0], values[-1] + 1)):
            return {'first': values[0], 'last': values[-1]}
        return values

    return {'counter': sequence(counters), 'peer': sequence(received), 'reply': sequence(replies)}


def exercise_wireguard_staging(binary, fixture, running_service, socks_address):
    results = {}
    for name, options in [('plain', None), ('legacy', {'s1': 13, 'h1': 31000000}), ('v3', BASE)]:
        for count, size in [(127, 20), (128, 20), (129, 20), (160, 20), (128, 512), (128, 1000)]:
            key = f'wireguard-staging-{name}-{count}-{size}'
            results[key] = staged_packets(binary, fixture, running_service, socks_address, options, count, size)
    return results
