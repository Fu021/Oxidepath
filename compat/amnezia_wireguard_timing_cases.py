from contextlib import contextmanager
import json
import select
import socket
import struct
from threading import Event, Thread
import time

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from udp_cases import udp_socket, wait_for_udp
from wireguard_cases import IPV4, capture_datagrams, echo_udp, wait_for_wireguard


INITIATION_HEADER = 31000000
BASE = {'version': 3, 'h1': INITIATION_HEADER, 's1': 13}


def observe_retries(binary, running_service, socks_address, options, total):
    node = LEGACY_NODE | {'amnezia-wg-option': BASE | options}
    times = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, udp_socket() as ready_udp:
        peer.bind((LOOPBACK, 0))
        proxy, = available_ports(1, udp=True)
        settings = {
            'mixed-port': proxy,
            'proxies': [node | {'port': peer.getsockname()[1]}],
            'rules': [f'DST-PORT,{ready_udp.getsockname()[1]},DIRECT', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket() as readiness, udp_socket() as sender:
            wait_for_udp(readiness, proxy, ready_udp, socks_address(*ready_udp.getsockname()))
            probe = b'\0\0\0' + socks_address(IPV4, 5151) + b'retry probe'
            peer.settimeout(0.25)
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                if not times:
                    sender.sendto(probe, (LOOPBACK, proxy))
                try:
                    frame = peer.recv(65535)
                except TimeoutError:
                    continue
                if len(frame) == 161 and struct.unpack_from('<I', frame, 13)[0] == INITIATION_HEADER:
                    if not times:
                        deadline = time.monotonic() + total
                    times.append(time.monotonic())
    return [later - earlier for earlier, later in zip(times, times[1:])], len(times)


def observe_session_rekey(binary, fixture, running_service, socks_address, ready, options):
    node = LEGACY_NODE | {'amnezia-wg-option': BASE | options}
    with amnezia_echo(fixture, BASE) as (upstream, echo), capture_datagrams(upstream) as (endpoint, trace):
        proxy, = available_ports(1, udp=True)
        settings = {
            'mixed-port': proxy,
            'proxies': [node | {'port': endpoint}],
            'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=2) as sender:
            wait_for_stream(proxy, ready)
            wait_for_wireguard(proxy, echo)
            before = len(trace)
            time.sleep(1.35)
            probe_ok = echo_udp(sender, proxy, socks_address(IPV4, echo), b'timing test')
            stop = time.monotonic() + 0.8
            while time.monotonic() < stop:
                if any(
                    direction == 'out' and len(frame) == 161 and struct.unpack_from('<I', frame, 13)[0] == INITIATION_HEADER
                    for direction, frame in trace[before:]
                ):
                    return {'probe': probe_ok, 'rekey': True}
                time.sleep(0.02)
            return {'probe': probe_ok, 'rekey': False}


def observe_keepalive(binary, fixture, running_service, socks_address, ready):
    options = BASE | {'keepalive-timeout': '1'}
    node = LEGACY_NODE | {'amnezia-wg-option': options}
    with amnezia_echo(fixture, BASE) as (upstream, echo), capture_datagrams(upstream) as (endpoint, trace):
        proxy, = available_ports(1, udp=True)
        settings = {
            'mixed-port': proxy,
            'proxies': [node | {'port': endpoint}],
            'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=2) as sender:
            wait_for_stream(proxy, ready)
            target = socks_address(IPV4, echo)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if echo_udp(sender, proxy, target, b'initial UDP'):
                    break
            else:
                raise RuntimeError('v3 UDP session did not become ready')
            time.sleep(1.3)
            result = echo_udp(sender, proxy, target, b'custom keepalive')
            start = len(trace)
            now = time.monotonic()
            while time.monotonic() - now < 1.8:
                if any(
                    direction == 'out' and len(frame) == 32 and frame[:4] == b'\x04\0\0\0'
                    for direction, frame in trace[start:]
                ):
                    elapsed = time.monotonic() - now
                    return {'relay': result, 'keepalive': 0.75 <= elapsed < 1.65}
                time.sleep(0.02)
            return {'relay': result, 'keepalive': False}


def observe_exhaustion(binary, running_service, socks_address, attempts, early):
    """Counts initiations before and after a second packet, sent after or before the device gives up."""
    node = LEGACY_NODE | {'amnezia-wg-option': BASE | {'rekey-timeout': '1', 'max-handshake-attempts': attempts}}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, udp_socket() as ready_udp:
        peer.bind((LOOPBACK, 0))
        peer.settimeout(0.1)
        proxy, = available_ports(1, udp=True)
        settings = {
            'mixed-port': proxy,
            'proxies': [node | {'port': peer.getsockname()[1]}],
            'rules': [f'DST-PORT,{ready_udp.getsockname()[1]},DIRECT', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket() as readiness, udp_socket() as sender:
            wait_for_udp(readiness, proxy, ready_udp, socks_address(*ready_udp.getsockname()))
            probe = b'\0\0\0' + socks_address(IPV4, 5151) + b'exhaustion probe'

            def initiations(resend, until):
                times = []
                begin = time.monotonic()
                while not until(begin, times):
                    if resend and not times:
                        sender.sendto(probe, (LOOPBACK, proxy))
                    try:
                        frame = peer.recv(65535)
                    except TimeoutError:
                        continue
                    if len(frame) == 161 and struct.unpack_from('<I', frame, 13)[0] == INITIATION_HEADER:
                        times.append(time.monotonic())
                return begin, times

            def quiet(begin, times):
                now = time.monotonic()
                return (times and now - times[-1] > 2.5) or (not times and now - begin > 5)

            if early:
                # The last retry has gone out; the device gives up one rekey timeout later.
                total = int(attempts) + 2
                _, first = initiations(True, lambda begin, times: len(times) >= total or time.monotonic() - begin > 12)
                time.sleep(0.4)
            else:
                _, first = initiations(True, quiet)
            sender.sendto(probe, (LOOPBACK, proxy))
            begin, second = initiations(False, quiet)
            return {
                'first': len(first),
                'second': len(second),
                'second-immediate': bool(second) and second[0] - begin < 0.3,
            }


def initiation(frame):
    return len(frame) == 161 and struct.unpack_from('<I', frame, 13)[0] == INITIATION_HEADER


@contextmanager
def first_handshake_only(endpoint):
    """Relays with timestamps but drops every initiation after the first one."""
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as inbound,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outbound,
    ):
        inbound.bind((LOOPBACK, 0))
        outbound.connect((LOOPBACK, endpoint))
        trace = []
        stopped = Event()

        def relay():
            peer, passed = None, 0
            while not stopped.is_set():
                ready, _, _ = select.select([inbound, outbound], [], [], 0.05)
                for sock in ready:
                    if sock is inbound:
                        packet, peer = inbound.recvfrom(65535)
                        trace.append((time.monotonic(), 'out', packet))
                        if initiation(packet):
                            passed += 1
                            if passed > 1:
                                continue
                        outbound.send(packet)
                    elif peer is not None:
                        packet = outbound.recv(65535)
                        trace.append((time.monotonic(), 'in', packet))
                        inbound.sendto(packet, peer)

        worker = Thread(target=relay, daemon=True)
        worker.start()
        try:
            yield inbound.getsockname()[1], trace
        finally:
            stopped.set()
            worker.join()


def observe_key_expiry(binary, fixture, running_service, socks_address, ready, reject, age):
    """Sends data once the first session reaches a given age, with every later handshake dropped."""
    node = LEGACY_NODE | {'amnezia-wg-option': BASE | {'reject-after-time': reject, 'rekey-timeout': '1'}}
    with amnezia_echo(fixture, BASE) as (upstream, echo), first_handshake_only(upstream) as (endpoint, trace):
        proxy, = available_ports(1, udp=True)
        settings = {
            'mixed-port': proxy,
            'proxies': [node | {'port': endpoint}],
            'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=1) as sender:
            wait_for_stream(proxy, ready)
            target = socks_address(IPV4, echo)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if echo_udp(sender, proxy, target, b'initial UDP'):
                    break
            else:
                raise RuntimeError('v3 UDP session did not become ready')
            established = next(at for at, direction, _ in trace if direction == 'in')
            time.sleep(max(0, established + age - time.monotonic()))
            start = len(trace)
            sent = time.monotonic()
            echoed = echo_udp(sender, proxy, target, b'expiry probe')
            time.sleep(max(0, sent + 1.2 - time.monotonic()))
            later = trace[start:]
            return {
                'echo': echoed,
                'transport': any(d == 'out' and f[:4] == b'\x04\0\0\0' and len(f) > 32 for _, d, f in later),
                'initiation': any(d == 'out' and initiation(f) and at - sent < 0.5 for at, d, f in later),
            }


def exercise_amnezia_wireguard_timing(binary, fixture, running_service, check_config, socks_address):
    observed = {}
    for label, options, duration, tolerance in (
        ('fast', {'rekey-timeout': '1', 'max-handshake-attempts': '1'}, 4.5, (0.85, 1.6)),
        ('slow', {'rekey-timeout': '6'}, 7.3, (5.85, 6.6)),
    ):
        gaps, attempts = observe_retries(binary, running_service, socks_address, options, duration)
        minimum, maximum = tolerance
        observed[label] = {
            'attempts': attempts,
            'interval': bool(gaps) and all(minimum <= gap < maximum for gap in gaps),
        }
    invalid = {'rekey-timeout': 'invalid'}
    node = LEGACY_NODE | {'amnezia-wg-option': BASE | invalid}
    _, attempts = observe_retries(binary, running_service, socks_address, invalid, 1.5)
    observed['invalid'] = {
        'config': check_config(binary, json.dumps({'proxies': [node]})),
        'attempts': attempts,
    }
    with stream_origin() as ready:
        for label in ('rekey-after-time', 'reject-after-time'):
            options = {label: '1', 'rekey-timeout': '1'}
            observed[label] = observe_session_rekey(
                binary, fixture, running_service, socks_address, ready, options,
            )
        observed['keepalive-timeout'] = observe_keepalive(
            binary, fixture, running_service, socks_address, ready,
        )
        for label, reject, age, rounds in (
            ('3-before', '3', 2.0, 1),
            ('3-after', '3', 3.6, 1),
            ('range-before', '1-4', 2.5, 4),
            ('range-after', '1-4', 4.6, 1),
        ):
            results = [
                observe_key_expiry(binary, fixture, running_service, socks_address, ready, reject, age)
                for _ in range(rounds)
            ]
            observed[f'expiry-{label}'] = results[0] if rounds == 1 else results
    for attempts in ('1', '3'):
        for timing, early in (('before-give-up', True), ('after-give-up', False)):
            observed[f'exhaustion-{timing}-{attempts}'] = observe_exhaustion(
                binary, running_service, socks_address, attempts, early,
            )

    return {f'wireguard-amnezia-v3-timing-{label}': value for label, value in observed.items()}
