"""ShadowQUIC ticket reuse and peer idle timeouts on loopback."""

from contextlib import ExitStack, contextmanager
import json
from threading import Event, Thread
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowquic_cases import NAME, PASSWORD, USERNAME
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket


def varint(data, offset):
    size = 1 << (data[offset] >> 6)
    value = int.from_bytes(data[offset:offset + size], "big")
    return value & ((1 << (8 * size - 2)) - 1), offset + size


def long_headers(packet):
    # A QUIC v1 datagram may coalesce an Initial and 0-RTT packets.
    while len(packet) > 6 and packet[0] & 128 and packet[1:5] == b"\0\0\0\1":
        kind = (packet[0] >> 4) & 3
        yield kind
        if kind == 3:  # Retry has no length field.
            return
        pos = 6 + packet[5]
        pos += 1 + packet[pos]
        if kind == 0:
            token, pos = varint(packet, pos)
            pos += token
        length, pos = varint(packet, pos)
        packet = packet[pos + length:]


@contextmanager
def relay(upstream):
    with udp_socket(timeout=0.04) as sock:
        stop = Event()
        seen = set()

        def forward():
            peer = None
            while not stop.is_set():
                try:
                    data, source = sock.recvfrom(65535)
                except TimeoutError:
                    continue
                if source == (LOOPBACK, upstream):
                    if peer:
                        sock.sendto(data, peer)
                    continue
                peer = source
                headers = set(long_headers(data))
                if 0 in headers and 0 not in seen:
                    # Give the client time to open a stream before the first
                    # server flight returns, even on a fast loopback interface.
                    time.sleep(0.03)
                seen.update(headers)
                sock.sendto(data, (LOOPBACK, upstream))

        worker = Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield sock.getsockname()[1], seen
        finally:
            stop.set()
            worker.join()


def probe(proxy, origin, seen, timeout=4):
    seen.clear()
    try:
        echoed = stream_probe(proxy, LOOPBACK, origin, b"resume", timeout=timeout)
    except (ConnectionError, TimeoutError):
        echoed = False
    return {"initial": 0 in seen, "early": 1 in seen, "echo": echoed}


def observe(client_binary, server_binary, running_service, direction):
    results = {}
    upstream, disabled, mixed, proxy = available_ports(4, udp=True)
    listeners = [{
        "type": "shadowquic", "name": name, "listen": LOOPBACK, "port": port,
        "users": [{"username": USERNAME, "password": PASSWORD}], "max-idle-time": 450,
        "jls-upstream": {"addr": f"{LOOPBACK}:9", "sni": NAME}, "zero-rtt": enabled,
    } for name, port, enabled in (("Early", upstream, True), ("Normal", disabled, False))]
    server = {"listeners": listeners, "mixed-port": mixed, "rules": ["MATCH,DIRECT"]}
    with ExitStack() as stack:
        stack.enter_context(running_service(server_binary, json.dumps(server), mixed))
        ready = stack.enter_context(stream_origin())
        wait_for_stream(mixed, ready)
        nodes, rules, probes = [], [f"DST-PORT,{ready},DIRECT"], {}
        for label, enabled, remote in (
            ("both", True, upstream), ("client", True, disabled), ("server", False, upstream),
            ("neither", False, disabled), ("short-idle", False, disabled),
        ):
            port, seen = stack.enter_context(relay(remote))
            origin = stack.enter_context(stream_origin())
            nodes.append({
                "type": "shadowquic", "name": label, "server": LOOPBACK, "port": port,
                "username": USERNAME, "password": PASSWORD, "sni": NAME, "zero-rtt": enabled,
            })
            rules.append(f"DST-PORT,{origin},{label}")
            probes[label] = (origin, seen)
        client = {"proxies": nodes, "mixed-port": proxy, "rules": rules + ["MATCH,REJECT"]}
        stack.enter_context(running_service(client_binary, json.dumps(client), proxy))
        wait_for_stream(proxy, ready)
        prefix = f"shadowquic-resumption-{direction}-"
        for label, args in probes.items():
            results[prefix + label + "-first"] = probe(proxy, *args)
        # The listener expires after 450 ms. The client applies a 5 s floor
        # to the advertised timeout and still uses the old connection at 1 s.
        deadline = time.monotonic() + 5.7
        time.sleep(1.15)
        results[prefix + "short-idle-retry"] = probe(proxy, *probes.pop("short-idle"), timeout=1.5)
        time.sleep(max(0, deadline - time.monotonic()))
        for label, args in probes.items():
            results[prefix + label + "-retry"] = probe(proxy, *args)
    return results


def exercise_shadowquic_resumption(binary, reference, running_service):
    return (
        observe(binary, reference, running_service, "out")
        | observe(reference, binary, running_service, "in")
    )
