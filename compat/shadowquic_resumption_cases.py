"""ShadowQUIC ticket reuse and peer idle timeouts on loopback."""

from contextlib import ExitStack, contextmanager
import json
from select import select
import socket
from threading import Event, Thread
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowquic_cases import NAME, PASSWORD, USERNAME, VERSIONS
from shadowsocks_cases import StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket


def varint(data, offset):
    size = 1 << (data[offset] >> 6)
    value = int.from_bytes(data[offset:offset + size], "big")
    return value & ((1 << (8 * size - 2)) - 1), offset + size


def long_headers(packet, version):
    # A QUIC datagram may coalesce an Initial and 0-RTT packets.
    while len(packet) > 6 and packet[0] & 128 and int.from_bytes(packet[1:5], "big") == VERSIONS[version]:
        kind = (packet[0] >> 4) & 3
        if version == "v2":
            kind = (kind - 1) % 4
        if kind == 3:  # Retry has no length field.
            yield kind, len(packet)
            return
        pos = 6 + packet[5]
        pos += 1 + packet[pos]
        if kind == 0:
            token, pos = varint(packet, pos)
            pos += token
        length, pos = varint(packet, pos)
        yield kind, length
        packet = packet[pos + length:]


class Flight:
    def __init__(self, upstream, version):
        self.upstream = upstream
        self.version = version
        self.delivered = Event()
        self.hold = 0.03
        self.reset()

    def reset(self):
        self.initial = False
        self.early_bytes = 0
        self.delivered.clear()
        self.before_reply = False
        self.release = None

    def capture(self, packet):
        for kind, length in long_headers(packet, self.version):
            if kind == 0 and not self.initial:
                self.initial = True
                self.release = time.monotonic() + self.hold
            if kind == 1 and self.release is not None:
                self.early_bytes += length

    def origin(self):
        delivered = self.delivered

        class Origin(StreamingOrigin):
            def handle(self):
                self.request.settimeout(4)
                try:
                    if self.request.recv(1, socket.MSG_PEEK):
                        delivered.set()
                        super().handle()
                except (ConnectionError, TimeoutError):
                    pass

        return stream_origin(handler=Origin)


@contextmanager
def relay(flight):
    with udp_socket() as sock:
        stop = Event()
        upstream_ports = set()

        def forward():
            peer = None
            pending = []
            while not stop.is_set():
                # Hold only server replies. Both the client and the origin can
                # send data while the client is still waiting for ServerHello.
                wait = 0.04
                if flight.release is not None:
                    left = flight.release - time.monotonic()
                    if left <= 0:
                        flight.before_reply = flight.delivered.is_set()
                        flight.release = None
                        for reply in pending:
                            sock.sendto(reply, peer)
                        pending.clear()
                    else:
                        wait = min(wait, left)
                if not select([sock], [], [], wait)[0]:
                    continue
                data, source = sock.recvfrom(65535)
                if source[1] in upstream_ports:
                    if source[1] == flight.upstream:
                        if flight.release is not None:
                            pending.append(data)
                        else:
                            sock.sendto(data, peer)
                    continue
                peer = source
                flight.capture(data)
                upstream_ports.add(flight.upstream)
                sock.sendto(data, (LOOPBACK, flight.upstream))

        worker = Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield sock.getsockname()[1]
        finally:
            stop.set()
            worker.join()


def probe(proxy, origin, flight, timeout=4):
    flight.reset()
    try:
        echoed = stream_probe(proxy, LOOPBACK, origin, bytes(range(256)) * 32, timeout=timeout)
    except (ConnectionError, TimeoutError):
        echoed = False
    return {"initial": flight.initial, "early": flight.early_bytes > 0, "echo": echoed}


def observe(client_binary, server_binary, running_service, direction):
    results = {}
    upstream, disabled, fresh, mixed, proxy = available_ports(5, udp=True)
    listeners = [{
        "type": "shadowquic", "name": name, "listen": LOOPBACK, "port": port,
        "users": [{"username": USERNAME, "password": PASSWORD}], "max-idle-time": 450,
        "quic-versions": ["v1", "v2"],
        "jls-upstream": {"addr": f"{LOOPBACK}:9", "sni": NAME}, "zero-rtt": enabled,
    } for name, port, enabled in (("Early", upstream, True), ("Normal", disabled, False), ("Fresh", fresh, True))]
    server = {
        "listeners": listeners, "mixed-port": mixed,
        "rules": [f"IN-USER,{USERNAME},DIRECT", "IN-TYPE,SHADOWQUIC,REJECT", "MATCH,DIRECT"],
    }
    with ExitStack() as stack:
        stack.enter_context(running_service(server_binary, json.dumps(server), mixed))
        ready = stack.enter_context(stream_origin())
        wait_for_stream(mixed, ready)
        nodes, rules, probes = [], [f"DST-PORT,{ready},DIRECT"], {}
        replacements = {"rotate": fresh, "v2-rotate": fresh, "disable": disabled, "v2-disable": disabled}
        for label, enabled, remote in (
            ("both", True, upstream), ("client", True, disabled), ("server", False, upstream),
            ("neither", False, disabled), ("v2", True, upstream), ("rotate", True, upstream),
            ("v2-rotate", True, upstream), ("disable", True, upstream), ("v2-disable", True, upstream),
            ("short-idle", False, disabled),
        ):
            flight = Flight(remote, "v2" if label.startswith("v2") else "v1")
            port = stack.enter_context(relay(flight))
            origin = stack.enter_context(flight.origin())
            nodes.append({
                "type": "shadowquic", "name": label, "server": LOOPBACK, "port": port,
                "username": USERNAME, "password": PASSWORD, "sni": NAME, "zero-rtt": enabled,
                "quic-versions": [flight.version],
            })
            rules.append(f"DST-PORT,{origin},{label}")
            probes[label] = (origin, flight)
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
        for label, (origin, flight) in probes.items():
            if label in replacements:
                # Keep the client's address and SNI unchanged but send the
                # second handshake to a listener with a separate ticket store.
                flight.upstream = replacements[label]
            flight.hold = 0.15
            results[prefix + label + "-retry"] = probe(proxy, origin, flight)
            if label in replacements or label in ("both", "v2"):
                # The request header fits in one packet. More than half of
                # the 8 KiB echo in 0-RTT distinguishes early application data.
                results[prefix + label + "-payload"] = {
                    "sent": flight.early_bytes > 4096, "delivered": flight.before_reply,
                }
            if label in replacements:
                # Allow the handshake and delivery of the new ticket to finish
                # after the early stream has already been rejected.
                time.sleep(0.25)
                results[prefix + label + "-redelivered"] = flight.delivered.is_set()
                results[prefix + label + "-next"] = probe(proxy, origin, flight)
    return results


def exercise_shadowquic_resumption(binary, reference, running_service):
    return (
        observe(binary, reference, running_service, "out")
        | observe(reference, binary, running_service, "in")
    )
