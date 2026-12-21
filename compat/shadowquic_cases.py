"""Fixed-reference ShadowQUIC TCP, UDP and JLS authentication observations."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from threading import Thread
import json
import socketserver
import struct
import subprocess
import time
from pathlib import Path

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowquic_relay import FixedBit, relay
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from udp_cases import round_trip, udp_socket, wait_for_udp


USERNAME = "shadowquic-fixture"
PASSWORD = "shadowquic-loopback-secret"
NAME = "upstream.shadowquic.invalid"
TARGET = "target.shadowquic.invalid"
REJECT = "wrong-credential.shadowquic.invalid"


VERSIONS = {"v1": 1, "v2": 0x6B3343CF}


class Negotiation(socketserver.BaseRequestHandler):
    def handle(self):
        data, udp = self.request
        if len(data) < 1200 or not data[0] & 0x80:
            return
        version = int.from_bytes(data[1:5], "big")
        if version not in VERSIONS.values():
            return
        destination_end = 6 + data[5]
        source_end = destination_end + 1 + data[destination_end]
        self.server.received.add(version)
        if self.server.label == "silent-upstream":
            return
        header = b"\xc0\0\0\0\0" + data[destination_end:source_end] + data[5:destination_end]
        offered = VERSIONS[self.server.supported].to_bytes(4, "big")
        if self.server.label in ("invalid-first", "partial-list"):
            udp.sendto(header + offered + b"\xff", self.client_address)
        if self.server.label in ("invalid-first", "original-listed"):
            udp.sendto(header + offered + data[1:5], self.client_address)
        if self.server.label not in ("partial-list", "original-listed"):
            udp.sendto(header + offered, self.client_address)


def core_name(binary):
    """内部连接的进程名取内核自身名称：mihomo 为 `mihomo`，Oxidepath 为 `oxidepath`。"""
    return "mihomo" if "mihomo" in Path(binary).name else "oxidepath"


@contextmanager
def negotiation_upstream(label, supported):
    with socketserver.UDPServer((LOOPBACK, 0), Negotiation) as server:
        server.label = label
        server.supported = supported
        server.received = set()
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def observe_versions(binary, server_binary, running_service, node, origin, ready):
    results = {}
    for label, first, supported in (
        ("switch-v1", "v2", "v1"),
        ("switch-v2", "v1", "v2"),
        ("silent-upstream", "v2", "v1"),
        ("no-common", "v1", "v2"),
        ("partial-list", "v2", "v1"),
        ("original-listed", "v1", "v2"),
        ("invalid-first", "v2", "v1"),
    ):
        with negotiation_upstream(label, supported) as upstream:
            listen, proxy, controller, listener_api, listener_ready = available_ports(5, udp=True)
            server = {
                "mixed-port": listener_ready, "external-controller": f"{LOOPBACK}:{listener_api}", "secret": SECRET,
                "listeners": [{
                    "name": "Ingress", "type": "shadowquic", "listen": LOOPBACK, "port": listen,
                    "users": [{"username": USERNAME, "password": PASSWORD}], "quic-versions": [supported],
                    "jls-upstream": {"addr": f"{LOOPBACK}:{upstream.server_address[1]}", "sni": NAME},
                }],
                "rules": ["MATCH,DIRECT"],
            }
            versions = [first] if label == "no-common" else [first, supported]
            client = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [node | {"port": listen, "quic-versions": versions}],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            with (
                running_service(server_binary, json.dumps(server), listener_ready),
                running_service(binary, json.dumps(client), proxy),
            ):
                wait_for_controller(listener_api)
                wait_for_controller(controller)
                # Confirm forwarding on a separate TCP connection before the
                # first QUIC datagram. Neither controller probes the data path.
                wait_for_stream(listener_ready, ready)
                wait_for_stream(proxy, ready)
                prefix = f"shadowquic-version-{label}-"
                silent = label in ("silent-upstream", "partial-list", "original-listed")
                try:
                    results[prefix + "connected"] = stream_probe(
                        proxy, LOOPBACK, origin, b"quic version", timeout=1 if silent else 5,
                    )
                except (ConnectionError, TimeoutError):
                    results[prefix + "connected"] = False
                results[prefix + "forwarded"] = VERSIONS[first] in upstream.received
    return results


def confirm_forwarding(upstream, peer, client, address):
    # mihomo writes the triggering reply before it promotes the mapping.
    # The same reader must finish that transition before relaying another reply.
    upstream.sendto(b"forward-ready", peer)
    assert client.recvfrom(65535) == (b"forward-ready", address)


def observe_paths(binary, running_service, listener):
    results = {}
    with udp_socket(timeout=1) as upstream, udp_socket(timeout=1) as client:
        port, mixed, api = available_ports(3, udp=True)
        server = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
            "listeners": [listener | {
                "port": port, "jls-upstream": {"addr": f"{LOOPBACK}:{upstream.getsockname()[1]}", "sni": NAME},
            }],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(server), mixed):
            wait_for_controller(api)
            address = (LOOPBACK, port)
            prefix = "shadowquic-inbound-path-"
            short = b"\x40unknown-short-header"
            other = b"\x00short-header"
            probe = b"\xc0\x1a\x2a\x3a\x4a\x08targetid\x08sourceid"
            client.sendto(short, address)
            try:
                payload, peer = upstream.recvfrom(65535)
            except TimeoutError:
                results[prefix + "forwarded"] = False
                return results
            results[prefix + "forwarded"] = payload == short
            upstream.sendto(b"first", peer)
            results[prefix + "first-reply"] = client.recvfrom(65535) == (b"first", address)
            client.sendto(probe, address)
            packet, tentative = upstream.recvfrom(65535)
            results[prefix + "tentative"] = packet == probe and tentative != peer
            client.sendto(other, address)
            results[prefix + "reused"] = upstream.recvfrom(65535) == (other, peer)
            upstream.sendto(b"second", peer)
            results[prefix + "second-reply"] = client.recvfrom(65535) == (b"second", address)
            confirm_forwarding(upstream, peer, client, address)
            client.sendto(probe, address)
            results[prefix + "promoted"] = upstream.recvfrom(65535) == (probe, peer)
    return results


class SplitHello:
    release = None

    def __init__(self, upstream):
        self.upstream = upstream
        self.packets = []
        self.replied = False

    def capture(self, packet):
        if len(self.packets) == 1:
            time.sleep(0.08)
        if len(self.packets) < 2:
            self.packets.append(packet)
        return True

    def capture_reply(self, packet):
        self.replied = True


def observe_split_hello(binary, reference, running_service):
    results = {}
    for version in ("v1", "v2"):
        upstream, mixed, proxy = available_ports(3, udp=True)
        with udp_socket(timeout=0.5) as fallback, stream_origin() as ready:
            flight = SplitHello(upstream)
            valid = SplitHello(upstream)
            listener = {
                "type": "shadowquic", "name": "Ingress", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": USERNAME, "password": PASSWORD}], "quic-versions": [version],
                "jls-upstream": {"addr": f"{LOOPBACK}:{fallback.getsockname()[1]}", "sni": NAME},
            }
            server = {"listeners": [listener], "mixed-port": mixed, "rules": ["MATCH,DIRECT"]}
            with (
                running_service(binary, json.dumps(server), mixed),
                relay(flight) as via, relay(valid) as accepted, stream_origin() as origin,
            ):
                wait_for_stream(mixed, ready)
                node = {
                    "type": "shadowquic", "name": "Relay", "server": LOOPBACK, "port": accepted,
                    "sni": NAME, "username": USERNAME, "password": PASSWORD, "quic-versions": [version],
                }
                client = {
                    "mixed-port": proxy,
                    "proxies": [node, node | {"name": "Wrong", "port": via, "password": "incorrect"}],
                    "rules": [f"DST-PORT,{ready},DIRECT", f"DOMAIN,{REJECT},Wrong", "MATCH,Relay"],
                }
                with running_service(reference, json.dumps(client), proxy):
                    wait_for_stream(proxy, ready)
                    echoed = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
                    rejected = rejects(proxy, REJECT, origin)
                    packets = []
                    try:
                        for _ in range(2):
                            packets.append(fallback.recvfrom(65535)[0])
                    except TimeoutError:
                        pass
                    results[f"shadowquic-inbound-split-{version}"] = {
                        "echo": echoed and len(valid.packets) == 2,
                        "rejected": rejected,
                        "forwarded": len(packets) == 2 and packets == flight.packets,
                        "silent": not flight.replied,
                    }
    return results


def observe_fallback(binary, reference, running_service, listener):
    results = {}
    # Arbitrary version with length-prefixed destination and source connection IDs.
    packet = b"\xc0\x1a\x2a\x3a\x4a\x08targetid\x08sourceid"
    negotiation = b"\xc0\0\0\0\0\x08sourceid\x08targetid\0\0\0\1"
    with udp_socket(timeout=1) as upstream, udp_socket(timeout=1) as client:
        hop, hop_api = available_ports(2, udp=True)
        hop_config = {
            "mixed-port": hop, "external-controller": f"{LOOPBACK}:{hop_api}",
            "secret": SECRET, "rules": ["MATCH,DIRECT"],
        }
        with running_service(reference, json.dumps(hop_config), hop):
            wait_for_controller(hop_api)
            for label, options, policy in (
                ("rule", {}, "REJECT"),
                ("inner", {}, "REJECT"),
                ("proxy", {"proxy": "Hop"}, "REJECT"),
                ("limited", {"rate-limit": 8}, "DIRECT"),
                ("reject", {"proxy": "REJECT"}, "DIRECT"),
            ):
                port, mixed, api = available_ports(3, udp=True)
                server = {
                    "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                    "listeners": [listener | {
                        "port": port,
                        "jls-upstream": {"addr": f"{LOOPBACK}:{upstream.getsockname()[1]}", "sni": NAME} | options,
                    }],
                    "proxies": [{"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": hop, "udp": True}],
                    "rules": ([f"AND,((IN-TYPE,INNER),(PROCESS-NAME,{core_name(binary)})),DIRECT"] if label == "inner" else [])
                    + [f"MATCH,{policy}"],
                }
                with running_service(binary, json.dumps(server), mixed):
                    wait_for_controller(api)
                    address = (LOOPBACK, port)
                    prefix = f"shadowquic-inbound-fallback-{label}-"
                    if label == "inner":
                        for kind, header in (("fixed-bit-clear", b"\x80\0\0\0\1"), ("version-zero", b"\xc0\0\0\0\0")):
                            client.sendto(header + packet[5:], address)
                            try:
                                results[prefix + kind] = upstream.recvfrom(65535)[0] == header + packet[5:]
                            except TimeoutError:
                                results[prefix + kind] = False
                    initial = packet.ljust(1200, b"\0")
                    client.sendto(initial, address)
                    try:
                        received, peer = upstream.recvfrom(65535)
                    except TimeoutError:
                        results[prefix + "forwarded"] = False
                        continue
                    results[prefix + "forwarded"] = received == initial
                    if label in ("inner", "proxy"):
                        state = wait_snapshot(api, lambda state: any(
                            item["upload"] == len(initial) for item in state["connections"] or []
                        ))
                        item = next(item for item in state["connections"] if item["upload"] == len(initial))
                        results[prefix + "metadata"] = {
                            key: item["metadata"][key] for key in (
                                "network", "type", "sourceIP", "sourcePort", "inboundIP", "inboundPort",
                                "inboundName", "process", "specialProxy",
                            )
                        }
                        if results[prefix + "metadata"]["process"] == core_name(binary):
                            results[prefix + "metadata"]["process"] = "<core>"
                    upstream.sendto(negotiation, peer)
                    results[prefix + "returned"] = client.recvfrom(65535) == (negotiation, address)
                    client.sendto(initial, address)
                    try:
                        results[prefix + "reused"] = upstream.recvfrom(65535) == (initial, peer)
                    except TimeoutError:
                        results[prefix + "reused"] = False
                    if label == "limited":
                        client.sendto(initial, address)
                        try:
                            upstream.recvfrom(65535)
                            results[prefix + "third"] = True
                        except TimeoutError:
                            results[prefix + "third"] = False
                        upstream.sendto(negotiation.ljust(1452, b"\0"), peer)
                        try:
                            client.recvfrom(65535)
                            results[prefix + "large-reply"] = True
                        except TimeoutError:
                            results[prefix + "large-reply"] = False
                    if label == "proxy":
                        def uses_hop(state):
                            return any(
                                item["metadata"]["destinationPort"] == str(upstream.getsockname()[1])
                                for item in state["connections"] or []
                            )

                        results[prefix + "uses-hop"] = uses_hop(wait_snapshot(hop_api, uses_hop))
                        client.sendto(packet[:-1] + b"2", address)
                        other, other_peer = upstream.recvfrom(65535)
                        results[prefix + "isolated"] = other == packet[:-1] + b"2" and other_peer != peer
                        # A non-negotiation reply promotes the original mapping.
                        upstream.sendto(b"upstream", peer)
                        results[prefix + "response"] = client.recvfrom(65535) == (b"upstream", address)
                        confirm_forwarding(upstream, peer, client, address)
                        client.sendto(b"\x40follow-up", address)
                        results[prefix + "promoted"] = upstream.recvfrom(65535) == (b"\x40follow-up", peer)
    return results


class ReplyAfterEof(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        received = bytearray()
        try:
            while packet := self.request.recv(4096):
                received.extend(packet)
            self.request.sendall(received)
        except OSError:
            pass


def observe_frame_limit(results, prefix, limit, sender, proxy, origin, address):
    if limit is None:
        payload = b"shadowquic send only"
        sender.sendto(b"\0\0\0" + address + payload, (LOOPBACK, proxy))
        received, peer = origin.recvfrom(65535)
        results[prefix + "request"] = received == payload
        origin.sendto(received, peer)
        try:
            sender.recvfrom(65535)
            results[prefix + "reply"] = True
        except TimeoutError:
            results[prefix + "reply"] = False
        sender.sendto(b"\0\0\0" + address + payload, (LOOPBACK, proxy))
        received, new_peer = origin.recvfrom(65535)
        results[prefix + "next-request"] = received == payload and new_peer != peer
        return

    peer = wait_for_udp(sender, proxy, origin, address)
    for size in (limit, limit + 1):
        try:
            results[prefix + str(size)] = round_trip(sender, proxy, origin, address, address, bytes(size)) == peer
        except TimeoutError:
            results[prefix + str(size)] = False
    results[prefix + "reuse-target-socket"] = round_trip(sender, proxy, origin, address, address) == peer


def bandwidth_config(binary, check_config):
    node = {"name": "Relay", "type": "shadowquic", "server": LOOPBACK, "port": 443}
    results = {}
    for field, samples in (
        ("cwnd", (("null", None), ("hex", "0x20"), ("float", 16.75), ("invalid", "32 packets"))),
        ("up", (("null", None), ("float", 1.5), ("text", "unlimited"), ("bool", True))),
        ("down", (("number", 8), ("bytes", "2 MBps"), ("list", [8]))),
    ):
        for label, value in samples:
            results[f"shadowquic-config-{field}-{label}"] = check_config(
                binary, json.dumps({"proxies": [node | {field: value}]}),
            )
    return results


def bandwidth_pacing(binary, reference, running_service, *, server_binary=None):
    # Keep the reverse direction fast so that only the sender under test can
    # trigger the pacing threshold. A warm-up exchange allows the optional
    # negotiation to finish before the larger transfer.
    inbound = server_binary is not None
    results = {}
    payload = bytes(range(256)) * 768
    with stream_origin() as origin, stream_origin() as ready:
        for label, up, down in (("local", 1, 20), ("remote", 20, 1), ("auto", 1, 20)):
            tx, rx = {"up": up, "down": 200}, {"up": 200, "down": down}
            client_rates, server_rates = (rx, tx) if inbound else (tx, rx)
            if label == "auto":
                server_rates.update({"down": 0, "ignore-client-bandwidth": True})
            upstream, listener, proxy = available_ports(3, udp=True)
            server = {
                "mixed-port": listener,
                "listeners": [{
                    "name": "Ingress", "type": "shadowquic", "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": USERNAME, "password": PASSWORD}],
                    "jls-upstream": {"addr": f"{LOOPBACK}:9", "sni": NAME},
                } | server_rates],
                "rules": ["MATCH,DIRECT"],
            }
            client = {
                "mixed-port": proxy,
                "proxies": [{
                    "name": "Relay", "type": "shadowquic", "server": LOOPBACK, "port": upstream,
                    "username": USERNAME, "password": PASSWORD, "sni": NAME,
                } | client_rates],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            with (
                running_service(server_binary or reference, json.dumps(server), listener),
                running_service(binary, json.dumps(client), proxy),
            ):
                wait_for_stream(listener, ready)
                wait_for_stream(proxy, ready)
                assert stream_probe(proxy, LOOPBACK, origin, b"ready")
                start = time.monotonic()
                forwarded = stream_probe(proxy, LOOPBACK, origin, payload, timeout=6)
                elapsed = time.monotonic() - start
                results[f"shadowquic-pacing-{label}"] = {"forwarded": forwarded, "paced": 0.9 <= elapsed < 3.8}
    return results


def exercise_shadowquic(binary, reference, running_service, check_config, socks_address, *, server_binary=None):
    results = {}
    node = {
        "name": "Relay", "type": "shadowquic", "server": LOOPBACK, "port": 443,
        "username": USERNAME, "password": PASSWORD, "sni": NAME,
    }
    if server_binary is None:
        results.update(bandwidth_config(binary, check_config))
        for label, options in (
            ("default", {}), ("empty-credentials", {"username": "", "password": ""}),
            ("v1", {"quic-versions": ["v1"]}), ("v2", {"quic-versions": ["v2"]}),
            ("unknown-version", {"quic-versions": ["v7"]}),
            ("versions-alias", {"quic-versions": ["1", "2"]}),
            ("disabled-udp", {"udp": False}),
        ):
            results[f"shadowquic-config-{label}"] = check_config(binary, json.dumps({"proxies": [node | options]}))
    with (
        stream_origin() as origin, stream_origin("::1") as origin6, stream_origin() as ready,
        stream_origin(handler=ReplyAfterEof) as half_close,
        udp_socket(timeout=2) as target4, udp_socket("::1", timeout=2) as target6, udp_socket(timeout=1) as fallback,
    ):
        results.update(observe_versions(binary, server_binary or reference, running_service, node, origin, ready))
        results.update(bandwidth_pacing(binary, reference, running_service, server_binary=server_binary))
        modes = (
            ("native", {}, {}),
            ("bandwidth", {"up": "8 Mbps", "down": "16 Mbps"}, {"up": "12 Mbps", "down": "10 Mbps"}),
            ("stream", {"udp-over-stream": True, "udp": False}, {}),
            ("dialer", {"dialer-proxy": "Hop"}, {}),
            ("v2", {"quic-versions": ["v2"], "alpn": ["test"]}, {"quic-versions": ["v2"], "alpn": ["test"]}),
            ("frame-limit-server", {}, {"max-datagram-frame-size": 512}),
            ("frame-limit-client", {"max-datagram-frame-size": 512}, {}),
            ("frame-limit-send-only", {"max-datagram-frame-size": -1}, {}),
        )
        # Frame overhead is 3 bytes, the context ID takes 2 and the echo adds 5.
        frame_limit_probes = {"frame-limit-server": 507, "frame-limit-client": 502, "frame-limit-send-only": None}
        for label, client_options, server_options in modes:
            upstream, listener, proxy, controller, listener_api = available_ports(5, udp=True)
            relay = node | client_options | {"port": upstream}
            server = {
                "mixed-port": listener, "external-controller": f"{LOOPBACK}:{listener_api}", "secret": SECRET,
                "listeners": [{
                    "name": "ShadowIngress", "type": "shadowquic", "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": USERNAME, "password": PASSWORD}],
                    "jls-upstream": {"addr": f"{LOOPBACK}:{fallback.getsockname()[1]}", "sni": NAME},
                } | server_options],
                "hosts": {TARGET: LOOPBACK, REJECT: LOOPBACK},
                "rules": [
                    f"DST-PORT,{fallback.getsockname()[1]},DIRECT",
                    f"AND,((IN-NAME,ShadowIngress),(IN-TYPE,SHADOWQUIC),(IN-USER,{USERNAME})),DIRECT",
                    "MATCH,REJECT",
                ],
            }
            client = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [relay, relay | {"name": "Wrong", "password": "incorrect"}],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", f"DOMAIN,{REJECT},Wrong", "MATCH,Relay"],
            }
            hop = nullcontext()
            if label == "dialer":
                first, first_api = available_ports(2, udp=True)
                first_config = {
                    "mixed-port": first, "external-controller": f"{LOOPBACK}:{first_api}",
                    "secret": SECRET, "rules": ["MATCH,DIRECT"],
                }
                hop = running_service(reference, json.dumps(first_config), first)
                client["proxies"].append({"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True})
            with (
                hop,
                running_service(server_binary or reference, json.dumps(server), listener),
                running_service(binary, json.dumps(client), proxy),
                udp_socket(timeout=3) as first, udp_socket(timeout=3) as second,
            ):
                wait_for_controller(controller)
                wait_for_controller(listener_api)
                wait_for_stream(proxy, ready)
                prefix = f"shadowquic-{label}-"
                addr4 = socks_address(*target4.getsockname())
                if label in frame_limit_probes:
                    observe_frame_limit(results, prefix, frame_limit_probes[label], first, proxy, target4, addr4)
                    continue
                view = request(controller, "/proxies/Relay")["body"]
                results[prefix + "view"] = {field: view.get(field) for field in ("type", "udp", "uot")}
                results[prefix + "tcp-domain"] = stream_probe(proxy, TARGET, origin, STREAM_PAYLOAD)
                results[prefix + "tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"shadowquic-v6")
                results[prefix + "tcp-half-close"] = stream_probe(proxy, LOOPBACK, half_close, b"reply-after-eof", half_close=True)
                with ThreadPoolExecutor(max_workers=3) as workers:
                    parallel = [workers.submit(stream_probe, proxy, LOOPBACK, origin, bytes([i]) * 8192) for i in range(3)]
                    results[prefix + "tcp-concurrent"] = all(future.result() for future in parallel)
                addr6 = socks_address(*target6.getsockname()[:2])
                peer = wait_for_udp(first, proxy, target4, addr4)
                results[prefix + "udp-ipv6"] = round_trip(first, proxy, target6, addr6, addr6)[0] == "::1"
                results[prefix + "udp-empty"] = round_trip(first, proxy, target4, addr4, addr4, b"") == peer
                try:
                    results[prefix + "udp-large"] = round_trip(first, proxy, target4, addr4, addr4, bytes(3000)) == peer
                except TimeoutError:
                    results[prefix + "udp-large"] = False
                results[prefix + "udp-isolated"] = wait_for_udp(second, proxy, target4, addr4) != peer
                if label == "dialer":
                    def uses_dialer(state):
                        return any(
                            item["metadata"]["network"] == "udp"
                            and item["metadata"]["destinationPort"] == str(upstream)
                            for item in state["connections"] or []
                        )

                    wait_snapshot(first_api, uses_dialer)
                    results[prefix + "uses-dialer"] = view.get("dialer-proxy") == "Hop"
                if label == "native":
                    results[prefix + "reject-password"] = rejects(proxy, REJECT, origin)
                    try:
                        packet, _ = fallback.recvfrom(65535)
                        results[prefix + "unauthenticated-forward"] = len(packet) >= 1200 and bool(packet[0] & 0x80)
                    except TimeoutError:
                        results[prefix + "unauthenticated-forward"] = False
                if label == "v2":
                    # quic-go rotates its first 1-RTT keys after 100 packets.
                    try:
                        results[prefix + "key-update"] = all(
                            stream_probe(proxy, LOOPBACK, origin, b"quic-v2-key-update", timeout=2)
                            for _ in range(128)
                        )
                    except (ConnectionError, TimeoutError):
                        results[prefix + "key-update"] = False
    return results


def exercise_shadowquic_inbound(binary, reference, running_service, check_config, socks_address):
    observed = exercise_shadowquic(
        reference, reference, running_service, check_config, socks_address, server_binary=binary,
    )
    results = {
        "shadowquic-inbound-" + key.removeprefix("shadowquic-"): value
        for key, value in observed.items()
    }
    listener = {
        "name": "ShadowIngress", "type": "shadowquic", "listen": LOOPBACK, "port": 8443,
        "users": [{"username": USERNAME, "password": PASSWORD}],
        "jls-upstream": {"addr": f"{LOOPBACK}:9"},
    }
    results.update(observe_paths(binary, running_service, listener))
    results.update(observe_split_hello(binary, reference, running_service))
    results.update(observe_fallback(binary, reference, running_service, listener))
    for label, options in (
        ("default", {}), ("missing-upstream", {"jls-upstream": {}}),
        ("unknown-version", {"quic-versions": ["v7"]}), ("empty-users", {"users": []}),
    ):
        results[f"shadowquic-inbound-config-{label}"] = check_config(
            binary, json.dumps({"listeners": [listener | options]}),
        )
    return results


def extension_requests(fixture, port, version, requests):
    result = subprocess.run(
        [fixture, str(port), str(VERSIONS[version]), NAME, USERNAME, PASSWORD],
        input=json.dumps([list(packet) for packet in requests.values()]),
        text=True, stdout=subprocess.PIPE, timeout=10, check=True,
    )
    return dict(zip(requests, map(bytes, json.loads(result.stdout)), strict=True))


def exercise_shadowquic_extension(binary, fixture, running_service):
    results = {}
    conn = b"\xff" + (1).to_bytes(8, "big")
    user = b"\xff" + (2).to_bytes(8, "big")
    requests = {
        "stats": conn + b"\0",
        "unknown-command": b"\xfe",
        "short-opcode": conn[:-1],
        "missing-subcommand": conn,
        "unknown-subcommand": conn + b"\xff",
        "user": user + b"\0",
        "user-missing-subcommand": user,
        "unknown-opcode": b"\xff" + (0x12345678).to_bytes(8, "big"),
        "stats-again": conn + b"\0",
    }
    for version, fixed_mtu in (("v1", False), ("v2", False), ("v1", True)):
        port, mixed, api = available_ports(3, udp=True)
        server = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
            "listeners": [{
                "name": "Ingress", "type": "shadowquic", "listen": LOOPBACK, "port": port,
                "users": [{"username": USERNAME, "password": PASSWORD}], "quic-versions": [version],
                "disable-mtu-discovery": fixed_mtu,
                "jls-upstream": {"addr": f"{LOOPBACK}:9", "sni": NAME},
            }],
            "rules": ["MATCH,REJECT"],
        }
        with running_service(binary, json.dumps(server), mixed):
            wait_for_controller(api)
            probes = {"stats": requests["stats"]} if fixed_mtu else requests
            bits = FixedBit(port)
            with relay(bits) as via:
                replies = extension_requests(fixture, via, version, probes)
            if not fixed_mtu:
                results[f"shadowquic-extension-{version}-fixed-bit"] = bits.observed()
        prefix = f"shadowquic-extension-{version}-" + ("fixed-mtu-" if fixed_mtu else "")
        previous = None
        for key, response in replies.items():
            if key not in ("stats", "stats-again") or len(response) != 31:
                results[prefix + key] = response.hex()
                continue
            status, length, lost, sent, rtt_ms, mtu = struct.unpack(">BIQQdH", response)
            # Compare invariants, not host-dependent packet counts and timing.
            results[prefix + key] = {
                "status": status, "length": length, "counters": 0 <= lost <= sent and sent > 0,
                "rtt-ms": 0 < rtt_ms < 3000, "mtu": mtu if fixed_mtu else 1200 <= mtu <= 65527,
            }
            if previous is not None:
                results[prefix + "counters-advance"] = sent > previous[0] and lost >= previous[1]
            previous = sent, lost
    results.update(observe_server_bandwidth(binary, fixture, running_service))
    results.update(observe_client_bandwidth(binary, fixture, running_service))
    return results


def observe_server_bandwidth(binary, fixture, running_service):
    results = {}
    opcode = b"\xffmihomo\0\1"
    fixed = (1_000_000).to_bytes(8, "big")
    base = {
        "auto": b"\1\0\0\x08" + bytes(8),
        "fixed": b"\1\0\0\x08" + fixed,
    }
    extra = {
        "version": b"\2\0\0\x08" + fixed,
        "flags": b"\1\x80\0\x08" + fixed,
        "short": b"\1\0\0\x07" + bytes(7),
        "extra": b"\1\0\0\x40" + fixed + bytes(56),
        "long": b"\1\0\0\x41" + fixed + bytes(57),
        "truncated": b"\1\0\0\x08" + bytes(7),
    }
    for label, options in (
        ("default", {}),
        ("configured", {"up": "10 Mbps", "down": "16 Mbps"}),
        ("ignore", {"ignore-client-bandwidth": True}),
        ("strict", {"ignore-client-bandwidth": True, "down": "8 Mbps"}),
    ):
        port, mixed, api = available_ports(3, udp=True)
        server = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
            "listeners": [{
                "name": "Ingress", "type": "shadowquic", "listen": LOOPBACK, "port": port,
                "users": [{"username": USERNAME, "password": PASSWORD}],
                "jls-upstream": {"addr": f"{LOOPBACK}:9", "sni": NAME},
            } | options],
            "rules": ["MATCH,REJECT"],
        }
        with running_service(binary, json.dumps(server), mixed):
            wait_for_controller(api)
            probes = base | extra if label == "default" else base
            replies = extension_requests(fixture, port, "v1", {k: opcode + v for k, v in probes.items()})
        for name, data in replies.items():
            results[f"shadowquic-extension-bandwidth-{label}-{name}"] = data.hex()
    return results


def observe_client_bandwidth(binary, fixture, running_service):
    results = {}
    fixed = b"\1\0\0\x08" + (250_000).to_bytes(8, "big")
    auto = b"\1\1\0\x08" + bytes(8)
    with stream_origin() as ready:
        for label, options, response in (
            ("default", {}, auto),
            ("up", {"up": 12}, fixed),
            ("down", {"down": "16 Mbps"}, auto),
            ("both", {"up": "10 Mbps", "down": "2 MBps"}, fixed),
            ("unsupported", {"up": 8, "down": 4}, b"\1\0"),
        ):
            args = [fixture, "record", NAME, USERNAME, PASSWORD, json.dumps(list(response))]
            with subprocess.Popen(args, text=True, stdout=subprocess.PIPE) as peer:
                try:
                    port = int(peer.stdout.readline())
                    proxy, api = available_ports(2)
                    client = {
                        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                        "proxies": [{
                            "name": "Relay", "type": "shadowquic", "server": LOOPBACK, "port": port,
                            "username": USERNAME, "password": PASSWORD, "sni": NAME,
                        } | options],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    prefix = f"shadowquic-extension-client-bandwidth-{label}-"
                    bits = FixedBit(port)
                    with relay(bits) as via:
                        client["proxies"][0]["port"] = via
                        with running_service(binary, json.dumps(client), proxy):
                            wait_for_controller(api)
                            wait_for_stream(proxy, ready)
                            for index in range(2):
                                results[prefix + f"stream-{index}"] = stream_probe(proxy, LOOPBACK, 443, b"echo")
                            peer.wait(timeout=5)
                            assert peer.returncode == 0
                            results[prefix + "requests"] = [bytes(frame).hex() for frame in json.loads(peer.stdout.readline())]
                    results[prefix + "fixed-bit"] = bits.observed()
                finally:
                    if peer.poll() is None:
                        peer.kill()
    return results
