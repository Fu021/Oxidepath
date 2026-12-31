import base64
from contextlib import ExitStack
import hashlib
import json
import select
import socket
import socketserver
from threading import Event
import time

from connection_cases import udp_chain, wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from sudoku_cases import mux_stream, tap
from udp_cases import round_trip, udp_socket


USER = "mieru-user"
PASSWORD = "mieru-password"
TARGET = "target.mieru.invalid"
BLOCKED = "blocked.mieru.invalid"
FIXED_NONCE = bytes.fromhex("6d69657275")


def varint(value):
    value &= (1 << 64) - 1
    encoded = bytearray()
    while value >= 0x80:
        encoded.append(value & 0x7F | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def message(*fields):
    """Protocol buffer fields as (number, value); ints are varints, bytes and tuples are nested."""
    encoded = bytearray()
    for number, value in fields:
        if isinstance(value, tuple):
            value = message(*value)
        if isinstance(value, (bytes, str)):
            value = value.encode() if isinstance(value, str) else value
            encoded += varint(number << 3 | 2) + varint(len(value)) + value
        else:
            encoded += varint(number << 3) + varint(int(value))
    return bytes(encoded)


def pattern(*fields):
    return base64.b64encode(message(*fields)).decode()


# tcpFragment{enable, maxSleepMs: 2}, lowEntropy{LOW_ENTROPY_MODE_32, rotate right 3}.
LOW_ENTROPY = pattern((3, ((1, True), (2, 2))), (6, ((1, 1), (2, 3))))
# lowEntropy{LOW_ENTROPY_MODE_40, rotate left 2}, padding{maxMiddlePaddingLen: 0, maxEndPaddingLen: 40}.
SERVER_LOW_ENTROPY = pattern((5, ((1, 0), (2, 40))), (6, ((1, 2), (2, 32))))
# nonce{NONCE_TYPE_FIXED, applyToAllUDPPacket, customHexStrings}.
FIXED = pattern((4, ((1, 3), (2, True), (5, FIXED_NONCE.hex()))))
# lowEntropy{LOW_ENTROPY_MODE_56} with padding{maxMiddlePaddingLen: 16} on UDP.
UDP_PATTERN = pattern((5, ((1, 16),)), (6, ((1, 4),)))

# label, transport, client (outbound) options, server (listener) options
WORKING = (
    ("tcp", "TCP", {}, {}),
    ("udp", "UDP", {}, {}),
    ("no-wait", "TCP", {"handshake-mode": "HANDSHAKE_NO_WAIT", "multiplexing": "MULTIPLEXING_OFF"}, {}),
    ("low-entropy", "TCP", {"traffic-pattern": LOW_ENTROPY}, {"traffic-pattern": SERVER_LOW_ENTROPY}),
    ("fixed-nonce", "TCP", {"traffic-pattern": FIXED, "multiplexing": "MULTIPLEXING_HIGH"}, {"traffic-pattern": FIXED}),
    ("udp-pattern", "UDP", {"traffic-pattern": UDP_PATTERN, "handshake-mode": "HANDSHAKE_STANDARD"},
     {"traffic-pattern": UDP_PATTERN}),
    ("multi-user", "TCP", {"username": "second", "password": "second-password"},
     {"users": {USER: PASSWORD, "second": "second-password"}, "user-hint-is-mandatory": True}),
)
FAILING = (
    ("wrong-password", "TCP", {"password": "other-password"}, {}),
    ("unknown-user", "TCP", {"username": "nobody"}, {}),
    ("udp-wrong-password", "UDP", {"password": "other-password"}, {}),
)


def node(name, kind, server_port, **options):
    return {
        "name": name, "type": "mieru", "server": LOOPBACK, "port": server_port, "transport": kind,
        "username": USER, "password": PASSWORD, "udp": True,
    } | options


def listener(name, kind, listen_port, **options):
    return {
        "name": name, "type": "mieru", "listen": LOOPBACK, "port": listen_port, "transport": kind,
        "users": {USER: PASSWORD},
    } | options


def printable(data):
    return bool(data) and all(0x20 <= byte < 0x7F for byte in data)


def user_hint(user, nonce):
    return hashlib.sha256(user.encode() + nonce[:16]).digest()[:4] == nonce[20:24]


def wire(server, user):
    """What a passive observer sees in the nonces opening the first connection."""
    with server.lock:
        records = [record for record in server.connections if record["up"] and record["down"]]
    if not records:
        return None
    up, down = bytes(records[0]["up"]), bytes(records[0]["down"])
    return {
        "up-prefix-printable": printable(up[:5]), "down-prefix-printable": printable(down[:5]),
        "up-fixed": up.startswith(FIXED_NONCE), "down-fixed": down.startswith(FIXED_NONCE),
        "up-hint": user_hint(user, up), "down-hint": user_hint(user, down),
    }


def observe_metadata(proxy, controller, origin):
    endpoint = f"{TARGET}:{origin}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as connection, connection.makefile("rb") as reader:
        connection.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode())
        assert reader.readline().split()[1:2] == [b"200"]
        while reader.readline() not in (b"\r\n", b""):
            pass
        connection.sendall(b"metadata")
        assert reader.read(8) == b"metadata"
        entries = request(controller, "/connections")["body"]["connections"] or []
        return [
            {key: entry["metadata"][key] for key in ("type", "network", "host", "inboundName", "inboundUser")}
            for entry in entries if entry["metadata"]["host"] == TARGET
        ]


def exercise_pairs(results, prefix, client_binary, server_binary, running_service, socks_address):
    """Each working and failing option pair, the client and server run by the given binaries."""
    pairs = WORKING + FAILING
    with ExitStack() as stack:
        origins = {label: stack.enter_context(stream_origin()) for label, *_ in pairs}
        origin6 = stack.enter_context(stream_origin("::1"))
        ready = stack.enter_context(stream_origin())
        udp_origins = {label: stack.enter_context(udp_socket(timeout=3)) for label, *_ in WORKING}
        udp6 = stack.enter_context(udp_socket("::1", timeout=3))
        ports = available_ports(len(pairs) + 4)
        server_ready, server_controller, proxy, controller = ports[-4:]
        taps = {
            label: stack.enter_context(tap(port))
            for (label, transport, *_), port in zip(pairs, ports) if transport == "TCP"
        }
        server = {
            "mixed-port": server_ready, "external-controller": f"{LOOPBACK}:{server_controller}", "secret": SECRET,
            "listeners": [
                listener(f"In-{label}", transport, port, **server_options)
                for (label, transport, _, server_options), port in zip(pairs, ports)
            ],
            "hosts": {TARGET: LOOPBACK, BLOCKED: LOOPBACK},
            "rules": [f"AND,((IN-TYPE,MIERU),(DOMAIN,{BLOCKED})),REJECT", "MATCH,DIRECT"],
        }
        # Loopback TCP, UDP and IPv6 origins can be assigned the same port.
        udp_rules = [
            f"AND,((NETWORK,UDP),(DST-PORT,{udp_origins[label].getsockname()[1]})),{label}"
            for label, *_ in WORKING
        ]
        client = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [
                node(label, transport, taps[label].server_address[1] if label in taps else port, **client_options)
                for (label, transport, client_options, _), port in zip(pairs, ports)
            ],
            "rules": [
                "IP-CIDR6,::1/128,tcp,no-resolve", f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                f"DOMAIN,{BLOCKED},tcp", *udp_rules,
                *(f"DST-PORT,{origins[label]},{label}" for label, *_ in pairs), "MATCH,tcp",
            ],
        }
        with (
            running_service(server_binary, json.dumps(server), server_ready),
            running_service(client_binary, json.dumps(client), proxy),
        ):
            wait_for_controller(controller)
            wait_for_controller(server_controller)
            wait_for_stream(server_ready, ready)
            wait_for_stream(proxy, ready)
            view = request(controller, "/proxies/tcp")["body"]
            results[prefix + "view"] = {
                field: view.get(field) for field in ("name", "type", "udp", "uot", "xudp", "tfo", "mptcp")
            }
            routes = {}
            for label, _, client_options, _ in WORKING:
                origin = origins[label]
                key = f"{prefix}{label}-"
                # Sessions cannot half-close, so whether the echo outlives a client FIN is a race.
                results[key + "tcp"] = [
                    stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD),
                    stream_probe(proxy, TARGET, origin, b"mieru-domain"),
                ]
                # 每个节点使用独立的源端口，避免复用第一个节点的 UDP 会话。
                sender = stack.enter_context(udp_socket(timeout=3))
                udp_origin = udp_origins[label]
                address = socks_address(*udp_origin.getsockname())
                peer = round_trip(sender, proxy, udp_origin, address, address)
                results[key + "udp"] = {
                    "same-session": round_trip(sender, proxy, udp_origin, address, address, b"again") == peer,
                    "empty": round_trip(sender, proxy, udp_origin, address, address, b"") == peer,
                }
                # The server keys UDP sessions by the underlay's address, which multiplexed
                # associations may share at random.
                if client_options.get("multiplexing") == "MULTIPLEXING_OFF":
                    other = stack.enter_context(udp_socket(timeout=3))
                    results[key + "udp"]["isolated"] = round_trip(other, proxy, udp_origin, address, address) != peer
                routes[label] = udp_chain(controller, sender)
                if label in taps:
                    results[key + "wire"] = wire(taps[label], client_options.get("username", USER))
            results[prefix + "udp-routes"] = routes
            # Without multiplexing every proxied connection opens its own underlay.
            before = len(taps["no-wait"].connections)
            for index in range(3):
                stream_probe(proxy, LOOPBACK, origins["no-wait"], b"separate-%d" % index)
            results[prefix + "no-wait-underlays"] = len(taps["no-wait"].connections) - before
            results[prefix + "tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"mieru-ipv6")
            sender = stack.enter_context(udp_socket(timeout=3))
            address6 = socks_address(*udp6.getsockname()[:2])
            results[prefix + "udp-ipv6"] = bool(round_trip(sender, proxy, udp6, address6, address6, b"ipv6"))
            results[prefix + "reject-type-rule"] = rejects(proxy, BLOCKED, origins["tcp"])
            results[prefix + "metadata"] = observe_metadata(proxy, server_controller, origins["tcp"])
            for label, *_ in FAILING:
                results[f"{prefix}{label}-rejected"] = rejects(proxy, LOOPBACK, origins[label])


def silent(port, payload, wait=1.0, *, allow_close=False):
    """A complete replay may fill the server's random drain budget before the timeout."""
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        client.sendall(payload)
        client.settimeout(wait)
        try:
            return not client.recv(65536) and allow_close
        except TimeoutError:
            return True
        except ConnectionResetError:
            return allow_close


def exercise_probes(results, binary, reference, running_service):
    """Replayed and garbage underlays against the given server binary."""
    forwarded = Event()

    class Origin(StreamingOrigin):
        def handle(self):
            forwarded.set()
            super().handle()

    with ExitStack() as stack:
        origin = stack.enter_context(stream_origin(handler=Origin))
        listen_port, server_ready, proxy = available_ports(3)
        server = {
            "mixed-port": server_ready,
            "listeners": [listener("Probe", "TCP", listen_port)],
            "rules": ["MATCH,DIRECT"],
        }
        stack.enter_context(running_service(binary, json.dumps(server), server_ready))
        recorder = stack.enter_context(tap(listen_port))
        client = {
            "mixed-port": proxy,
            "proxies": [node("Probe", "TCP", recorder.server_address[1], multiplexing="MULTIPLEXING_OFF")],
            "rules": ["MATCH,Probe"],
        }
        with running_service(reference, json.dumps(client), proxy):
            wait_for_stream(proxy, origin)
            time.sleep(0.2)
        assert forwarded.is_set()
        forwarded.clear()
        with recorder.lock:
            first = next(bytes(record["up"]) for record in recorder.connections if record["up"] and record["down"])
        assert len(first) > 72
        # The reference reads a random number of extra bytes on authentication
        # failure. Check the full replay for a reply or a second dial, and the
        # isolated metadata header separately for the one-second quiet period.
        results["mieru-inbound-probes"] = {
            "replay": silent(listen_port, first, allow_close=True),
            "replay-header": silent(listen_port, first[:72]),
            # Exactly one encrypted metadata header: the server fails to decrypt it and then
            # drains for a random while instead of closing.
            "garbage": silent(listen_port, bytes(range(72))),
            "forwarded": forwarded.is_set(),
        }


def exercise_mieru(binary, reference, running_service, check_config, socks_address):
    results = {}
    for label, options in (
        ("default", {}), ("udp", {"transport": "UDP"}), ("transport-invalid", {"transport": "tcp"}),
        ("missing-username", {"username": ""}), ("missing-password", {"password": ""}),
        ("port-range", {"port": None, "port-range": "8443-8450"}),
        ("port-and-range", {"port-range": "8443-8450"}), ("port-range-invalid", {"port": None, "port-range": "a-b"}),
        ("port-range-order", {"port": None, "port-range": "8450-8443"}), ("port-zero", {"port": 0}),
        ("multiplexing-invalid", {"multiplexing": "MULTIPLEXING_MAX"}),
        ("handshake-invalid", {"handshake-mode": "HANDSHAKE_FAST"}),
        ("pattern-base64-invalid", {"traffic-pattern": "%%%"}),
        ("pattern-sleep-invalid", {"traffic-pattern": pattern((3, ((1, True), (2, 200))))}),
        ("pattern-nonce-invalid", {"traffic-pattern": pattern((4, ((1, 3), (5, "zz"))))}),
        ("pattern-low-entropy-invalid", {"traffic-pattern": pattern((6, ((1, 9),)))}),
        ("pattern-valid", {"traffic-pattern": LOW_ENTROPY}),
    ):
        config = {"proxies": [{
            key: value for key, value in node("Check", "TCP", 443, **options).items() if value is not None
        }]}
        results[f"mieru-config-{label}"] = check_config(binary, json.dumps(config))
    for label, options in (
        ("default", {}), ("udp", {"transport": "UDP"}), ("transport-invalid", {"transport": "QUIC"}),
        ("users-empty", {"users": {}}), ("password-empty", {"users": {USER: ""}}),
        ("pattern-invalid", {"traffic-pattern": pattern((5, ((2, 300),)))}),
        ("idle-timeout-short", {"tcp-idle-timeout": 30}), ("idle-timeout", {"tcp-idle-timeout": 120}),
        ("hint-mandatory", {"user-hint-is-mandatory": True}), ("port-range", {"port": "8443-8445"}),
    ):
        config = {"listeners": [listener("Check", "TCP", 443, **options)]}
        results[f"mieru-inbound-config-{label}"] = check_config(binary, json.dumps(config))
    # Rust as the client of the official server, then the official client of the Rust server.
    exercise_pairs(results, "mieru-", binary, reference, running_service, socks_address)
    exercise_pairs(results, "mieru-inbound-", reference, binary, running_service, socks_address)
    exercise_probes(results, binary, reference, running_service)
    return results


def exercise_mieru_dialer(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as origin, stream_origin() as ready, udp_socket(timeout=4) as echo:
        for label, transport, kind, options in (
            ("udp-socks", "UDP", "socks5", {}),
            ("udp-pattern", "UDP", "socks5", {"traffic-pattern": UDP_PATTERN, "handshake-mode": "HANDSHAKE_STANDARD"}),
            ("udp-chain", "UDP", "socks5", {}),
            ("tcp-http", "TCP", "http", {}),
            ("tcp-socks", "TCP", "socks5", {}),
        ):
            upstream, mixed, first, api, second, api2, proxy, controller = available_ports(8, udp=True)
            server = {
                "mixed-port": mixed, "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                "listeners": [listener("Server", transport, upstream)],
            }
            client = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [
                    {"name": "First", "type": kind, "server": LOOPBACK, "port": first, "udp": True},
                    node("Relay", transport, upstream, **options) | {"dialer-proxy": "Hop"},
                ],
                "proxy-groups": [{"name": "Hop", "type": "select", "proxies": ["First"]}],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
            }
            hops = [(first, api, upstream)]
            if label == "udp-chain":
                client["proxies"].append({
                    "name": "Second", "type": "socks5", "server": LOOPBACK, "port": second,
                    "udp": True, "dialer-proxy": "First",
                })
                client["proxy-groups"][0]["proxies"] = ["Second"]
                hops = [(first, api, second), (second, api2, upstream)]
            with ExitStack() as stack:
                stack.enter_context(running_service(reference, json.dumps(server), mixed))
                for port, control, _ in hops:
                    config = {
                        "mixed-port": port, "external-controller": f"{LOOPBACK}:{control}",
                        "secret": SECRET, "rules": ["MATCH,DIRECT"],
                    }
                    stack.enter_context(running_service(reference, json.dumps(config), port))
                    wait_for_controller(control)
                    wait_for_stream(port, ready)
                stack.enter_context(running_service(binary, json.dumps(client), proxy))
                sender = stack.enter_context(udp_socket(timeout=4))
                wait_for_controller(controller)
                wait_for_stream(mixed, ready)
                wait_for_stream(proxy, ready)
                case = f"mieru-dialer-{label}-"
                results[case + "dialer"] = request(controller, "/proxies/Relay")["body"].get("dialer-proxy")
                results[case + "tcp"] = [
                    stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD),
                    stream_probe(proxy, TARGET, origin, b"mieru-domain"),
                ]
                address = socks_address(*echo.getsockname())
                peer = round_trip(sender, proxy, echo, address, address)
                results[case + "udp"] = [
                    round_trip(sender, proxy, echo, address, address, data) == peer for data in (bytes(1024), b"")
                ]

                def used(state, destination):
                    return any(
                        entry["metadata"]["network"] == transport.lower()
                        and entry["metadata"]["destinationPort"] == str(destination)
                        for entry in state["connections"] or []
                    )

                for _, control, destination in hops:
                    wait_snapshot(control, lambda state: used(state, destination))
                results[case + "outer"] = transport
                if transport == "UDP":
                    def inner(state):
                        return [entry for entry in state["connections"] or []
                                if entry["metadata"]["network"] == "udp" and entry["metadata"]["type"] == "Inner"
                                and entry["metadata"]["destinationPort"] == str(upstream)]

                    entries = inner(wait_snapshot(controller, inner))
                    chains = {tuple(entry["chains"]) for entry in entries}
                    results[case + "chains"] = [list(chain) for chain in sorted(chains)]
                    results[case + "close"] = sorted(set(
                        request(controller, "/connections/" + entry["id"], "DELETE")["status"] for entry in entries
                    ))
                    wait_snapshot(controller, lambda state: not inner(state))
                    results[case + "reopen"] = stream_probe(proxy, TARGET, origin, b"reopen")
    results.update(exercise_mieru_cold_udp(binary, reference, running_service, socks_address))
    return results


def exercise_mieru_cold_udp(binary, reference, running_service, socks_address):
    """每次使用新源端口，关闭复用后每个首包都要走新建的 UDP 底层连接。"""
    results = {}
    with stream_origin() as ready, udp_socket(timeout=3) as echo:
        upstream, mixed, first, proxy = available_ports(4, udp=True)
        server = {
            "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
            "listeners": [listener("Server", "UDP", upstream)],
        }
        hop = {"mixed-port": first, "rules": ["MATCH,DIRECT"]}
        with (
            running_service(reference, json.dumps(server), mixed),
            running_service(reference, json.dumps(hop), first),
        ):
            wait_for_stream(mixed, ready)
            wait_for_stream(first, ready)
            for label, options in (("direct", {}), ("socks", {"dialer-proxy": "First"})):
                config = {
                    "mixed-port": proxy,
                    "proxies": [
                        {"name": "First", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True},
                        node("Relay", "UDP", upstream, multiplexing="MULTIPLEXING_OFF") | options,
                    ],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                with running_service(binary, json.dumps(config), proxy), ExitStack() as clients:
                    wait_for_stream(proxy, ready)
                    address = socks_address(*echo.getsockname())
                    peers = set()
                    for index in range(6):
                        sender = clients.enter_context(udp_socket(timeout=3))
                        payload = f"mieru-cold-{label}-{index}".encode()
                        peers.add(round_trip(sender, proxy, echo, address, address, payload))
                    results[f"mieru-cold-udp-{label}"] = len(peers)
    return results


class LongEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(100)
        try:
            while data := self.request.recv(65536):
                self.request.sendall(data)
        except OSError:
            pass


def closed(peer):
    if not select.select([peer], [], [], 0)[0]:
        return False
    try:
        return peer.recv(1, socket.MSG_PEEK) == b""
    except ConnectionResetError:
        return True


def exercise_mieru_idle(binary, reference, running_service):
    send_downlink = Event()

    class Push(LongEcho):
        def handle(self):
            self.request.settimeout(100)
            if self.request.recv(4, socket.MSG_WAITALL) != b"open":
                return
            self.request.sendall(b"open")
            if send_downlink.wait(50):
                self.request.sendall(b"push")
                super().handle()

    mixed, timed, default, proxy, other, slow = available_ports(6)
    server = {
        "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
        "listeners": [
            listener("Timed", "TCP", timed, **{"tcp-idle-timeout": 60}),
            listener("Default", "TCP", default),
        ],
    }
    with stream_origin() as ready, stream_origin(handler=LongEcho) as echo, ExitStack() as stack:
        downlink = stack.enter_context(stream_origin(handler=Push))
        client = {
            "mixed-port": proxy,
            "proxies": [node("Relay", "TCP", timed, multiplexing="MULTIPLEXING_OFF")],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
        }
        # Mieru 3.41.0 在下列两个主机名上的单段读取期限分别为 64 秒和 108 秒。
        # 第 31 秒收到的半包会刷新空闲计时，但不会延长单段读取期限。
        def start(config, hostname):
            prefix = ("unshare", "-ru", "sh", "-ec", 'hostname "$1"; shift; exec "$@"', "sh", hostname)
            stack.enter_context(running_service(binary, json.dumps(config), config["mixed-port"], command_prefix=prefix))

        start(server, "oxidepath-compat")
        start({
            "mixed-port": other,
            "listeners": [listener("Slow", "TCP", slow, **{"tcp-idle-timeout": 60})],
        }, "oxidepath-compat-timeout")
        stack.enter_context(running_service(reference, json.dumps(client), proxy))
        wait_for_stream(mixed, ready)
        wait_for_stream(proxy, ready)
        silent, partial, unlimited, long_partial = [
            stack.enter_context(socket.create_connection((LOOPBACK, port), timeout=5)) for port in (timed, timed, default, slow)
        ]
        idle, _ = stack.enter_context(mux_stream(proxy, LOOPBACK, echo))
        active, reader = stack.enter_context(mux_stream(proxy, LOOPBACK, echo))
        pushed, push_reader = stack.enter_context(mux_stream(proxy, LOOPBACK, downlink))
        started = time.monotonic()
        time.sleep(31)
        partial.sendall(b"x")
        long_partial.sendall(b"x")
        active.sendall(b"mid")
        results = {"mieru-idle-midpoint": reader.read(3) == b"mid"}
        send_downlink.set()
        results["mieru-idle-downlink"] = push_reader.read(4) == b"push"
        time.sleep(max(0, started + 55 - time.monotonic()))
        results["mieru-idle-before"] = [closed(p) for p in (silent, partial, unlimited, idle, active)]
        # The reference sweeps TCP connections every five seconds.
        time.sleep(max(0, started + 68 - time.monotonic()))
        results["mieru-idle-timeout"] = closed(silent)
        results["mieru-idle-partial"] = closed(partial)
        results["mieru-idle-partial-long"] = closed(long_partial)
        results["mieru-idle-default"] = closed(unlimited)
        results["mieru-idle-established"] = closed(idle)
        active.sendall(b"end")
        results["mieru-idle-refreshed"] = reader.read(3) == b"end"
        pushed.sendall(b"end")
        results["mieru-idle-write-refreshed"] = push_reader.read(3) == b"end"
        results["mieru-idle-reopen"] = stream_probe(proxy, LOOPBACK, echo, b"open again")
        return results
