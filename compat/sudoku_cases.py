from contextlib import ExitStack, contextmanager
import json
import select
import socket
import socketserver
import ssl
import tempfile
from pathlib import Path
from threading import Lock, Thread

from connection_cases import udp_chain, wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from shadowsocks_early_cases import Greeting
from smux_cases import HalfCloseOrigin
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


KEY = "sudoku-fixture-key"
# Ed25519 scalars r = 7 and k = 11 as a split private key; the server holds (r + k)·B.
SPLIT_KEY = "07" + "00" * 31 + "0b" + "00" * 31
PUBLIC_KEY = "4ab075e0903e4e35b096d4d64e0e81bca5c3968aeae8e87d98d80b7e8426112e"
TARGET = "target.sudoku.invalid"
BLOCKED = "blocked.sudoku.invalid"
HTTP_METHODS = (b"GET ", b"POST")
WIRE_SAMPLE = 4096

# label, client (outbound) options, server (listener) options
WORKING = (
    ("default", {}, {}),
    ("ascii-packed", {"aead-method": "aes-128-gcm", "table-type": "prefer_ascii", "enable-pure-downlink": False},
     {"aead-method": "aes-128-gcm", "table-type": "prefer_ascii", "enable-pure-downlink": False}),
    ("directional-custom", {
        "aead-method": "none", "table-type": "up_ascii_down_entropy", "custom-table": "xpxvvpvv",
        "padding-rate": 0.25, "http-mask": False,
    }, {
        "aead-method": "none", "table-type": "up_ascii_down_entropy", "custom-table": "xpxvvpvv",
        "padding-rate": 0.25, "disable-http-mask": True,
    }),
    ("rotation", {"table-type": "up_entropy_down_ascii", "custom-tables": ["xpxvvpvv", "vxpvxvvp"]},
     {"table-type": "up_entropy_down_ascii", "custom-tables": ["xpxvvpvv", "vxpvxvvp"]}),
    ("ed25519", {"key": SPLIT_KEY, "httpmask": {"path-root": "edge"}}, {"key": PUBLIC_KEY, "path-root": "edge"}),
    ("client-mask-off", {"http-mask": False}, {}),
)
FAILING = (
    ("wrong-key", {"key": "other-key"}, {}),
    ("server-mask-off", {}, {"disable-http-mask": True}),
    ("aead-mismatch", {"aead-method": "none"}, {}),
    ("downlink-mismatch", {"enable-pure-downlink": False}, {}),
    ("table-mismatch", {"table-type": "prefer_ascii"}, {}),
)


class Tap(socketserver.ThreadingTCPServer):
    """Forwards to a Sudoku server and keeps the first bytes of each direction."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, upstream):
        super().__init__((LOOPBACK, 0), TapHandler)
        self.upstream = upstream
        self.connections = []
        self.lock = Lock()


class TapHandler(socketserver.BaseRequestHandler):
    def handle(self):
        record = {"up": bytearray(), "down": bytearray()}
        with self.server.lock:
            self.server.connections.append(record)
        try:
            upstream = socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT, source_address=(LOOPBACK, 0))
        except OSError:
            return
        with upstream:
            if isinstance(self.request, ssl.SSLSocket):
                self.relay_tls(upstream, record)
                return

            def pump(source, sink, sample):
                try:
                    while data := source.recv(65536):
                        if len(sample) < WIRE_SAMPLE:
                            sample.extend(data[:WIRE_SAMPLE - len(sample)])
                        sink.sendall(data)
                except OSError:
                    pass
                try:
                    sink.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            reverse = Thread(target=pump, args=(upstream, self.request, record["down"]), daemon=True)
            reverse.start()
            pump(self.request, upstream, record["up"])
            reverse.join(TIMEOUT)

    def relay_tls(self, upstream, record):
        # Only one thread may drive a TLS connection. These HTTPS and WSS
        # probes finish on EOF and never require a half-closed transport.
        peers = {self.request: (upstream, record["up"]), upstream: (self.request, record["down"])}
        try:
            while True:
                ready = (self.request,) if self.request.pending() else select.select(peers, [], [], TIMEOUT)[0]
                if not ready:
                    return
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    sink, sample = peers[source]
                    sample.extend(data[:WIRE_SAMPLE - len(sample)])
                    sink.sendall(data)
        except OSError:
            pass


@contextmanager
def tap(upstream):
    with Tap(upstream) as server:
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


@contextmanager
def tls_tap(listen):
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, "sudoku", "subjectAltName=DNS:edge.test\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        names = []
        context.set_servername_callback(lambda _, name, __: names.append(name))

        class TlsTap(Tap):
            def get_request(self):
                raw, peer = super().get_request()
                raw.settimeout(4)
                return context.wrap_socket(raw, server_side=True), peer

        with TlsTap(listen) as relay:
            worker = Thread(target=relay.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            try:
                yield relay, names, {"SSL_CERT_FILE": str(ca[0])}
            finally:
                relay.shutdown()
                worker.join()


def printable(data):
    return bool(data) and all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in data)


def wire(server):
    """What a passive observer sees on the first connection that carried data."""
    with server.lock:
        records = [record for record in server.connections if record["up"] and record["down"]]
    if not records:
        return None
    up, down = bytes(records[0]["up"]), bytes(records[0]["down"])
    mask = up[:4] in HTTP_METHODS
    body = up[up.find(b"\r\n\r\n") + 4:] if mask else up
    return {"http-mask": mask, "uplink-printable": printable(body), "downlink-printable": printable(down)}


def node(name, server_port, **options):
    return {"name": name, "type": "sudoku", "server": LOOPBACK, "port": server_port, "key": KEY} | options


def listener(name, listen_port, **options):
    return {"name": name, "type": "sudoku", "listen": LOOPBACK, "port": listen_port, "key": KEY} | options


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


def fallback_echo(port, payload):
    """Sends bytes that fail the handshake and reads back what the fallback echoes."""
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        client.sendall(payload)
        received = b""
        try:
            while len(received) < len(payload) and (data := client.recv(65536)):
                received += data
        except OSError:
            pass
        return received == payload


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
        taps = {label: stack.enter_context(tap(port)) for (label, *_), port in zip(pairs, ports)}
        server = {
            "mixed-port": server_ready, "external-controller": f"{LOOPBACK}:{server_controller}", "secret": SECRET,
            "listeners": [
                listener(f"In-{label}", port, **server_options)
                for (label, _, server_options), port in zip(pairs, ports)
            ],
            "hosts": {TARGET: LOOPBACK, BLOCKED: LOOPBACK},
            "rules": [f"AND,((IN-TYPE,SUDOKU),(DOMAIN,{BLOCKED})),REJECT", "MATCH,DIRECT"],
        }
        # IPv4、IPv6、TCP 和 UDP 回环服务可同时使用同一个端口号。
        udp_rules = [
            f"AND,((NETWORK,UDP),(DST-PORT,{udp_origins[label].getsockname()[1]})),{label}"
            for label, *_ in WORKING
        ]
        client = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [
                node(label, taps[label].server_address[1], **client_options) for label, client_options, _ in pairs
            ],
            "rules": [
                "IP-CIDR6,::1/128,default,no-resolve", f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                f"DOMAIN,{BLOCKED},default", *udp_rules,
                *(f"DST-PORT,{origins[label]},{label}" for label, *_ in pairs), "MATCH,default",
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
            view = request(controller, "/proxies/default")["body"]
            results[prefix + "view"] = {
                field: view.get(field) for field in ("name", "type", "udp", "uot", "xudp", "tfo", "mptcp")
            }
            routes = {}
            for label, *_ in WORKING:
                origin = origins[label]
                key = f"{prefix}{label}-"
                results[key + "tcp"] = [
                    stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD),
                    stream_probe(proxy, TARGET, origin, b"sudoku-domain"),
                    stream_probe(proxy, LOOPBACK, origin, b"sudoku-half-close", half_close=True),
                ]
                results[key + "wire"] = wire(taps[label])
                # UDP 会话以源地址为键。同一组内复用，切换节点时换源端口。
                sender = stack.enter_context(udp_socket(timeout=3))
                other = stack.enter_context(udp_socket(timeout=3))
                udp_origin = udp_origins[label]
                address = socks_address(*udp_origin.getsockname())
                peer = round_trip(sender, proxy, udp_origin, address, address)
                results[key + "udp"] = {
                    "same-session": round_trip(sender, proxy, udp_origin, address, address, b"again") == peer,
                    "empty": round_trip(sender, proxy, udp_origin, address, address, b"") == peer,
                    "isolated": round_trip(other, proxy, udp_origin, address, address) != peer,
                }
                routes[label] = udp_chain(controller, sender)
            results[prefix + "udp-routes"] = routes
            results[prefix + "tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"sudoku-ipv6")
            sender = stack.enter_context(udp_socket(timeout=3))
            address6 = socks_address(*udp6.getsockname()[:2])
            results[prefix + "udp-ipv6"] = bool(round_trip(sender, proxy, udp6, address6, address6, b"ipv6"))
            results[prefix + "reject-type-rule"] = rejects(proxy, BLOCKED, origins["default"])
            results[prefix + "metadata"] = observe_metadata(proxy, server_controller, origins["default"])
            for label, *_ in FAILING:
                results[f"{prefix}{label}-rejected"] = rejects(proxy, LOOPBACK, origins[label])


def exercise_sudoku(binary, reference, running_service, check_config, socks_address):
    results = {}
    for label, options in (
        ("default", {}), ("ed25519", {"key": SPLIT_KEY}), ("missing-key", {"key": ""}), ("port-zero", {"port": 0}),
        ("aead-invalid", {"aead-method": "aes-256-gcm"}), ("padding-order", {"padding-min": 50, "padding-max": 20}),
        ("padding-range", {"padding-min": 101}), ("padding-max-only", {"padding-max": 5}),
        ("rate-negative", {"padding-rate": -0.01}), ("rate-too-large", {"padding-rate": 1.01}),
        ("rate-max", {"padding-rate": 1}), ("rate-string", {"padding-rate": "0.125"}),
        ("v1-udp-mode", {"udp-mode": "force"}), ("v1-conns", {"conns": 2}),
        ("table-type-invalid", {"table-type": "ascii_only"}), ("custom-table-invalid", {"custom-table": "xxpp"}),
        ("custom-tables-invalid", {"custom-tables": ["xpxvvpvv", "xxxxvvvv"]}),
        ("mask-mode-invalid", {"http-mask-mode": "quic"}), ("mask-mode-stream", {"http-mask-mode": "stream"}),
        ("path-root-invalid", {"path-root": "a/b"}), ("multiplex-invalid", {"multiplex": "always"}),
        ("multiplex-on", {"multiplex": "on"}), ("nested-mask", {"httpmask": {"disable": True, "mode": "poll"}}),
    ):
        config = {"proxies": [node("Check", 443, **options)]}
        results[f"sudoku-config-{label}"] = check_config(binary, json.dumps(config))
    for label, options in (
        ("default", {}), ("missing-key", {"key": ""}), ("table-type-invalid", {"table-type": "ascii_only"}),
        ("aead-invalid", {"aead-method": "aes-256-gcm"}), ("fallback", {"fallback": f"{LOOPBACK}:80"}),
        ("v1-udp-mode", {"udp-mode": "force"}),
        ("nested-mask", {"httpmask": {"disable": True, "mode": "legacy", "path-root": "edge"}}),
    ):
        config = {"listeners": [listener("Check", 443, **options)]}
        results[f"sudoku-inbound-config-{label}"] = check_config(binary, json.dumps(config))
    # Rust as the client of the official server, then the official client of the Rust server.
    exercise_pairs(results, "sudoku-", binary, reference, running_service, socks_address)
    exercise_pairs(results, "sudoku-inbound-", reference, binary, running_service, socks_address)
    with stream_origin() as echo, ExitStack() as stack:
        port, plain, broken, invalid, server_ready = available_ports(5)
        server = {
            "mixed-port": server_ready,
            "listeners": [
                listener("Fallback", port, fallback=f"{LOOPBACK}:{echo}"),
                listener("Plain", plain),
                listener("Broken", broken, **{"table-type": "ascii_only"}),
                listener("Invalid", invalid, **{"aead-method": "aes-256-gcm"}),
            ],
            "rules": ["MATCH,DIRECT"],
        }
        stack.enter_context(running_service(binary, json.dumps(server), server_ready))
        garbage = b"\x00\x01\x02\x03" * 8
        results["sudoku-inbound-fallback"] = {
            "http-header": fallback_echo(port, b"POST /upload HTTP/1.1\r\nHost: fallback\r\n\r\n" + garbage),
            "raw": fallback_echo(port, garbage),
            "bad-method": fallback_echo(port, b"OPTIX / HTTP/1.1\r\n" + garbage),
            "no-fallback": fallback_echo(plain, garbage),
        }
        listening = {}
        for name, listen_port in (("broken", broken), ("invalid", invalid)):
            try:
                socket.create_connection((LOOPBACK, listen_port), 1).close()
                listening[name] = True
            except OSError:
                listening[name] = False
        results["sudoku-inbound-listening"] = listening
    return results


@contextmanager
def mux_stream(proxy, host, port):
    endpoint = f"{host}:{port}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as reader:
        client.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\nopen".encode())
        assert reader.readline().split()[1:2] == [b"200"]
        while reader.readline() not in (b"\r\n", b""):
            pass
        assert reader.read(4) == b"open"
        yield client, reader


def exercise_sudoku_mux(binary, reference, running_service, socks_address):
    results = {}
    with (
        stream_origin() as ready, stream_origin() as origin, stream_origin("::1") as ipv6,
        stream_origin(handler=Greeting) as greeting,
        stream_origin(handler=HalfCloseOrigin) as half, udp_socket(timeout=4) as echo,
    ):
        for side, client, server in (("out", binary, reference), ("in", reference, binary)):
            for label, opts, listener_opts, hop in (
                ("legacy", {"multiplex": "on"}, {}, None),
                ("raw", {"http-mask": False, "multiplex": "on"}, {"disable-http-mask": True}, "socks5"),
                ("nested", {"multiplex": "off", "httpmask": {"multiplex": "on", "path-root": "edge"}},
                 {"path-root": "edge"}, "http"),
                ("packed", {"http-mask-multiplex": "on", "enable-pure-downlink": False},
                 {"enable-pure-downlink": False}, None),
                ("auto", {"multiplex": "auto"}, {}, None),
            ):
                upstream, mixed, proxy, controller, first, api = available_ports(6)
                prefix = f"sudoku-mux-{side}-{label}-"
                with ExitStack() as stack:
                    relay = stack.enter_context(tap(upstream))
                    port = relay.server_address[1]
                    server_config = {
                        "mixed-port": mixed, "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                        "listeners": [listener("Ingress", upstream, **listener_opts)],
                    }
                    relay_node = node("Relay", port, **opts)
                    config = {
                        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                        "proxies": [relay_node],
                        "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                    }
                    if hop:
                        first_config = {
                            "mixed-port": first, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                            "rules": ["MATCH,DIRECT"],
                        }
                        stack.enter_context(running_service(reference, json.dumps(first_config), first))
                        wait_for_controller(api)
                        wait_for_stream(first, ready)
                        config["proxies"].append({"name": "First", "type": hop, "server": LOOPBACK, "port": first})
                        relay_node["dialer-proxy"] = "First"
                    stack.enter_context(running_service(server, json.dumps(server_config), mixed))
                    stack.enter_context(running_service(client, json.dumps(config), proxy))
                    wait_for_controller(controller)
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    a, ar = stack.enter_context(mux_stream(proxy, TARGET, origin))
                    b, br = stack.enter_context(mux_stream(proxy, LOOPBACK, origin))
                    results[prefix + "held"] = len(relay.connections)
                    if hop:
                        wait_snapshot(api, lambda state: any(
                            item["metadata"]["destinationPort"] == str(port) for item in state["connections"] or []
                        ))
                        results[prefix + "dialer"] = request(controller, "/proxies/Relay")["body"].get("dialer-proxy")
                    a.sendall(STREAM_PAYLOAD)
                    b.sendall(b"second")
                    results[prefix + "parallel"] = [br.read(6) == b"second", ar.read(len(STREAM_PAYLOAD)) == STREAM_PAYLOAD]
                    results[prefix + "ipv6"] = stream_probe(proxy, "::1", ipv6, b"ipv6")
                    results[prefix + "half"] = stream_probe(proxy, TARGET, half, b"shutdown", half_close=True)
                    results[prefix + "tcp-count"] = len(relay.connections)
                    if hop:
                        def inner(state):
                            return [
                                entry for entry in state["connections"] or []
                                if entry["metadata"]["type"] == "Inner"
                                and entry["metadata"]["destinationPort"] == str(port)
                            ]

                        before, = inner(wait_snapshot(controller, inner))
                    with udp_socket(timeout=4) as sender:
                        addr = socks_address(*echo.getsockname())
                        peer = round_trip(sender, proxy, echo, addr, addr)
                        results[prefix + "uot"] = round_trip(sender, proxy, echo, addr, addr, b"") == peer
                    results[prefix + "udp-count"] = len(relay.connections)
                    a.sendall(b"still open")
                    results[prefix + "survived"] = ar.read(10) == b"still open"
                    results[prefix + "greeting"] = stream_probe(
                        proxy, TARGET, greeting, b"after greeting", greeting=Greeting.greeting,
                    )
                    if hop:
                        path = "/connections/" + before["id"]
                        results[prefix + "close"] = request(controller, path, "DELETE")["status"]
                        wait_snapshot(controller, lambda state: all(entry["id"] != before["id"] for entry in inner(state)))
                        wait_snapshot(api, lambda state: len(relay.connections) >= 3 and any(
                            item["metadata"]["destinationPort"] == str(port) for item in state["connections"] or []
                        ))
                        results[prefix + "maintained"] = len(relay.connections)
                        results[prefix + "reopened"] = stream_probe(proxy, TARGET, origin, b"new stream")
    return results


def exercise_sudoku_sing(binary, reference, running_service, socks_address):
    results = {}
    with (
        stream_origin() as origin, stream_origin() as ready, stream_origin(handler=HalfCloseOrigin) as half,
        udp_socket(timeout=4) as echo, udp_socket("::1", timeout=4) as echo6,
    ):
        for side, client, server in (("out", binary, reference), ("in", reference, binary)):
            for label, protocol, transport, multiplex, padding in (
                ("default", "", "legacy", False, False),
                ("smux", "smux", "legacy", False, False),
                ("yamux", "yamux", "legacy", False, False),
                ("padded", "h2mux", "ws", False, True),
                ("nested", "h2mux", "legacy", True, False),
                ("stream", "h2mux", "stream", False, False),
                ("poll", "yamux", "poll", False, False),
            ):
                prefix = f"sudoku-sing-{side}-{label}-"
                with tap(0) as relay:
                    upstream, mixed, proxy, controller = available_ports(4)
                    relay.upstream = upstream
                    server_config = {
                        "mixed-port": mixed, "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                        "listeners": [listener("Ingress", upstream, **{
                            "http-mask-mode": transport, "mux-option": {"padding": padding},
                        })],
                    }
                    options = {"enabled": True, "protocol": protocol, "max-connections": 1, "padding": padding}
                    relay_node = node("Relay", relay.server_address[1], **{
                        "http-mask-mode": transport, "multiplex": "on" if multiplex else "off", "smux": options,
                    })
                    config = {
                        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                        "proxies": [relay_node],
                        "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                    }
                    with (
                        running_service(server, json.dumps(server_config), mixed),
                        running_service(client, json.dumps(config), proxy),
                        udp_socket(timeout=4) as sender,
                    ):
                        wait_for_controller(controller)
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        view = request(controller, "/proxies/Relay")["body"]
                        results[prefix + "view"] = {field: view[field] for field in ("smux", "udp", "uot")}
                        with mux_stream(proxy, TARGET, origin) as (a, ar), mux_stream(proxy, LOOPBACK, origin) as (b, br):
                            a.sendall(STREAM_PAYLOAD)
                            b.sendall(b"second")
                            results[prefix + "parallel"] = [
                                br.read(6) == b"second", ar.read(len(STREAM_PAYLOAD)) == STREAM_PAYLOAD,
                            ]
                            try:
                                results[prefix + "half"] = stream_probe(proxy, TARGET, half, b"shutdown", half_close=True)
                            except (ConnectionError, TimeoutError):
                                results[prefix + "half"] = False
                            addr = socks_address(*echo.getsockname())
                            addr6 = socks_address(*echo6.getsockname()[:2])
                            peer = round_trip(sender, proxy, echo, addr, addr)
                            results[prefix + "udp6"] = round_trip(sender, proxy, echo6, addr6, addr6)[0] == "::1"
                            results[prefix + "udp-empty"] = round_trip(sender, proxy, echo, addr, addr, b"") == peer
                            a.sendall(b"still open")
                            results[prefix + "survived"] = ar.read(10) == b"still open"
                            if transport in ("legacy", "ws"):
                                results[prefix + "connections"] = len(relay.connections)
    return results
