"""Black-box GOST relay v1 over a loopback TCP server."""

from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import socketserver
import ssl
import struct
from tempfile import TemporaryDirectory
from threading import Thread

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from http_inbound_cases import ForwardHttpRelay, ForwardSocksRelay, forward_relay
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket


TLS_NAME = "relay.gost.invalid"
CREDS = ("relay-user", "relay-pass")
GREETING = b"relay-ready"
TARGET = "target.gost.invalid"


def exact(stream, size):
    out = bytearray()
    while len(out) < size:
        body = stream.recv(size - len(out))
        if not body:
            raise EOFError
        out.extend(body)
    return bytes(out)


def decode_target(data):
    kind = data[0]
    if kind == 1:
        host = str(ipaddress.IPv4Address(data[1:5]))
    elif kind == 4:
        host = str(ipaddress.IPv6Address(data[1:17]))
    else:
        assert kind == 3 and data[1] + 4 == len(data)
        host = data[2:-2].decode()
    return [host, struct.unpack(">H", data[-2:])[0]]


class SmuxStream:
    """A single smux v1 stream, as used by a GOST relay association."""

    def __init__(self, sock):
        self.sock = sock
        self.buffer = bytearray()
        version, command, size, self.stream_id = struct.unpack("<BBHI", exact(sock, 8))
        assert (version, command, size) == (1, 0, 0)

    def recv(self, length):
        while not self.buffer:
            version, command, size, stream_id = struct.unpack("<BBHI", exact(self.sock, 8))
            assert version == 1 and stream_id == self.stream_id
            if command == 1:
                return b""
            assert command == 2
            self.buffer.extend(exact(self.sock, size))
        data = bytes(self.buffer[:length])
        del self.buffer[:length]
        return data

    def sendall(self, data):
        for start in range(0, len(data), 4096):
            chunk = data[start:start + 4096]
            self.sock.sendall(struct.pack("<BBHI", 1, 2, len(chunk), self.stream_id) + chunk)


@contextmanager
def relay_server(*, tls=None, mux=False, auth=None, udp_errors=(), datagrams=None):
    requests = []
    replies = iter(udp_errors)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(3)
            try:
                if tls:
                    sock = tls.wrap_socket(sock, server_side=True)
                try:
                    self.exchange(SmuxStream(sock) if mux else sock)
                finally:
                    if tls:
                        sock.close()
            except (ConnectionError, EOFError, TimeoutError, ssl.SSLError):
                pass

        def exchange(self, stream):
            version, command, size = struct.unpack(">BBH", exact(stream, 4))
            assert version == 1
            features = exact(stream, size)
            kinds, creds, target, network = [], None, None, None
            while features:
                type_id, size = struct.unpack(">BH", features[:3])
                data, features = features[3:3 + size], features[3 + size:]
                kinds.append(type_id)
                if type_id == 1:
                    end = data[0] + 1
                    assert end + 1 + data[end] == len(data)
                    creds = data[1:end].decode(), data[end + 1:].decode()
                elif type_id == 2:
                    target = decode_target(data)
                elif type_id == 4:
                    network = struct.unpack(">H", data)[0]
            status = 0 if auth is None or auth == creds else 2
            if command == 0x81 and status == 0:
                status = next(replies, 0)
            requests.append((command, kinds, target, network, status))
            if status == "eof":
                return
            if status:
                stream.sendall(bytes((1, status, 0, 0)))
                return
            # Successful responses can include features the client ignores.
            stream.sendall(b"\x01\x00\x00\x04\x99\x00\x01\xbb")
            if command == 0x81:
                while True:
                    size = struct.unpack(">H", exact(stream, 2))[0]
                    payload = exact(stream, size)
                    if datagrams is not None:
                        datagrams.append(payload)
                    data = b"echo" + payload
                    stream.sendall(struct.pack(">H", len(data)) + data)
            else:
                assert command == 1
                stream.sendall(GREETING)
                while data := stream.recv(4096):
                    stream.sendall(data)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    with Server((LOOPBACK, 0), Handler) as server:
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1], requests
        finally:
            server.shutdown()
            worker.join()


@dataclass(frozen=True)
class Scenario:
    label: str
    tls: bool = False
    mux: bool = False
    forward: bool = False
    auth: tuple | None = None
    via: str | None = None
    udp_errors: tuple = ()


def exercise_gost_relay(binary, running_service, check_config, socks_address):
    results = {}

    def node(port, /, **options):
        return {
            "name": "Relay", "type": "gost-relay", "server": LOOPBACK,
            "port": port, "udp": True,
        } | options

    for label, options in (
        ("default", {}), ("empty-server", {"server": ""}), ("zero-port", {"port": 0}),
        ("large-port", {"port": 65536}), ("port-string", {"port": "443"}), ("mux", {"mux": True}),
        ("disabled-tls", {"tls": False, "name-cert-verify": "test", "client-fingerprint": "chrome"}),
    ):
        results[f"gost-relay-config-{label}"] = check_config(binary, json.dumps({"proxies": [node(443, **options)]}))

    with TemporaryDirectory() as temp, stream_origin() as ready:
        directory = Path(temp)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(directory, authority, TLS_NAME, f"subjectAltName=DNS:{TLS_NAME}\n")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        for case in (
            Scenario("plain"),
            Scenario("forward", forward=True, auth=CREDS),
            Scenario("tls", tls=True, auth=CREDS),
            Scenario("mux", mux=True),
            Scenario("tls-mux", tls=True, mux=True, auth=CREDS),
            Scenario("wrong-password", auth=CREDS),
            Scenario("udp-retry", auth=CREDS, udp_errors=(2, 2)),
            Scenario("udp-last", udp_errors=(2,) * 9),
            Scenario("udp-eof", udp_errors=("eof",)),
            Scenario("via-http", auth=CREDS, via="http"),
            Scenario("via-socks5", tls=True, mux=True, auth=CREDS, via="socks5"),
            Scenario("retry-via-http", tls=True, mux=True, auth=CREDS, via="http", udp_errors=(2, 2)),
            Scenario("retry-via-socks5", forward=True, auth=CREDS, via="socks5", udp_errors=(2,)),
        ):
            handler = ForwardHttpRelay if case.via == "http" else ForwardSocksRelay
            with (
                relay_server(tls=tls if case.tls else None, mux=case.mux,
                             auth=case.auth, udp_errors=case.udp_errors) as (port, requests),
                forward_relay(handler) if case.via else nullcontext() as dialer,
            ):
                proxy, controller = available_ports(2, udp=True)
                options = {"tls": case.tls, "sni": TLS_NAME, "mux": case.mux, "forward": case.forward}
                if case.auth:
                    username, password = case.auth
                    if case.label == "wrong-password":
                        password = "wrong"
                    options |= {"username": username, "password": password}
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                    "proxies": [node(port, **options)],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                if dialer:
                    first = {"name": "First", "type": case.via, "server": LOOPBACK, "port": dialer.server_address[1]}
                    config["proxies"][0]["dialer-proxy"] = "First"
                    config["proxies"].append(first)
                with running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority[0])}):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    key = f"gost-relay-{case.label}"
                    view = request(controller, "/proxies/Relay")["body"]
                    results[key + "-view"] = {field: view.get(field) for field in ("type", "udp", "uot", "smux")}
                    if dialer:
                        results[key + "-view"]["dialer-proxy"] = view.get("dialer-proxy")
                    try:
                        results[key + "-tcp"] = stream_probe(proxy, TARGET, 12345, b"payload" * 2000, greeting=GREETING)
                    except (ConnectionError, TimeoutError):
                        results[key + "-tcp"] = False
                    if case.label != "wrong-password":
                        with udp_socket(timeout=6 if case.udp_errors else 3) as sender:
                            address = socks_address("::1", 12346)
                            for payload in (b"abc", b"", bytes(1200)):
                                sender.sendto(b"\0\0\0" + address + payload, (LOOPBACK, proxy))
                                received, peer = sender.recvfrom(65535)
                                assert peer == (LOOPBACK, proxy)
                                assert received == b"\0\0\0" + address + b"echo" + payload
                        results[key + "-udp"] = True
                    if dialer:
                        hops = [dialer.requests.get_nowait() for _ in range(dialer.requests.qsize())]
                        results[key + "-hops"] = [
                            [op, host, dest == port] for op, host, dest, *_ in hops
                        ]
                    wire = [list(record) for record in requests]
                    if case.label == "wrong-password":
                        # Compare the rejection on the wire. mihomo also retries the
                        # dial across all adapters, independently of the relay.
                        assert wire and all(record == wire[0] for record in wire)
                        wire = wire[:1]
                    results[key + "-wire"] = wire
    results.update(exercise_gost_udp_targets(binary, running_service, socks_address))
    results.update(exercise_gost_switch(binary, running_service, socks_address))
    return results


def exercise_gost_udp_targets(binary, running_service, socks_address):
    results = {}
    with stream_origin() as ready:
        for label, chain, forward, mux in (
            ("plain", (), False, False),
            ("forward", (), True, False),
            ("http-socks5", ("http", "socks5"), False, True),
            ("socks5-http", ("socks5", "http"), True, True),
        ):
            with ExitStack() as stack:
                hops = []
                nodes = []
                for index, via in enumerate(chain):
                    handler = ForwardHttpRelay if via == "http" else ForwardSocksRelay
                    hop = stack.enter_context(forward_relay(handler))
                    hops.append(hop)
                    nodes.append({
                        "type": via, "name": f"Hop{index}", "server": LOOPBACK, "port": hop.server_address[1],
                    })
                errors = (2,) if chain else ()
                datagrams = []
                port, requests = stack.enter_context(
                    relay_server(mux=mux, udp_errors=errors, datagrams=datagrams)
                )
                nodes.append({
                    "type": "gost-relay", "name": "Relay", "server": LOOPBACK, "port": port,
                    "udp": True, "mux": mux, "forward": forward,
                })
                for previous, node in zip(nodes, nodes[1:]):
                    node["dialer-proxy"] = previous["name"]
                proxy, = available_ports(1, udp=True)
                config = {
                    "mixed-port": proxy, "proxies": nodes,
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    first = stack.enter_context(udp_socket(timeout=3))
                    second = stack.enter_context(udp_socket(timeout=3))
                    addr = b"\0\0\0" + socks_address(LOOPBACK, 12346)
                    other = b"\0\0\0" + socks_address("::1", 12346)
                    dest = (LOOPBACK, proxy)
                    key = "gost-relay-targets-" + label

                    def exchange(sender, header, data):
                        sender.sendto(header + data, dest)
                        return sender.recvfrom(65535) == (header + b"echo" + data, dest)

                    results[key + "-initial"] = exchange(first, addr, b"first")
                    # 在同一来源端口切换目标后，按顺序发送发往原目标的标记包。
                    first.sendto(other + b"changed-address", dest)
                    first.sendto(b"\0\0\0" + socks_address(LOOPBACK, 12347) + b"changed-port", dest)
                    results[key + "-original"] = exchange(first, addr, b"original")
                    results[key + "-second"] = exchange(second, other, b"second")
                    results[key + "-empty"] = exchange(first, addr, b"")
                    results[key + "-data"] = [payload.decode() for payload in datagrams]
                    results[key + "-wire"] = [list(record) for record in requests]
                    for i, hop in enumerate(hops):
                        records = [hop.requests.get_nowait() for _ in range(hop.requests.qsize())]
                        results[f"{key}-hop-{i}"] = [
                            [op, host, dest_port == nodes[i + 1]["port"]] for op, host, dest_port, *_ in records
                        ]
    return results


def exercise_gost_switch(binary, running_service, socks_address):
    results = {}
    with stream_origin() as ready:
        for via in (False, True):
            with ExitStack() as stack:
                nodes, paths, records = [], [], []
                for name, handler in (("Left", ForwardHttpRelay), ("Right", ForwardSocksRelay)):
                    if via:
                        hop = stack.enter_context(forward_relay(handler))
                        records.append(hop.requests)
                        port = hop.server_address[1]
                        kind = "http" if name == "Left" else "socks5"
                    else:
                        paths.append([])
                        port, _ = stack.enter_context(relay_server(datagrams=paths[-1]))
                        kind = "gost-relay"
                    nodes.append({"name": name, "type": kind, "server": LOOPBACK, "port": port, "udp": not via})
                if via:
                    paths.append([])
                    port, _ = stack.enter_context(relay_server(datagrams=paths[-1]))
                    nodes.append({
                        "name": "Relay", "type": "gost-relay", "server": LOOPBACK,
                        "port": port, "udp": True, "dialer-proxy": "Pick",
                    })
                proxy, controller = available_ports(2, udp=True)
                config = {
                    "mixed-port": proxy, "secret": SECRET,
                    "external-controller": f"{LOOPBACK}:{controller}", "proxies": nodes,
                    "proxy-groups": [{"type": "select", "name": "Pick", "proxies": ["Left", "Right"]}],
                    "rules": [
                        f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                        "MATCH,Relay" if via else "MATCH,Pick",
                    ],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    dest = (LOOPBACK, proxy)
                    addr = b"\0\0\0" + socks_address(LOOPBACK, 12346)
                    key = "gost-relay-switch-" + ("dialer" if via else "node")
                    clients = [stack.enter_context(udp_socket(timeout=3)) for _ in range(3)]

                    def send(index, data):
                        client = clients[index]
                        client.sendto(addr + data, dest)
                        assert client.recvfrom(65535) == (addr + b"echo" + data, dest)

                    def find(state, index):
                        source_port = str(clients[index].getsockname()[1])
                        for item in state["connections"] or []:
                            meta = item["metadata"]
                            if meta["network"] == "udp" and meta["sourcePort"] == source_port:
                                return item
                        return None

                    def select(name):
                        return request(controller, "/proxies/Pick", "PUT", value={"name": name})["status"]

                    send(0, b"first")
                    initial = find(wait_snapshot(controller, lambda state: find(state, 0)), 0)
                    results[key + "-select"] = select("Right")
                    send(0, b"retained")
                    send(1, b"new")
                    results[key + "-restore"] = select("Left")
                    send(1, b"again")
                    send(2, b"restored")
                    state = wait_snapshot(controller, lambda state: all(find(state, i) for i in range(3)))
                    results[key + "-stable"] = initial["id"] == find(state, 0)["id"]
                    results[key + "-chains"] = [find(state, i)["chains"] for i in range(3)]
                    # 同一来源在原连接关闭后应使用最新选择，其他来源保留原路径。
                    closed = find(state, 1)["id"]
                    results[key + "-close"] = request(controller, "/connections/" + closed, "DELETE")["status"]
                    wait_snapshot(controller, lambda snapshot: find(snapshot, 1) is None)
                    send(1, b"reopened")
                    state = wait_snapshot(controller, lambda snapshot: find(snapshot, 1))
                    results[key + "-reopened"] = {
                        "different": find(state, 1)["id"] != closed,
                        "chains": find(state, 1)["chains"],
                        "other-unaffected": find(state, 0)["id"] == initial["id"],
                    }
                    results[key + "-paths"] = [[data.decode() for data in path] for path in paths]
                    if via:
                        results[key + "-hops"] = [queue.qsize() for queue in records]
    return results
