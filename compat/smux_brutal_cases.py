"""用独立的 smux v1 对端检查带宽协商与失败重试。"""

import json
import socket
import socketserver
import struct

from controller_cases import LOOPBACK, TIMEOUT
from gost_relay_cases import exact
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import PASSWORD, stream_origin, stream_probe, wait_for_stream
from vless_xhttp_reuse_cases import ConnectionTap


DOMAIN = b"_BrutalBwExchange"
EXCHANGE = b"\x00\x00\x03" + bytes([len(DOMAIN)]) + DOMAIN + b"\x00\x00"
ENDPOINT = "sp.mux.sing-box.arpa:444"


def frame(command, stream_id, payload=b""):
    return struct.pack("<BBHI", 1, command, len(payload), stream_id) + payload


class FrameReader:
    def __init__(self, sock, stream_id):
        self.sock = sock
        self.stream_id = stream_id
        self.buffer = bytearray()

    def read(self, size):
        while len(self.buffer) < size:
            version, command, length, stream_id = struct.unpack("<BBHI", exact(self.sock, 8))
            assert version == 1
            chunk = exact(self.sock, length)
            if stream_id != self.stream_id:
                continue
            if command == 1:
                raise EOFError
            if command == 2:
                self.buffer.extend(chunk)
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def message(self):
        length = 0
        for shift in (0, 7, 14):
            byte = self.read(1)[0]
            length |= (byte & 127) << shift
            if byte < 128:
                return self.read(length).decode()
        raise AssertionError("invalid error message length")


def connect(sock, endpoint):
    with sock.makefile("rb", buffering=0) as reader:
        if endpoint:
            sock.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode())
            assert reader.readline().split()[1:2] == [b"200"]
        else:
            assert reader.readline().split()[:2] == [b"CONNECT", ENDPOINT.encode()]
        while reader.readline() not in (b"\r\n", b""):
            pass
        if not endpoint:
            sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")


class BrutalRelay(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(TIMEOUT)
        try:
            connect(sock, None)
            assert exact(sock, 2) == b"\0\0"
            first = FrameReader(sock, 3)
            assert first.read(len(EXCHANGE)) == EXCHANGE
            self.server.requests.put(int.from_bytes(first.read(8), "big"))
            if not self.server.accept_exchange:
                sock.sendall(frame(2, 3, b"\0\0\x04nope"))
                return
            sock.sendall(frame(2, 3, b"\0\1" + struct.pack(">Q", 1234567)))
            target = b"test.invalid"
            request = b"\0\0\3" + bytes([len(target)]) + target + struct.pack(">H", 443)
            second = FrameReader(sock, 5)
            assert second.read(len(request)) == request
            assert second.read(5) == b"hello"
            sock.sendall(frame(2, 5, b"\0hello"))
            exact(sock, 8)
        except (TimeoutError, EOFError, ConnectionError):
            pass


def exercise_smux_brutal(binary, reference, running_service):
    results = {}
    with stream_origin() as ready:
        for label, down, accept in (
            ("basic", 5, True), ("rate", "120 KBps", True), ("invalid", "invalid", True), ("deny", 10, False),
        ):
            with forward_relay(BrutalRelay) as server:
                server.accept_exchange = accept
                proxy, = available_ports(1)
                options = {
                    "enabled": True, "protocol": "smux",
                    "brutal-opts": {"enabled": True, "up": "20", "down": down},
                }
                node = {
                    "name": "Relay", "type": "http", "server": LOOPBACK,
                    "port": server.server_address[1], "smux": options,
                }
                config = {
                    "mixed-port": proxy, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    try:
                        echoed = stream_probe(proxy, "test.invalid", 443, b"hello", timeout=10)
                    except ConnectionError:
                        echoed = False
                    attempts = server.requests.qsize()
                    rates = {server.requests.get_nowait() for _ in range(attempts)}
                    results[f"smux-brutal-outbound-{label}"] = {
                        "echo": echoed, "attempts": attempts, "receive-bps": sorted(rates),
                    }
        for label, options in (
            ("absent", {}), ("disabled", {"brutal": {"enabled": False}}),
            ("enabled", {"brutal": {"enabled": True, "up": 10, "down": "5"}}),
        ):
            upstream, mixed, proxy = available_ports(3)
            ss = {"cipher": "aes-128-gcm", "password": PASSWORD, "port": upstream}
            server = {
                "mixed-port": mixed, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,REJECT"],
                "listeners": [ss | {"type": "shadowsocks", "name": "SS", "listen": LOOPBACK, "mux-option": options}],
            }
            client = {
                "mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                "proxies": [ss | {"type": "ss", "server": LOOPBACK, "name": "Relay"}],
            }
            with (
                running_service(binary, json.dumps(server), mixed),
                running_service(reference, json.dumps(client), proxy),
            ):
                wait_for_stream(mixed, ready)
                wait_for_stream(proxy, ready)
                with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as sock:
                    connect(sock, ENDPOINT)
                    sock.sendall(b"\0\0" + frame(0, 3) + frame(2, 3, EXCHANGE + struct.pack(">Q", 123456)))
                    response = FrameReader(sock, 3)
                    assert response.read(1) == b"\0"
                    accepted = response.read(1) == b"\1"
                    if label == "enabled":
                        with socket.socket() as probe:
                            try:
                                probe.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"brutal")
                            except FileNotFoundError:
                                expected = (
                                    "enable TCP Brutal: setsockopt IPPROTO_TCP TCP_CONGESTION brutal: "
                                    "no such file or directory: please make sure you have installed the tcp-brutal kernel module"
                                )
                                valid = not accepted and response.message() == expected
                            else:
                                valid = accepted and int.from_bytes(response.read(8), "big") == 625000
                        results["smux-brutal-inbound-enabled"] = {"matches-kernel": valid}
                    else:
                        results[f"smux-brutal-inbound-{label}"] = {
                            "accepted": accepted, "message": "" if accepted else response.message(),
                        }
    return results


def exercise_brutal_rejection(binary, reference, running_service):
    results = {}
    with stream_origin() as ready, stream_origin() as echo:
        for side, client, server in (("outbound", binary, reference), ("inbound", reference, binary)):
            for protocol in ("h2mux", "yamux", "smux"):
                with forward_relay(ConnectionTap) as tap:
                    upstream, mixed, proxy = available_ports(3)
                    tap.upstream = upstream
                    ss = {"cipher": "aes-128-gcm", "password": PASSWORD}
                    listener = ss | {"name": "Service", "type": "shadowsocks", "listen": LOOPBACK, "port": upstream}
                    node = ss | {
                        "name": "Relay", "type": "ss", "server": LOOPBACK, "port": tap.server_address[1],
                        "smux": {
                            "enabled": True, "protocol": protocol, "padding": True,
                            "brutal-opts": {"enabled": True, "up": "5", "down": "3"},
                        },
                    }
                    source = {
                        "mixed-port": proxy, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    dest = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
                    with (
                        running_service(server, json.dumps(dest), mixed),
                        running_service(client, json.dumps(source), proxy),
                    ):
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        try:
                            echoed = stream_probe(proxy, LOOPBACK, echo, b"hello", timeout=10)
                        except ConnectionError:
                            echoed = False
                        results[f"smux-brutal-deny-{side}-{protocol}"] = {
                            "echo": echoed, "attempts": tap.requests.qsize(),
                        }
    return results
