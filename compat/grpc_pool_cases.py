from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import select
import socket
from socketserver import BaseRequestHandler
import struct
import tempfile
from threading import Barrier, Event, Lock
import time

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD
from udp_cases import START_TIMEOUT, udp_socket, wait_for_udp
from vless_cases import UUID


PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SNI = "grpc-pool.test"
GOAWAY_PING = b"goaway!!"
TAP_SOURCE = ("127.0.0.2", 0)
CLIENT_SOURCE = ("127.0.0.3", 0)


class Http2Tap(BaseRequestHandler):
    def handle(self):
        try:
            with socket.create_connection(
                (LOOPBACK, self.server.upstream), TIMEOUT, source_address=TAP_SOURCE,
            ) as upstream:
                self.server.requests.put(self.request)
                if self.server.fail_first and self.server.requests.qsize() == 1:
                    return
                buffer = bytearray()
                replies = bytearray()
                preface = False
                while readable := select.select((self.request, upstream), [], [], None)[0]:
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        if source is upstream:
                            if not self.server.inspect_replies:
                                self.request.sendall(data)
                            else:
                                replies.extend(data)
                                self.forward_frames(replies)
                            continue
                        if self.server.clear:
                            buffer.extend(data)
                            if not preface and len(buffer) >= len(PREFACE):
                                assert buffer[:len(PREFACE)] == PREFACE
                                del buffer[:len(PREFACE)]
                                preface = True
                            if preface:
                                self.observe(buffer)
                        upstream.sendall(data)
        except OSError:
            pass
        finally:
            self.server.closed.set()

    def observe(self, buffer):
        while len(buffer) >= 9:
            size = int.from_bytes(buffer[:3], "big")
            if len(buffer) < 9 + size:
                break
            if buffer[3:5] == b"\x06\x00":
                self.server.ping.set()
            if buffer[3:5] == b"\x06\x01" and buffer[9:9 + size] == GOAWAY_PING:
                self.server.goaway_ack.set()
            del buffer[:9 + size]

    def forward_frames(self, buffer):
        while len(buffer) >= 9:
            size = int.from_bytes(buffer[:3], "big")
            if len(buffer) < 9 + size:
                break
            frame = buffer[:9 + size]
            del buffer[:9 + size]
            if frame[3:5] == b"\x06\x01" and self.server.drop_pong:
                continue
            if frame[3:5] == b"\x04\x00" and self.server.limit is not None:
                frame.extend(struct.pack("!HI", 3, self.server.limit))
                frame[:3] = (size + 6).to_bytes(3, "big")
            with self.server.reply_lock:
                self.request.sendall(frame)


@contextmanager
def flow(proxy, origin):
    target = f"{LOOPBACK}:{origin}"
    with (
        socket.create_connection((LOOPBACK, proxy), TIMEOUT, source_address=CLIENT_SOURCE) as client,
        client.makefile("rb") as response,
    ):
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\ncheck".encode())
        assert response.readline().split()[1:2] == [b"200"]
        while response.readline() not in (b"\r\n", b""):
            pass
        assert response.read(5) == b"check"
        yield client, response


def simultaneous_flows(proxy, origin):
    simultaneous = Barrier(6, timeout=TIMEOUT)
    established = Barrier(6, timeout=TIMEOUT)

    def exchange():
        simultaneous.wait()
        with flow(proxy, origin):
            established.wait()
        return True

    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = [executor.submit(exchange) for _ in range(6)]
        return all(future.result() for future in futures)


@contextmanager
def client_fixture(
    binary, running_service, base, upstream, clear, ready, trust, options, *,
    limit=None, fail_first=False, drop_pong=False, observe_goaway=False,
):
    proxy, = available_ports(1, udp=True)
    with forward_relay(Http2Tap) as tap:
        tap.upstream = upstream
        tap.clear = clear
        tap.ping = Event()
        tap.goaway_ack = Event()
        tap.closed = Event()
        tap.limit = limit
        tap.fail_first = fail_first
        tap.drop_pong = drop_pong
        tap.inspect_replies = limit is not None or drop_pong or observe_goaway
        tap.reply_lock = Lock()
        node = base | {
            "name": "Relay", "server": LOOPBACK, "port": tap.server_address[1], "network": "grpc",
        }
        if options is not None:
            node["grpc-opts"] = options
        config = {
            "mixed-port": proxy, "proxies": [node],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
        }
        with running_service(binary, json.dumps(config), proxy, environment=trust):
            wait_for_stream(proxy, ready)
            yield proxy, tap


def exercise_grpc_config(binary, check_config):
    results = {}
    node = {
        "name": "Relay", "type": "vless", "server": LOOPBACK, "port": 443,
        "uuid": UUID, "network": "grpc",
    }
    for label, options in (
        ("null-block", None),
        ("null-fields", {"max-connections": None, "ping-interval": None, "grpc-service-name": None}),
        ("decimal", {"max-connections": "2", "max-streams": "1_000", "ping-interval": "+1"}),
        ("radices", {"max-connections": "0x_3", "min-streams": "0b10", "max-streams": "010"}),
        ("negative", {"max-connections": "-0o2", "min-streams": "-9223372036854775808"}),
        ("float", {"max-connections": 2.9}),
        ("unsigned", {"max-connections": 18446744073709551615}),
        ("numeric-headers", {"grpc-service-name": 123, "grpc-user-agent": 1.25}),
        ("invalid-text", {"ping-interval": "fast"}),
        ("invalid-octal", {"max-streams": "09"}),
        ("invalid-underscore", {"max-streams": "0b__10"}),
        ("invalid-overflow", {"max-streams": "9223372036854775808"}),
        ("invalid-bool", {"max-connections": True}),
        ("invalid-header-bool", {"grpc-user-agent": True}),
    ):
        results[f"grpc-config-{label}"] = check_config(binary, json.dumps({"proxies": [
            node | {"grpc-opts": options},
        ]}))
    return results


def exercise_grpc_pool(binary, reference, running_service, socks_address):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "grpc-pool",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        security = {"certificate": certificate.read_text(), "private-key": key.read_text()}
        trust = {"SSL_CERT_FILE": str(authority[0])}
        listeners = []
        profiles = {}
        upstream_ready, *ports = available_ports(6, udp=True)
        for (kind, secure), port in zip(
            (("vless", False), ("vless", True), ("vmess", False), ("vmess", True), ("trojan", True)),
            ports, strict=True,
        ):
            label = f"{kind}-{'tls' if secure else 'clear'}"
            credentials = {"password": PASSWORD} if kind == "trojan" else {"uuid": UUID}
            listener = {
                "name": label, "type": kind, "listen": LOOPBACK, "port": port,
                "users": [{"username": "client"} | credentials], "grpc-service-name": "GunService",
            }
            listener.update(security if secure else {"allow-insecure": True})
            listeners.append(listener)
            node = {"type": kind, "udp": True} | credentials
            if kind == "trojan":
                node["sni"] = SNI
            else:
                node.update(tls=secure, servername=SNI)
                if kind == "vmess":
                    node.update(cipher="aes-128-gcm", alterId=0)
            profiles[label] = (node, port, not secure)
        server = {"listeners": listeners, "mixed-port": upstream_ready, "rules": ["MATCH,DIRECT"]}
        variants = (
            ("default", None),
            ("max-connections", {"max-connections": 3}),
            ("min-streams", {"max-connections": 3, "min-streams": 2}),
            ("max-streams", {"max-streams": 2}),
            ("mixed", {"max-connections": 2, "min-streams": 3, "max-streams": 1}),
            ("min-streams-only", {"min-streams": 2}),
            ("numeric-text", {"max-connections": "0x3", "min-streams": "0b10"}),
        )
        with running_service(reference, json.dumps(server), listeners[0]["port"]):
            wait_for_stream(upstream_ready, ready)
            for label, profile in profiles.items():
                cases = variants if label == "vless-clear" else variants[:1]
                for option, options in cases:
                    with (
                        client_fixture(binary, running_service, *profile, ready, trust, options) as (proxy, tap),
                        ExitStack() as flows,
                    ):
                        counts = []
                        for index in range(6):
                            try:
                                flows.enter_context(flow(proxy, origin))
                            except (AssertionError, OSError) as error:
                                error.add_note(f"gRPC {label} {option}, stream {index + 1}")
                                raise
                            counts.append(tap.requests.qsize())
                        results[f"grpc-pool-{label}-{option}"] = counts
                        if option == "default":
                            with udp_socket(timeout=START_TIMEOUT) as sender, udp_socket(timeout=START_TIMEOUT) as target:
                                wait_for_udp(sender, proxy, target, socks_address(*target.getsockname()))
                                results[f"grpc-pool-{label}-tcp-udp"] = tap.requests.qsize()
            profile = profiles["vless-clear"]
            with client_fixture(binary, running_service, *profile, ready, trust, None) as (proxy, _):
                results["grpc-pool-simultaneous-first-dial"] = simultaneous_flows(proxy, origin)
            with (
                client_fixture(binary, running_service, *profile, ready, trust, None, limit=2) as (proxy, tap),
                ExitStack() as flows,
            ):
                counts = []
                for _ in range(5):
                    flows.enter_context(flow(proxy, origin))
                    counts.append(tap.requests.qsize())
                results["grpc-pool-peer-stream-limit"] = counts
            with client_fixture(
                binary, running_service, *profile, ready, trust, {"max-streams": 2},
            ) as (proxy, tap):
                with ExitStack() as flows:
                    for _ in range(2):
                        flows.enter_context(flow(proxy, origin))
                    results["grpc-pool-concurrent-before-close"] = tap.requests.qsize()
                time.sleep(0.15)
                with flow(proxy, origin):
                    results["grpc-pool-reuse-after-close"] = tap.requests.qsize()
            with client_fixture(
                binary, running_service, *profile, ready, trust, None, fail_first=True,
            ) as (proxy, tap):
                try:
                    with flow(proxy, origin):
                        pass
                except (AssertionError, ConnectionError, TimeoutError):
                    pass
                with flow(proxy, origin):
                    results["grpc-pool-recover-initial-failure"] = tap.requests.qsize()
            with client_fixture(
                binary, running_service, *profile, ready, trust, None, observe_goaway=True,
            ) as (proxy, tap):
                with flow(proxy, origin) as (client, response):
                    peer = tap.requests.get(timeout=TIMEOUT)
                    tap.requests.put(peer)
                    with tap.reply_lock:
                        peer.sendall(
                            b"\0\0\x08\x07\0\0\0\0\0" + struct.pack("!II", 1, 0)
                            + b"\0\0\x08\x06\0\0\0\0\0" + GOAWAY_PING
                        )
                    assert tap.goaway_ack.wait(TIMEOUT)
                    with flow(proxy, origin):
                        client.sendall(b"still-live")
                        results["grpc-pool-goaway"] = (
                            tap.requests.qsize() == 2 and response.read(10) == b"still-live"
                        )
            for interval in (0, 1):
                options = {"ping-interval": interval}
                with client_fixture(binary, running_service, *profile, ready, trust, options) as (proxy, tap):
                    with flow(proxy, origin) as (_, response):
                        results[f"grpc-pool-ping-{interval}"] = tap.ping.wait(1.6)
                        tap.requests.get(timeout=TIMEOUT).shutdown(socket.SHUT_RDWR)
                        assert response.read(1) == b""
                    with flow(proxy, origin):
                        results[f"grpc-pool-reconnect-{interval}"] = 1 + tap.requests.qsize()
            with client_fixture(
                binary, running_service, *profile, ready, trust, {"ping-interval": 1}, drop_pong=True,
            ) as (proxy, tap):
                with flow(proxy, origin):
                    assert tap.ping.wait(TIMEOUT)
                results["grpc-pool-reconnect-after-missed-pong"] = tap.closed.wait(22)
                with flow(proxy, origin):
                    results["grpc-pool-reconnect-after-missed-pong"] &= tap.requests.qsize() == 2
    return results
