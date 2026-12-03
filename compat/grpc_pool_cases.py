from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import select
import socket
from socketserver import BaseRequestHandler
import struct
import tempfile
from threading import Barrier, Event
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


class Http2Tap(BaseRequestHandler):
    def handle(self):
        try:
            with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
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
                            if self.server.limit is None and not self.server.drop_pong:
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
            self.request.sendall(frame)


@contextmanager
def flow(proxy, origin):
    target = f"{LOOPBACK}:{origin}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as response:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\ncheck".encode())
        assert response.readline().split()[1:2] == [b"200"]
        while response.readline() not in (b"\r\n", b""):
            pass
        assert response.read(5) == b"check"
        yield response


def simultaneous_flows(proxy, origin):
    simultaneous = Barrier(6, timeout=TIMEOUT)
    established = Barrier(6, timeout=TIMEOUT)

    def exchange():
        simultaneous.wait()
        with flow(proxy, origin):
            established.wait()

    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = [executor.submit(exchange) for _ in range(6)]
        for future in futures:
            future.result()


@contextmanager
def client_fixture(
    binary, running_service, base, upstream, clear, ready, trust, options, *,
    limit=None, fail_first=False, drop_pong=False,
):
    proxy, = available_ports(1, udp=True)
    with forward_relay(Http2Tap) as tap:
        tap.upstream = upstream
        tap.clear = clear
        tap.ping = Event()
        tap.closed = Event()
        tap.limit = limit
        tap.fail_first = fail_first
        tap.drop_pong = drop_pong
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
        for (kind, secure), port in zip(
            (("vless", False), ("vless", True), ("vmess", False), ("vmess", True), ("trojan", True)),
            available_ports(5, udp=True), strict=True,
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
        server = {"listeners": listeners, "rules": ["MATCH,DIRECT"]}
        variants = (
            ("default", None),
            ("max-connections", {"max-connections": 3}),
            ("min-streams", {"max-connections": 3, "min-streams": 2}),
            ("max-streams", {"max-streams": 2}),
            ("mixed", {"max-connections": 2, "min-streams": 3, "max-streams": 1}),
            ("min-streams-only", {"min-streams": 2}),
        )
        with running_service(reference, json.dumps(server), listeners[0]["port"]):
            for label, profile in profiles.items():
                cases = variants if label == "vless-clear" else variants[:1]
                for option, options in cases:
                    with (
                        client_fixture(binary, running_service, *profile, ready, trust, options) as (proxy, tap),
                        ExitStack() as flows,
                    ):
                        counts = []
                        for _ in range(6):
                            flows.enter_context(flow(proxy, origin))
                            counts.append(tap.requests.qsize())
                        results[f"grpc-pool-{label}-{option}"] = counts
                        if option == "default":
                            with udp_socket(timeout=START_TIMEOUT) as sender, udp_socket(timeout=START_TIMEOUT) as target:
                                wait_for_udp(sender, proxy, target, socks_address(*target.getsockname()))
                                results[f"grpc-pool-{label}-tcp-udp"] = tap.requests.qsize()
            profile = profiles["vless-clear"]
            with client_fixture(binary, running_service, *profile, ready, trust, None) as (proxy, tap):
                simultaneous_flows(proxy, origin)
                results["grpc-pool-simultaneous-first-dial"] = 0 < tap.requests.qsize() < 6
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
            for interval in (0, 1):
                options = {"ping-interval": interval}
                with client_fixture(binary, running_service, *profile, ready, trust, options) as (proxy, tap):
                    with flow(proxy, origin) as response:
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
