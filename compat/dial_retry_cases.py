"""Exercise TCP and UDP retry budgets with a loopback upstream that can recover."""

import json
import socketserver
import struct
from queue import Queue

from controller_cases import LOOPBACK, TIMEOUT
from dial_time_cases import exercise_dial_time
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket


PAYLOAD = b"once-only"


class RetryRelay(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        kind = self.server.kind
        if kind == "http":
            request = self.rfile.readline()
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
            success = b"HTTP/1.1 200 OK\r\n\r\n"
            failure = b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n"
        elif kind == "socks5":
            version, count = self.rfile.read(2)
            assert version == 5 and 0 in self.rfile.read(count)
            self.wfile.write(b"\5\0")
            head = self.rfile.read(5)
            assert head[:4] == b"\5\1\0\3"
            request = head + self.rfile.read(head[4] + 2)
            success = b"\5\0\0\1\x7f\0\0\1\x01\xbb"
            failure = b"\5\0\0\x08" if self.server.bad_address else b"\5\5" + success[2:]
        else:
            head = self.rfile.read(4)
            assert head[:2] == b"\1\1"
            request = head + self.rfile.read(struct.unpack(">H", head[2:])[0])
            success = b"\1\0\0\0"
            failure = b"\1\2\0\0"

        self.server.requests.put(request)
        if self.server.requests.qsize() <= self.server.failures:
            if not self.server.close_early:
                self.wfile.write(failure)
            return
        self.wfile.write(success)
        try:
            payload = self.rfile.read(len(PAYLOAD))
            self.server.payloads.put(payload)
            if not self.server.close_after_data:
                self.wfile.write(payload)
        except (ConnectionError, TimeoutError):
            pass


def exercise_tcp_retry(binary, running_service):
    results = {}
    with stream_origin() as ready:
        for kind in ("http", "socks5", "gost-relay"):
            # The reference accepts a complete SOCKS5 refusal as success, but retries a truncated reply.
            socks = kind == "socks5"
            cases = [
                ("refused" if socks else "recover", 2, False),
                ("eof", 1, True),
                ("last", 9, socks),
                ("exhausted", 10, socks),
                ("after-data", 0, False),
            ]
            if socks:
                cases.append(("address-type", 1, False))
            for label, failures, close in cases:
                with forward_relay(RetryRelay) as relay:
                    relay.kind, relay.failures, relay.close_early = kind, failures, close
                    relay.bad_address = label == "address-type"
                    relay.close_after_data = label == "after-data"
                    relay.payloads = Queue()
                    proxy, = available_ports(1)
                    node = {"name": "Relay", "type": kind, "server": LOOPBACK, "port": relay.server_address[1]}
                    config = {
                        "mixed-port": proxy, "proxies": [node],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    with running_service(binary, json.dumps(config), proxy):
                        wait_for_stream(proxy, ready)
                        try:
                            echo = stream_probe(proxy, "retry.invalid", 443, PAYLOAD, timeout=12)
                        except ConnectionError:
                            echo = False
                        attempts = relay.requests.qsize()
                        records = {relay.requests.get_nowait() for _ in range(attempts)}
                        payloads = [relay.payloads.get_nowait() for _ in range(relay.payloads.qsize())]
                        assert all(data == PAYLOAD for data in payloads)
                        results[f"dial-retry-{kind}-{label}"] = {
                            "attempts": attempts, "echo": echo, "same-request": len(records) == 1,
                            "payload-count": len(payloads),
                        }
    return results


class RetryAssociate(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        greeting = self.rfile.read(3)
        assert greeting == b"\x05\x01\x00"
        self.server.requests.put(greeting)
        failure = self.server.failure if self.server.requests.qsize() <= self.server.failures else None
        if failure == "method-eof":
            return
        self.wfile.write(b"\x05\x00")
        request = self.rfile.read(10)
        assert request[:4] == b"\x05\x03\x00\x01"
        self.server.associates.append(request)
        if failure == "eof":
            return
        if failure == "short":
            self.wfile.write(b"\x05\x00\x00\x01\x7f")
            return
        if failure == "address-type":
            self.wfile.write(b"\x05\x00\x00\x08")
            return
        self.wfile.write(b"\x05\x00\x00\x01\x7f\0\0\1" + struct.pack("!H", self.server.port))
        self.connection.settimeout(None)
        self.rfile.read()


def exercise_socks_retry(binary, running_service, socks_address):
    results = {}
    with stream_origin() as ready:
        for failure, count in (("method-eof", 1), ("eof", 2), ("short", 1), ("address-type", 1), ("eof", 9)):
            with (
                forward_relay(RetryAssociate) as upstream,
                udp_socket(timeout=6) as relay, udp_socket(timeout=2) as sender,
            ):
                upstream.port = relay.getsockname()[1]
                upstream.failure, upstream.failures = failure, count
                upstream.associates = []
                proxy, = available_ports(1, udp=True)
                node = {
                    "name": "Relay", "type": "socks5", "server": LOOPBACK,
                    "port": upstream.server_address[1], "udp": True,
                }
                config = {
                    "mixed-port": proxy, "proxies": [node],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    peers = set()
                    for target, data in ((LOOPBACK, b"initial"), ("::1", b"second")):
                        frame = b"\0\0\0" + socks_address(target, 12345) + data
                        sender.sendto(frame, (LOOPBACK, proxy))
                        received, peer = relay.recvfrom(65535)
                        assert received == frame
                        peers.add(peer)
                        relay.sendto(frame, peer)
                        assert sender.recvfrom(65535) == (frame, (LOOPBACK, proxy))
                    results[f"dial-retry-socks5-udp-{failure}-{count}"] = {
                        "attempts": upstream.requests.qsize(), "associates": len(upstream.associates),
                        "same-request": len(set(upstream.associates)) == 1, "peers": len(peers),
                    }
    return results


def exercise_dial_retry(binary, running_service, socks_address):
    return (
        exercise_tcp_retry(binary, running_service)
        | exercise_socks_retry(binary, running_service, socks_address)
        | exercise_dial_time(binary, running_service, socks_address)
    )
