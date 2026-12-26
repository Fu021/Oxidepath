"""Observe dns.ipv6-timeout dual-stack behavior, background AAAA caching, and DNS/geo config options."""

from collections import Counter
from contextlib import contextmanager
import json
import socket
import socketserver
import threading
import time

from controller_cases import LOOPBACK
from dns_cases import upstream_response
from reload_cases import available_ports


class TagServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


class TagServerV6(TagServer):
    address_family = socket.AF_INET6


def make_tag_handler(tag):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                _ = self.request.recv(16)
                self.request.sendall(tag)
            except OSError:
                pass

    return Handler


class ThreadedDnsServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True


@contextmanager
def delayed_aaaa_dns(delay_seconds):
    queries = Counter()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            packet, sock = self.request
            pos = 12
            while packet[pos] != 0:
                pos += 1 + packet[pos]
            qtype = int.from_bytes(packet[pos + 1:pos + 3], "big")
            if qtype == 28:
                time.sleep(delay_seconds)
                reply = upstream_response(packet, queries, "udp", {("slow6.test.", 28): ("::1", 60)})
            else:
                reply = upstream_response(packet, queries, "udp", {("slow6.test.", 1): (LOOPBACK, 60)})
            sock.sendto(reply, self.client_address)

    with ThreadedDnsServer((LOOPBACK, 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join(2)


@contextmanager
def dual_stack_tagged_origins():
    for _ in range(30):
        s4 = TagServer((LOOPBACK, 0), make_tag_handler(b"v4"))
        port = s4.server_address[1]
        try:
            s6 = TagServerV6(("::1", port), make_tag_handler(b"v6"))
            break
        except OSError:
            s4.server_close()
    else:
        raise RuntimeError("Could not bind dual-stack tagged origins")
    t4 = threading.Thread(target=s4.serve_forever, daemon=True)
    t6 = threading.Thread(target=s6.serve_forever, daemon=True)
    t4.start()
    t6.start()
    try:
        yield port
    finally:
        s4.shutdown()
        s6.shutdown()
        s4.server_close()
        s6.server_close()
        t4.join(2)
        t6.join(2)


def single_connect(proxy_port, host, port):
    # 独占源端口，避免并行的回环测试碰到代理已有的出站连接。
    with socket.create_connection((LOOPBACK, proxy_port), timeout=2, source_address=(LOOPBACK, 0)) as sock:
        sock.settimeout(2)
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(1024)
            if not chunk:
                return "eof"
            head += chunk
        if not head.startswith(b"HTTP/1.1 200"):
            return "http-err"
        sock.sendall(b"ping")
        return sock.recv(2, socket.MSG_WAITALL).decode("ascii", errors="replace")


def wait_for_direct(proxy_port, target_port):
    """先确认端到端转发可用，数字地址不会提前填充待测域名的缓存。"""
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            if single_connect(proxy_port, LOOPBACK, target_port) == "v4":
                return
        except OSError:
            pass
        time.sleep(0.02)
    raise RuntimeError("IPv4 origin not reachable through the proxy")


def exercise_dns_ipv6_timeout(binary, running_service, check_config):
    results = {}
    for name, cfg in (
        ("ipv6-timeout-300", {"dns": {"enable": True, "ipv6": True, "ipv6-timeout": 300, "nameserver": ["127.0.0.1:53"]}}),
        ("ipv6-timeout-0", {"dns": {"enable": True, "ipv6": True, "ipv6-timeout": 0, "nameserver": ["127.0.0.1:53"]}}),
        ("ipv6-timeout-neg", {"dns": {"enable": True, "ipv6": True, "ipv6-timeout": -1, "nameserver": ["127.0.0.1:53"]}}),
        ("ipv6-timeout-str", {"dns": {"enable": True, "ipv6": True, "ipv6-timeout": "bad", "nameserver": ["127.0.0.1:53"]}}),
        ("cache-max-0", {"dns": {"enable": True, "cache-max-size": 0, "nameserver": ["127.0.0.1:53"]}}),
        ("cache-max-neg", {"dns": {"enable": True, "cache-max-size": -1, "nameserver": ["127.0.0.1:53"]}}),
        ("cache-alg-lru", {"dns": {"enable": True, "cache-algorithm": "lru", "nameserver": ["127.0.0.1:53"]}}),
        ("cache-alg-arc", {"dns": {"enable": True, "cache-algorithm": "arc", "nameserver": ["127.0.0.1:53"]}}),
        ("cache-alg-list", {"dns": {"enable": True, "cache-algorithm": [1], "nameserver": ["127.0.0.1:53"]}}),
        ("geodata-loader-std", {"geodata-loader": "standard"}),
        ("geodata-loader-mem", {"geodata-loader": "memconservative"}),
        ("geodata-loader-list", {"geodata-loader": [1]}),
        ("geosite-matcher-succinct", {"geosite-matcher": "succinct"}),
        ("geosite-matcher-mph", {"geosite-matcher": "mph"}),
        ("geosite-matcher-list", {"geosite-matcher": [1]}),
    ):
        results[f"dns-options-cfg-{name}"] = check_config(binary, json.dumps(cfg | {"rules": ["MATCH,DIRECT"]}))

    with delayed_aaaa_dns(0.28) as dns_port, dual_stack_tagged_origins() as target_port:
        for label, timeout_ms in (("short-50", 50), ("zero-default", 0), ("long-600", 600)):
            mixed, = available_ports(1, udp=True)
            cfg = {
                "mixed-port": mixed,
                "ipv6": True,
                "proxies": [{"name": "Prefer6", "type": "direct", "ip-version": "ipv6-prefer"}],
                "dns": {
                    "enable": True,
                    "ipv6": True,
                    "ipv6-timeout": timeout_ms,
                    "nameserver": [f"udp://{LOOPBACK}:{dns_port}"],
                },
                "rules": ["MATCH,Prefer6"],
            }
            with running_service(binary, json.dumps(cfg), mixed):
                wait_for_direct(mixed, target_port)
                first = single_connect(mixed, "slow6.test", target_port)
                time.sleep(0.40)
                second = single_connect(mixed, "slow6.test", target_port)
            results[f"dns-ipv6-timeout-{label}"] = {"first": first, "second": second}
    return results
