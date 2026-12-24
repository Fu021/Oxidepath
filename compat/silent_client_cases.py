"""入站等待沉默或只说半句话的客户端多久，与固定版对比。

第一部分在 TCP 连接建立后不发数据，或只发出 ClientHello 的开头，覆盖各类监听器和
ShadowTLS、ResTLS、JLS 的伪装站点。第二部分完成 TLS 握手后发送残缺的 HTTP/1.1 请求、
HTTP/2 前言或单个字节。另比较 HTTP 代理的保持连接空闲后能否继续使用。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402
from http_inbound_cases import forward_relay  # noqa: E402
from reality_cases import Cover, configure_cover  # noqa: E402
from reality_fallback_cases import PARTIAL, TRUNCATED, attempt, listening  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "silent_client_expected.json"
LIMIT = 40
# 固定版各期限为 2、10 和 30 秒，按所在区间归类，免受机器负载影响。
BOUNDS = ((1.5, "at once"), (6, "2 s"), (20, "10 s"), (LIMIT - 2, "30 s"))
HELLOS = {"silent": b"", "partial-header": PARTIAL, "partial-hello": TRUNCATED}
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
NOT_FOUND = b"GET /none HTTP/1.1\r\nHost: a\r\n\r\n"
REQUESTS = {
    "silent": b"",
    "byte": b"\0",
    "partial-preface": PREFACE[:10],
    "preface": PREFACE,
    "preface-settings": PREFACE + bytes((0, 0, 0, 4, 0, 0, 0, 0, 0)),
    "partial-request": b"GET / HTTP/1.1\r\nHost: a\r\n",
    "request": NOT_FOUND,
    "second-partial-request": NOT_FOUND + b"GET / HT",
}
TLS = {"certificate": "cert.pem", "private-key": "key.pem"}
SHADOWSOCKS = {"type": "shadowsocks", "cipher": "aes-128-gcm", "password": "fixture"}
USERS = [{"username": "fixture", "password": "fixture"}]
IDS = [{"username": "fixture", "uuid": UUID}]
CAMOUFLAGED = ("shadowtls-1", "shadowtls-2", "shadowtls-3", "restls", "jls")


def bare_listeners(site):
    shadow = {"enable": True, "handshake": {"dest": site}}
    return {
        "shadowtls-1": SHADOWSOCKS | {"shadow-tls": shadow | {"version": 1}},
        "shadowtls-2": SHADOWSOCKS | {"shadow-tls": shadow | {"version": 2, "password": "fixture"}},
        "shadowtls-3": SHADOWSOCKS | {"shadow-tls": shadow | {
            "version": 3, "users": [{"name": "fixture", "password": "fixture"}],
        }},
        "restls": SHADOWSOCKS | {"res-tls": {"enable": True, "dest": site, "password": "fixture"}},
        "jls": SHADOWSOCKS | {"jls-config": {"enable": True, "sni": "localhost", "dest": site, "users": USERS}},
        "trojan": {"type": "trojan", "users": USERS} | TLS,
        "vless": {"type": "vless", "users": IDS} | TLS,
        "vmess-tls": {"type": "vmess", "users": IDS} | TLS,
        "vmess": {"type": "vmess", "users": IDS},
        "anytls": {"type": "anytls", "users": {"fixture": "fixture"}} | TLS,
        "trusttunnel": {"type": "trusttunnel", "users": USERS} | TLS,
        "https": {"type": "http"} | TLS,
        "http": {"type": "http"},
        "socks": {"type": "socks"},
        "mixed": {"type": "mixed"},
        "shadowsocks": SHADOWSOCKS,
        "shadowsocks-2022": SHADOWSOCKS | {
            "cipher": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==",
        },
        "snell": {"type": "snell", "psk": "fixture"},
    }


def request_listeners():
    websocket, grpc = {"ws-path": "/ws"}, {"grpc-service-name": "Tunnel"}
    result = {}
    for protocol, users in (("trojan", USERS), ("vless", IDS), ("vmess", IDS)):
        for network, options in (
            ("tcp", {}), ("ws", websocket), ("grpc", grpc), ("ws-grpc", websocket | grpc),
        ):
            result[f"{protocol}-{network}"] = {"type": protocol, "users": users} | options | TLS
    return result | {
        "vmess-plain-ws": {"type": "vmess", "users": IDS} | websocket,
        "vmess-plain-grpc": {"type": "vmess", "users": IDS} | grpc,
        "vless-xhttp": {"type": "vless", "users": IDS, "xhttp-config": {"path": "/x"}} | TLS,
        "trusttunnel": {"type": "trusttunnel", "users": USERS} | TLS,
        "anytls": {"type": "anytls", "users": {"fixture": "fixture"}} | TLS,
        "https": {"type": "http"} | TLS,
        "http": {"type": "http"},
    }


def lifetime(connection):
    """连接被断开的时间，以及 HTTP/1 应答的状态。"""
    began = time.monotonic()
    received = bytearray()
    while True:
        connection.settimeout(max(0.1, began + LIMIT - time.monotonic()))
        try:
            chunk = connection.recv(4096)
        except TimeoutError:
            closed = "open"
            break
        except (ConnectionError, ssl.SSLError):
            chunk = b""
        if not chunk:
            elapsed = time.monotonic() - began
            closed = next((name for bound, name in BOUNDS if elapsed < bound), "open")
            break
        received += chunk
    if received.startswith(b"HTTP/"):
        # 版本随固定版对前言的解析写成 HTTP/2.0，这里只比较状态。
        return closed, received.split(b"\r\n")[0].split(b" ", 1)[1].decode()
    return closed


def bare(port, site, first):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        if first:
            client.sendall(first)
        if site is None:
            return lifetime(client)
        site.settimeout(2)
        try:
            with site.accept()[0] as origin:
                origin.settimeout(2)
                try:
                    seen = len(origin.recv(4096))
                except TimeoutError:
                    seen = 0
                return {"site": seen, "client": lifetime(client)}
        except TimeoutError:
            return {"site": None, "client": lifetime(client)}


def request(port, name, listener, first):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        if "certificate" in listener:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            if name.endswith(("grpc", "xhttp", "trusttunnel")):
                context.set_alpn_protocols(["h2", "http/1.1"])
            client = context.wrap_socket(client)
        with client:
            if first:
                client.sendall(first)
            return lifetime(client)


def kept_alive(port, origin):
    """空闲超过 10 秒和 30 秒后，在同一条代理连接上继续发请求。"""
    message = (
        f"GET http://{LOOPBACK}:{origin}/ HTTP/1.1\r\nHost: {LOOPBACK}:{origin}\r\nProxy-Connection: keep-alive\r\n\r\n"
    ).encode()
    results = []
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        for wait in (0, 12, 32):
            time.sleep(wait)
            try:
                client.sendall(message)
                received = b""
                while not received.endswith(b"fixture"):
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    received += chunk
                results.append(received.split(b"\r\n")[0].decode() or "closed")
            except OSError:
                results.append("closed")
    return results


class Origin(Cover):
    def handle(self):
        while line := self.rfile.readline():
            if line == b"\r\n":
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nfixture")


def exercise(binary):
    from run import running_service

    with tempfile.TemporaryDirectory() as directory, forward_relay(Origin) as origin:
        _, certificate, key = configure_cover(origin, Path(directory))
        files = {"cert.pem": Path(certificate).read_bytes(), "key.pem": Path(key).read_bytes()}
        sites, listeners, cases = [], [], {}

        def listen(options):
            port, = available_ports(1)
            listeners.append({"name": f"Server{port}", "listen": LOOPBACK, "port": port} | options)
            return port

        for name in bare_listeners(""):
            for label, first in HELLOS.items():
                site = socket.create_server((LOOPBACK, 0))
                sites.append(site)
                port = listen(bare_listeners(f"{LOOPBACK}:{site.getsockname()[1]}")[name])
                cases[f"bare-{name}-{label}"] = (bare, port, site if name in CAMOUFLAGED else None, first)
        for name, options in request_listeners().items():
            port = listen(options)
            for label, first in REQUESTS.items():
                cases[f"request-{name}-{label}"] = (request, port, name, options, first)
        for name in ("http", "mixed"):
            cases[f"kept-alive-{name}"] = (kept_alive, listen({"type": name}), origin.server_address[1])
        ready, = available_ports(1)
        config = {"mixed-port": ready, "listeners": listeners, "rules": ["MATCH,DIRECT"]}
        try:
            with running_service(binary, json.dumps(config), ready, files), ThreadPoolExecutor(len(cases)) as pool:
                deadline = time.monotonic() + TIMEOUT
                while not all(listening(listener["port"]) for listener in listeners):
                    assert time.monotonic() < deadline, "listeners are not ready"
                    time.sleep(0.05)
                running = {name: pool.submit(*case) for name, case in cases.items()}
                observed = {name: attempt(future) for name, future in running.items()}
        finally:
            for site in sites:
                site.close()
    return json.loads(json.dumps(observed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite silent_client_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
        for name in sorted(failures):
            print(f"{name}: expected {expected.get(name)}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"silent-client: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
