"""持续传输时 TLS 记录的长度。

mihomo 从 32 KiB 的缓冲中为各层首部和填充留出位置再读入，每次写出因而切成固定的几种长度，旁观者看记录
长度就能区分实现。用例让被测端持续发送 16 MiB，对端始终使用固定版，统计发送方向上应用数据记录的长度，
只比较占比达到 18% 的长度。套接字缓冲读到末尾时会产生零散的短记录，占比低于这个界限，不作比较。
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import socket
import sys
import tempfile
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parent))

from shadowsocks_cases import StreamingOrigin

LOOPBACK = "127.0.0.1"
NAME = "lab.test"
UUID = "5c5d62c4-7f4b-4b62-9a50-2b1f8a0a7c11"
PASSWORD = "record-length-loopback-secret"
SIZE = 16 << 20
SHARE = 0.18


class Origin(StreamingOrigin):
    def handle(self):
        order = self.request.recv(1)
        if order == b"D":
            self.request.sendall(bytes(SIZE))
            self.request.recv(1)
        elif order == b"U":
            left = SIZE
            while left:
                count = len(self.request.recv(1 << 18))
                if not count:
                    return
                left -= count
            self.request.sendall(b"k")


class Tap:
    """转发到上游，保留两个方向的全部字节。"""

    def __init__(self, upstream):
        self.upstream = upstream
        self.socket = socket.create_server((LOOPBACK, 0))
        self.port = self.socket.getsockname()[1]
        self.connections = []
        Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.socket.accept()
            except OSError:
                return
            server = socket.create_connection((LOOPBACK, self.upstream))
            record = bytearray(), bytearray()
            self.connections.append(record)
            for source, target, data in ((client, server, record[0]), (server, client, record[1])):
                Thread(target=self.pump, args=(source, target, data), daemon=True).start()

    @staticmethod
    def pump(source, target, record):
        try:
            while data := source.recv(1 << 18):
                record += data
                target.sendall(data)
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def common_lengths(data):
    lengths, start = Counter(), 0
    while start + 5 <= len(data):
        size = int.from_bytes(data[start + 3:start + 5], "big")
        if data[start] == 0x17:
            lengths[size] += 1
        start += 5 + size
    return sorted(size for size, count in lengths.items() if count >= SHARE * lengths.total())


def protocols(certificate, key):
    tls_in = {"certificate": certificate, "private-key": key}
    web = {"tls": True, "skip-cert-verify": True, "servername": NAME}
    tls_out = {"skip-cert-verify": True, "sni": NAME}
    ids = {"username": "u", "uuid": UUID}
    login = {"username": "u", "password": PASSWORD}
    vless_in, vless = {"type": "vless", "users": [ids], **tls_in}, {"type": "vless", "uuid": UUID, **web}
    vision = {"flow": "xtls-rprx-vision"}
    return {
        "vless-tls": (vless_in, vless),
        "vless-ws": (vless_in | {"ws-path": "/ws"}, vless | {"network": "ws", "ws-opts": {"path": "/ws"}}),
        "vless-vision": (vless_in | {"users": [ids | vision]}, vless | vision),
        "vmess-tls": (
            {"type": "vmess", "users": [ids | {"alterId": 0}], **tls_in},
            {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm", **web},
        ),
        "trojan": (
            {"type": "trojan", "users": [login], **tls_in}, {"type": "trojan", "password": PASSWORD, **tls_out},
        ),
        "http-tls": ({"type": "http", "users": [login], **tls_in}, {"type": "http", **login, "tls": True, **tls_out}),
        "anytls": (
            {"type": "anytls", "users": {"u": PASSWORD}, **tls_in},
            {"type": "anytls", "password": PASSWORD, **tls_out},
        ),
        "trusttunnel": (
            {"type": "trusttunnel", "users": [login], **tls_in}, {"type": "trusttunnel", **login, **tls_out},
        ),
    }


def transfer(proxy, origin, upload):
    with socket.create_connection((LOOPBACK, proxy), 60) as client:
        target = f"{LOOPBACK}:{origin}"
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            data = client.recv(1)
            assert data, "the proxy closed the tunnel"
            head += data
        if upload:
            client.sendall(b"U")
            client.sendall(bytes(SIZE))
            assert client.recv(1) == b"k"
            return
        client.sendall(b"D")
        left = SIZE
        while left:
            count = len(client.recv(1 << 18))
            assert count, "the download was truncated"
            left -= count


def observe(binary, reference, only=None):
    from reload_cases import available_ports
    from run import running_service
    from shadowsocks_cases import stream_origin, wait_for_stream
    from tls_fixtures import certificate_authority, issue_certificate

    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin(handler=Origin) as origin:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "record-length",
            f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n",
        )
        for name, (inbound, outbound) in protocols(certificate.read_text(), key.read_text()).items():
            for role in ("client", "server"):
                if only and not any(part in f"{name}-{role}" for part in only):
                    continue
                listen, mixed, proxy, entry = available_ports(4)
                tap = Tap(listen)
                server = {
                    "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
                    "listeners": [{"name": "in", "listen": LOOPBACK, "port": listen, **inbound}],
                }
                client = {
                    "mixed-port": proxy, "rules": ["MATCH,DIRECT"],
                    "proxies": [{"name": "out", "server": LOOPBACK, "port": tap.port, **outbound}],
                    "listeners": [
                        {"name": "entry", "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": "out"},
                    ],
                }
                with (
                    running_service(binary if role == "server" else reference, json.dumps(server), mixed),
                    running_service(binary if role == "client" else reference, json.dumps(client), proxy),
                ):
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    transfer(entry, origin, role == "client")
                sent = max((record[role == "server"] for record in tap.connections), key=len)
                results[f"{name}-{role}"] = common_lengths(bytes(sent))
                tap.socket.close()
    return results


def main():
    import run

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        reference = run.install_reference(args.reference_archive, Path(directory))
        expected = observe(reference, reference, args.only)
        run.compare(expected, observe(reference, reference, args.only), "reference repeat")
        if args.observe:
            print(json.dumps(expected, indent=1))
        if args.candidate:
            run.compare(expected, observe(args.candidate.resolve(), reference, args.only), "candidate")
            print(f"Candidate matches reference on {len(expected)} sustained transfers.")


if __name__ == "__main__":
    main()
