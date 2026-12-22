"""出站 TLS 在线路上的形态，与固定版对比。

记录代理夹在被测客户端与固定版服务端之间，保存密文方向的原始字节。每个协议依次建立两条连接，每条都上传 300,000 字节后关闭。比较未设置
`client-fingerprint` 时的 ClientHello（套件、曲线、签名算法、版本、密钥份额、扩展顺序与长度）、第二条连接是否携带会话恢复标识、
应用数据记录的长度是否按 Go 的动态分段增长、稳定后的最大记录长度，以及关闭前是否发送 close_notify。

GREASE 值统一记为 `G`，随机数和密钥内容不比较。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
from threading import Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from anytls_cases import server_credentials  # noqa: E402
from anytls_fingerprint_cases import grease  # noqa: E402
from controller_cases import LOOPBACK  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from run import running_service  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "tls_wire_expected.json"
PASSWORD = "wire-password"
UUID = "6b0c2b7e-0f7a-4a5d-9a53-3a1f1d0c0001"
SERVER_NAME = "anytls.test"
UPLOAD = 300_000
SEGMENT = 1208
MAX_RECORD = 16 * 1024


class Recorder:
    """转发并保存每条连接客户端方向的字节。"""

    def __init__(self, target):
        self.listener = socket.create_server((LOOPBACK, 0))
        self.port = self.listener.getsockname()[1]
        self.target = target
        self.uploads = []
        Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            origin = socket.create_connection((LOOPBACK, self.target))
            upload = bytearray()
            self.uploads.append(upload)
            Thread(target=self.pump, args=(client, origin, upload), daemon=True).start()
            Thread(target=self.pump, args=(origin, client, bytearray()), daemon=True).start()

    @staticmethod
    def pump(source, destination, data):
        try:
            while chunk := source.recv(65536):
                data += chunk
                destination.sendall(chunk)
        except OSError:
            pass
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def records(data):
    found, offset = [], 0
    while offset + 5 <= len(data):
        length = int.from_bytes(data[offset + 3:offset + 5], "big")
        found.append((data[offset], length))
        offset += 5 + length
    return found


def client_hello(data):
    """返回去掉随机内容的 ClientHello，以及它是否携带会话恢复标识。"""
    message = bytes(data[5:5 + int.from_bytes(data[3:5], "big")])
    assert message[0] == 1, message[:1]

    def words(raw):
        return ["G" if grease(value) else value for (value,) in struct.iter_unpack("!H", raw)]

    session = message[38]
    offset = 39 + session
    length = int.from_bytes(message[offset:offset + 2], "big")
    shape = {
        "record-version": data[1:3].hex(),
        "session-id": session,
        "ciphers": words(message[offset + 2:offset + 2 + length]),
        "length": len(message),
        "extensions": [],
    }
    offset += 2 + length
    offset += 1 + message[offset] + 2
    resumed = False
    while offset < len(message):
        kind, length = struct.unpack_from("!HH", message, offset)
        body = message[offset + 4:offset + 4 + length]
        offset += 4 + length
        shape["extensions"] += words(kind.to_bytes(2, "big"))
        if kind == 10:
            shape["groups"] = words(body[2:])
        elif kind == 13:
            shape["signatures"] = words(body[2:])
        elif kind == 16:
            shape["alpn"] = body[2:].decode()
        elif kind == 43:
            shape["versions"] = words(body[1:])
        elif kind == 51:
            shares, position = [], 2
            while position < len(body):
                group, size = struct.unpack_from("!HH", body, position)
                shares.append(words(group.to_bytes(2, "big")) + [size])
                position += 4 + size
            shape["shares"] = shares
        elif kind == 41:
            resumed = True
    return shape, resumed


def paced(application):
    """每条记录都不超过 Go 在该位置允许的长度，且达到阈值后用满 16 KiB。"""
    overhead = 5 + 16 + 1
    sent = 0
    for index, length in enumerate(application):
        payload = length - 17
        if sent < 128 * 1024 and payload > min((SEGMENT - overhead) * (index + 1), MAX_RECORD):
            return False
        sent += payload + overhead
    return True


def sink():
    """收满一份上传后回一个字节。"""
    listener = socket.create_server((LOOPBACK, 0))

    def serve(connection):
        with connection:
            try:
                remaining = UPLOAD
                while remaining and (chunk := connection.recv(65536)):
                    remaining -= len(chunk)
                connection.sendall(b"k")
                connection.recv(1)
            except OSError:
                pass

    def accept():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            Thread(target=serve, args=(connection,), daemon=True).start()

    Thread(target=accept, daemon=True).start()
    return listener


def upload(proxy, origin):
    with socket.create_connection((LOOPBACK, proxy), timeout=15) as client:
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + origin.to_bytes(2, "big"))
        assert client.recv(10)[:2] == b"\x05\x00"
        client.sendall(b"u" * UPLOAD)
        reply = client.recv(1)
        assert reply == b"k", reply


def nodes(certificate, private_key):
    """每个协议的服务端监听器与客户端节点字段。"""
    tls = {"certificate": certificate, "private-key": private_key}
    users = [{"username": "u", "password": PASSWORD}]
    identity = [{"username": "u", "uuid": UUID}]
    named = {"tls": True, "servername": SERVER_NAME, "uuid": UUID}
    return {
        "anytls": (tls | {"users": {"u": PASSWORD}}, {"password": PASSWORD, "sni": SERVER_NAME, "disable-reuse": True}),
        "anytls-alpn": (
            tls | {"type": "anytls", "users": {"u": PASSWORD}},
            {"type": "anytls", "password": PASSWORD, "sni": SERVER_NAME, "disable-reuse": True, "alpn": ["h2", "http/1.1"]},
        ),
        "trojan": (tls | {"users": users}, {"password": PASSWORD, "sni": SERVER_NAME}),
        "vless": (tls | {"users": identity}, named),
        "vmess": (tls | {"users": [identity[0] | {"alterId": 0}]}, named | {"alterId": 0, "cipher": "none"}),
        "http": (tls | {"users": users}, {"tls": True, "sni": SERVER_NAME, "username": "u", "password": PASSWORD}),
        "socks5": (tls | {"type": "socks", "users": users}, {"tls": True, "username": "u", "password": PASSWORD, "skip-cert-verify": True}),
    }


def exercise(binary, reference):
    results = {}
    with tempfile.TemporaryDirectory() as directory, sink() as origin:
        authority, certificate, private_key = server_credentials(Path(directory))
        for name, (listener, node) in nodes(certificate.read_text(), private_key.read_text()).items():
            server, server_mixed, proxy = available_ports(3)
            listener = {"name": "server", "type": name, "listen": LOOPBACK, "port": server} | listener
            service = {"mixed-port": server_mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
            with running_service(reference, json.dumps(service), server):
                recorder = Recorder(server)
                node = {"name": "node", "type": name, "server": LOOPBACK, "port": recorder.port} | node
                config = {"mixed-port": proxy, "ipv6": False, "proxies": [node], "rules": ["MATCH,node"]}
                with running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority[0])}):
                    # 固定版开始监听后仍在应用配置，此时接受的连接会被关闭。
                    time.sleep(1)
                    for _ in range(2):
                        upload(proxy, origin.getsockname()[1])
                        time.sleep(0.4)
                recorder.listener.close()
            shapes, resumed, pacing, largest, closing = [], [], [], [], []
            for data in recorder.uploads:
                shape, resumes = client_hello(data)
                # 首条应用数据类型的记录是加密的 Finished。
                application = [length for kind, length in records(data) if kind == 23][1:]
                shapes.append(shape)
                resumed.append(resumes)
                closing.append(application[-1] == 19)
                pacing.append(paced(application))
                largest.append(max(application))
            assert len(shapes) == 2, (name, len(shapes))
            results[name] = {
                "hello": shapes[0],
                "same-hello": shapes[0] == shapes[1],
                "resumed": resumed,
                "paced": pacing,
                "largest-record": largest,
                "close-notify": closing,
            }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite tls_wire_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference, reference)
            if args.update:
                again = exercise(reference, reference)
                unstable = {key: (observed[key], again[key]) for key in observed if observed[key] != again[key]}
                assert not unstable, unstable
                EXPECTED.write_text(json.dumps(observed, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            else:
                print(json.dumps(observed, indent=1, ensure_ascii=False))
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = exercise(args.candidate.resolve(), reference)
            checks = [(name, field) for name in expected for field in expected[name]]
            failures = [(name, field) for name, field in checks if actual[name][field] != expected[name][field]]
            for name, field in failures:
                print(f"{name} {field}:\n  expected {json.dumps(expected[name][field])}\n  got      {json.dumps(actual[name][field])}")
            print(f"tls-wire: {len(checks) - len(failures)}/{len(checks)} cases passed")
            if failures:
                raise SystemExit(1)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
