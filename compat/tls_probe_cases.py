"""入站 TLS 面对主动探测时在线路上的形态，与固定版对比。

探测端直接写原始字节，不依赖 TLS 库：

- `hello`：不同套件顺序、版本、曲线、密钥份额与 ALPN 的 ClientHello，比较 ServerHello 的字段、扩展顺序、握手记录切分与告警；
- `raw`：明文 HTTP、随机数据、SSLv2 头、超长记录、残缺握手等非正常输入，比较回应的原始字节和连接是否关闭；
- `session`：用 Python 的 TLS 客户端完成握手，比较握手后服务端主动发送的记录（会话票据）、第二条连接是否恢复会话，以及下行应用数据是否按
  Go 的动态分段增长。

随机数、密钥、签名和证书内容不比较。证书为 RSA，加密后的握手记录长度是确定的。被测实现不支持 TLS 1.0 和 1.1，不列入用例。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import sys
import tempfile
from threading import Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from anytls_cases import server_credentials  # noqa: E402
from controller_cases import LOOPBACK  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from run import running_service  # noqa: E402
from tls_wire_cases import MAX_RECORD, SEGMENT, records  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "tls_probe_expected.json"
PASSWORD = "probe-password"
UUID = "6b0c2b7e-0f7a-4a5d-9a53-3a1f1d0c0002"
SERVER_NAME = "anytls.test"
DOWNLOAD = 400_000

AES128, AES256, CHACHA = 0x1301, 0x1302, 0x1303
RSA_AES128, RSA_AES256, RSA_CHACHA = 0xC02F, 0xC030, 0xCCA8
CBC_128, CBC_256, CBC_128_SHA256 = 0xC013, 0xC014, 0xC027
GREASE = 0x0A0A
X25519, P256, P384, P521, MLKEM = 29, 23, 24, 25, 4588
TLS10, TLS12, TLS13 = 0x0301, 0x0303, 0x0304
POINT = bytes.fromhex(
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
SHARES = {X25519: b"\x09" + bytes(31), P256: POINT, GREASE: b"\0", MLKEM: bytes(1184) + b"\x09" + bytes(31)}


def words(values):
    return b"".join(value.to_bytes(2, "big") for value in values)


def vector(data, size=2):
    return len(data).to_bytes(size, "big") + data


def client_hello(
    suites, versions=(TLS13, TLS12), groups=(X25519, P256, P384), shares=(X25519,), alpn=(), sni=SERVER_NAME,
    legacy=TLS12, session=bytes(range(32)), signatures=(0x0804, 0x0403, 0x0401, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201),
    extensions=True, compression=b"\0", modes=b"\1\1", ticket=True, points=True, extra=(),
):
    items = []
    if sni:
        items.append((0, vector(b"\0" + vector(sni.encode()))))
    items += [(23, b""), (0xFF01, b"\0"), (5, b"\1\0\0\0\0")]
    if ticket:
        items.append((35, b""))
    if groups:
        items.append((10, vector(words(groups))))
        if points:
            items.append((11, b"\1\0"))
    if signatures:
        items.append((13, vector(words(signatures))))
    if alpn:
        items.append((16, vector(b"".join(vector(name.encode(), 1) for name in alpn))))
    if versions:
        items.append((43, vector(words(versions), 1)))
        if modes:
            items.append((45, modes))
        if shares is not None:
            items.append((51, vector(b"".join(words([group]) + vector(SHARES[group]) for group in shares))))
    items += extra
    body = legacy.to_bytes(2, "big") + bytes(32) + vector(session, 1) + vector(words(suites)) + vector(compression, 1)
    if extensions:
        body += vector(b"".join(words([kind]) + vector(value) for kind, value in items))
    return b"\1" + vector(body, 3)


def record(payload, kind=22, version=TLS10):
    return bytes([kind]) + version.to_bytes(2, "big") + vector(payload)


MODERN = (AES128, AES256, CHACHA, RSA_AES128, RSA_AES256, RSA_CHACHA)
OLD = dict(versions=(), legacy=TLS12)
HELLOS = {
    "aes128-first": (MODERN, {}),
    "aes256-first": ((AES256, CHACHA, AES128), {}),
    "chacha-first": ((CHACHA, AES256, AES128), {}),
    "grease-aes128": ((GREASE, AES128, AES256, CHACHA), dict(shares=(GREASE, X25519), groups=(GREASE, X25519, P256))),
    "grease-chacha": ((GREASE, CHACHA, AES128), {}),
    "tls12-suite-before-chacha": ((RSA_AES256, CHACHA, AES128), {}),
    "chacha12-before-aes": ((RSA_CHACHA, AES256, AES128), {}),
    "unknown-first": ((0x009F, CHACHA, AES128), {}),
    "rsa-kx-first": ((0x009C, CHACHA, AES256, AES128), {}),
    "aes256-only": ((AES256,), {}),
    "p256-share": ((AES128,), dict(shares=(P256,), groups=(P256, X25519))),
    "both-shares": ((AES128,), dict(shares=(P256, X25519), groups=(P256, X25519))),
    "retry": ((AES256, AES128), dict(shares=())),
    "retry-p384-first": ((AES128,), dict(shares=(), groups=(P384, P256, X25519))),
    "no-share-extension": ((AES128,), dict(shares=None)),
    "hybrid-share": ((AES128,), dict(shares=(MLKEM, X25519), groups=(MLKEM, X25519, P256))),
    "hybrid-without-share": ((AES128,), dict(shares=(X25519,), groups=(X25519, MLKEM))),
    "early-data": ((AES128,), dict(extra=((42, b""),))),
    "psk-only-mode": ((AES128,), dict(modes=b"\1\0")),
    "no-psk-modes": ((AES128,), dict(modes=None)),
    "no-session": ((AES128,), dict(session=b"")),
    "no-suite-13": ((RSA_AES128,), {}),
    "no-group-13": ((AES128,), dict(groups=(0x0100,), shares=())),
    "no-signature-13": ((AES128,), dict(signatures=(0x0403,))),
    "no-signatures-13": ((AES128,), dict(signatures=())),
    "alpn-h2": ((AES128,), dict(alpn=("h2", "http/1.1"))),
    "alpn-unknown": ((AES128,), dict(alpn=("spdy/3",))),
    "other-name": ((AES128,), dict(sni="unknown.example")),
    "no-name": ((AES128,), dict(sni="")),
    "tls12-aes128": ((RSA_AES128, RSA_AES256, RSA_CHACHA), OLD),
    "tls12-aes256-first": ((RSA_AES256, RSA_CHACHA, RSA_AES128), OLD),
    "tls12-chacha-first": ((RSA_CHACHA, RSA_AES256, RSA_AES128), OLD),
    "tls12-cbc-first": ((CBC_256, CBC_128, RSA_AES256, RSA_AES128), OLD),
    "tls12-cbc": ((CBC_256, CBC_128), OLD),
    "tls12-cbc-sha256": ((CBC_128_SHA256,), OLD),
    "tls12-rsa-kx": ((0x009C, 0x002F), OLD),
    "tls12-no-suite": ((0x009F,), OLD),
    "tls12-groups": ((RSA_AES128,), OLD | dict(groups=(P384, P256, X25519))),
    "tls12-p384": ((RSA_AES128,), OLD | dict(groups=(P384,))),
    "tls12-no-groups": ((RSA_AES128,), OLD | dict(groups=())),
    "tls12-no-ticket": ((RSA_AES128,), OLD | dict(ticket=False)),
    "tls12-no-points": ((RSA_AES128,), OLD | dict(points=False)),
    "tls12-pkcs1-first": ((RSA_AES128,), OLD | dict(signatures=(0x0601, 0x0401, 0x0804))),
    "tls12-no-signatures": ((RSA_AES128,), OLD | dict(signatures=())),
    "tls12-alpn": ((RSA_AES128,), OLD | dict(alpn=("h2", "http/1.1"))),
    "tls12-no-extensions": ((RSA_AES128,), OLD | dict(extensions=False)),
    "tls12-via-versions": ((AES128, RSA_AES128), dict(versions=(TLS12,))),
    "fallback": ((RSA_AES128, 0x5600), OLD),
    "ssl3": ((CBC_128,), dict(versions=(), legacy=0x0300)),
    "unknown-versions": ((AES128, CBC_128), dict(versions=(0x0A0A, 0x7F1C))),
    "compression": ((AES128,), dict(compression=b"\1\0")),
    "compression-only": ((RSA_AES128,), OLD | dict(compression=b"\1")),
}


def raw_inputs():
    hello = client_hello(MODERN)
    return {
        "http": b"GET / HTTP/1.1\r\nHost: probe.example\r\n\r\n",
        "zeros": bytes(300),
        "ones": b"\xff" * 300,
        "ssh": b"SSH-2.0-OpenSSH_9.6\r\n",
        "sslv2": bytes.fromhex("802e0100020015000000100100800200800300800400800500800600400700c0") + bytes(16),
        "short": b"\x16\x03\x01",
        "one-byte": b"G",
        "five-bytes": b"GET /",
        "application-data": record(b"x" * 40, kind=23, version=TLS12),
        "change-cipher-spec": record(b"\1", kind=20, version=TLS12),
        "warning-alert": record(b"\1\0", kind=21),
        "fatal-alert": record(b"\2\x28", kind=21),
        "version-16": b"\x16\x10\x00\x00\x20" + bytes(32),
        "version-4": b"\x16\x04\x00" + vector(hello),
        "version-2": b"\x16\x02\x00" + vector(hello),
        "oversized": b"\x16\x03\x01\xff\xff" + bytes(64),
        "oversized-by-one": b"\x16\x03\x01" + (16384 + 2049).to_bytes(2, "big") + bytes(64),
        "empty-record": record(b"") + record(hello),
        "zero-handshake": record(bytes(64)),
        "random-handshake": record(b"\x7f\0\0\x04abcd"),
        "huge-handshake": record(b"\1\xff\xff\xff" + bytes(64)),
        "server-hello": record(b"\2" + hello[1:]),
        "finished": record(b"\x14\0\0\x0c" + bytes(12)),
        "truncated-hello": record(b"\1" + vector(hello[4:80], 3)),
        "trailing-hello": record(b"\1" + vector(hello[4:] + b"\0", 3)),
        "split-hello": record(hello[:50]) + record(hello[50:]),
        "hello-then-garbage": record(hello) + b"GET / HTTP/1.1\r\n\r\n",
        "hello-then-data": record(hello) + record(b"x" * 40, kind=23, version=TLS12),
        "hello-then-ccs-data": record(hello) + record(b"\1", kind=20, version=TLS12) + record(b"x" * 40, kind=23, version=TLS12),
    }


def exchange(port, data, quiet=1.2):
    """返回收到的字节，以及服务端是否在 `quiet` 秒内关闭连接。"""
    received = b""
    with socket.create_connection((LOOPBACK, port), timeout=5) as client:
        client.sendall(data)
        client.settimeout(quiet)
        try:
            while chunk := client.recv(65536):
                received += chunk
        except TimeoutError:
            return received, False
        except ConnectionError:
            pass
    return received, True


def server_hello(message):
    offset = 38 + 1 + message[38]
    shape = {
        "version": message[4:6].hex(),
        "retry": message[6:38].hex().startswith("cf21ad74"),
        "downgrade": message[30:37] == b"DOWNGRD",
        "session": message[38],
        "suite": message[offset:offset + 2].hex(),
        "extensions": [],
    }
    offset += 5
    while offset < len(message):
        kind, length = struct.unpack_from("!HH", message, offset)
        body = message[offset + 4:offset + 4 + length]
        offset += 4 + length
        shape["extensions"].append([kind, body[:2].hex() if kind == 51 else body.hex()])
    return shape


def describe(data):
    """解析明文部分：ServerHello、TLS 1.2 其余消息与告警；密文只记录长度。"""
    shape, offset, encrypted = {"records": []}, 0, False
    while offset + 5 <= len(data):
        kind = data[offset]
        length = int.from_bytes(data[offset + 3:offset + 5], "big")
        body = data[offset + 5:offset + 5 + length]
        entry = [kind, data[offset + 1:offset + 3].hex(), length]
        offset += 5 + length
        if kind == 21:
            entry = [kind, entry[1], body.hex()]
        elif kind == 22 and not encrypted:
            messages, position = [], 0
            while position + 4 <= len(body):
                size = int.from_bytes(body[position + 1:position + 4], "big")
                message = body[position:position + 4 + size]
                messages.append([message[0], size])
                if message[0] == 2:
                    shape["hello"] = server_hello(message)
                elif message[0] == 12:
                    group = int.from_bytes(message[5:7], "big")
                    signature = message[8 + message[7]:][:2].hex()
                    shape["exchange"] = [group, signature]
                position += 4 + size
            entry.append(messages)
        shape["records"].append(entry)
    return shape


def source(size):
    """连接建立后立即发送 `size` 字节。"""
    listener = socket.create_server((LOOPBACK, 0))

    def serve(connection):
        with connection:
            try:
                connection.sendall(b"d" * size)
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


class Session:
    """在内存中运行 TLS 客户端，保留服务端方向的原始字节。`contexts` 按版本复用，会话只能在同一上下文中恢复。"""

    def __init__(self, port, authority, maximum, contexts, previous=None):
        self.context = contexts.setdefault(maximum, ssl.create_default_context(cafile=str(authority)))
        self.context.maximum_version = maximum
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = self.context.wrap_bio(self.incoming, self.outgoing, server_hostname=SERVER_NAME, session=previous)
        self.wire = b""
        self.socket = socket.create_connection((LOOPBACK, port), timeout=5)

    def step(self, operation, *arguments):
        while True:
            try:
                result = operation(*arguments)
                self.socket.sendall(self.outgoing.read())
                return result
            except ssl.SSLWantReadError:
                self.socket.sendall(self.outgoing.read())
                chunk = self.socket.recv(65536)
                if not chunk:
                    raise ConnectionError("closed") from None
                self.wire += chunk
                self.incoming.write(chunk)

    def idle(self, seconds):
        self.socket.settimeout(seconds)
        received = b""
        try:
            while chunk := self.socket.recv(65536):
                received += chunk
        except TimeoutError:
            pass
        self.socket.settimeout(5)
        self.wire += received
        self.incoming.write(received)
        return received


def paced(application, overhead):
    """每条记录都不超过 Go 在该位置允许的长度。`overhead` 为整条记录相对明文的开销。"""
    sent = 0
    for index, length in enumerate(application):
        payload = length + 5 - overhead
        if sent < 128 * 1024 and payload > min((SEGMENT - overhead) * (index + 1), MAX_RECORD):
            return False
        sent += length + 5
    return True


def sessions(port, authority, origin):
    results, contexts = {}, {}
    for name, maximum, overhead in (("tls13", ssl.TLSVersion.TLSv1_3, 22), ("tls12", ssl.TLSVersion.TLSv1_2, 29)):
        previous = None
        for label in ("full", "resumed"):
            session = Session(port, authority, maximum, contexts, previous)
            session.step(session.tls.do_handshake)
            # 客户端可能把票据与握手一起读入，合并后比较。
            session.idle(0.5)
            handshake = [[kind, length] for kind, length in records(session.wire)]
            before = len(session.wire)
            request = b"CONNECT %s:%d HTTP/1.1\r\nProxy-Authorization: Basic dTpwcm9iZS1wYXNzd29yZA==\r\n\r\n"
            session.step(session.tls.write, request % (LOOPBACK.encode(), origin))
            reply = b""
            while not reply.endswith(b"\r\n\r\n"):
                reply += session.step(session.tls.read, 1)
            received = 0
            while received < DOWNLOAD:
                received += len(session.step(session.tls.read, 65536))
            application = [length for kind, length in records(session.wire[before:]) if kind == 23]
            previous = session.tls.session
            results[f"{name}-{label}"] = {
                "handshake": handshake,
                "reused": session.tls.session_reused,
                "lifetime": previous.ticket_lifetime_hint,
                "paced": paced(application, overhead),
                "largest-record": max(application),
            }
            session.socket.close()
    return results


def listeners(certificate, private_key):
    tls = {"certificate": certificate, "private-key": private_key}
    users = [{"username": "u", "password": PASSWORD}]
    return {
        "anytls": tls | {"users": {"u": PASSWORD}},
        "trojan": tls | {"users": users},
        "vless": tls | {"users": [{"username": "u", "uuid": UUID}]},
        "http": tls | {"users": users},
    }


def exercise(binary):
    results = {}
    with tempfile.TemporaryDirectory() as directory, source(DOWNLOAD) as origin:
        authority, certificate, private_key = server_credentials(Path(directory))
        for name, options in listeners(certificate.read_text(), private_key.read_text()).items():
            mixed, port = available_ports(2)
            listener = {"name": "server", "type": name, "listen": LOOPBACK, "port": port} | options
            config = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
            with running_service(binary, json.dumps(config), port):
                # 固定版开始监听后仍在应用配置，此时接受的连接会被关闭。
                time.sleep(1)
                complete = name == "anytls"
                for label, (suites, options) in HELLOS.items():
                    if complete or label in ("aes256-first", "tls12-aes256-first", "alpn-h2", "alpn-unknown"):
                        data, closed = exchange(port, record(client_hello(suites, **options)), quiet=0.6)
                        results[f"{name}/hello/{label}"] = describe(data) | {"closed": closed}
                for label, data in raw_inputs().items():
                    if complete or label in ("http", "zeros"):
                        data, closed = exchange(port, data)
                        shape = {"reply": data.hex()} if len(data) < 16 else describe(data)
                        results[f"{name}/raw/{label}"] = shape | {"closed": closed}
                if name == "http":
                    for label, shape in sessions(port, authority[0], origin.getsockname()[1]).items():
                        results[f"{name}/session/{label}"] = shape
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--update", action="store_true", help="Rewrite tls_probe_expected.json.")
    args = parser.parse_args()
    if args.update:
        from run import install_reference

        with tempfile.TemporaryDirectory() as directory:
            reference = install_reference(args.reference_archive, Path(directory))
            observed, again = exercise(reference), exercise(reference)
        unstable = {key: (observed[key], again[key]) for key in observed if observed[key] != again[key]}
        assert not unstable, json.dumps(unstable, indent=1)
        EXPECTED.write_text(json.dumps(observed, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [name for name in expected if actual.get(name) != expected[name]]
        for name in failures:
            print(f"{name}:\n  expected {json.dumps(expected[name])}\n  got      {json.dumps(actual.get(name))}")
        print(f"tls-probe: {len(expected) - len(failures)}/{len(expected)} cases passed")
        if failures:
            raise SystemExit(1)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
