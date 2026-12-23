"""QUIC 入站面对主动探测时在线路上的表现，与固定版对比。

脚本扮演探测者，向 Hysteria2、TUIC 和 TrustTunnel 入站发送自行构造的 QUIC v1 Initial 包，用会话密钥解开服务端的
Initial 与 Handshake 包，记录 ServerHello、加密扩展与传输参数、各握手消息的长度、填满的数据报长度、每个包中的帧以及关闭连接的
错误码和原因。随机的连接标识与令牌只记录长度。
"""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from run import running_service  # noqa: E402
from sniffer_payload_cases import crypto, expand, initial, varint  # noqa: E402
from tls_probe_cases import MLKEM, P256, P384, X25519, client_hello, server_hello, vector, words  # noqa: E402
from vmess_cases import UUID  # noqa: E402
from tls_probe_cases import server_credentials  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "quic_probe_expected.json"
PASSWORD = "quic-probe-password"
SCID = bytes(range(16, 24))
KEY = X25519PrivateKey.from_private_bytes(bytes(range(32)))
SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
AES128, AES256, CHACHA = 0x1301, 0x1302, 0x1303
FRAMES = {0: "padding", 1: "ping", 2: "ack", 3: "ack", 6: "crypto", 28: "close", 29: "app-close"}
# 随机值只比较长度。
OPAQUE_PARAMETERS = {0, 2, 15, 16}


def parameters(*extra, source=SCID):
    """客户端的传输参数，取值与 quic-go 相近。"""
    values = {1: varint(30000), 3: varint(1452), 4: varint(1 << 20), 5: varint(1 << 19), 6: varint(1 << 19),
              7: varint(1 << 19), 8: varint(100), 9: varint(100), 15: source, 32: varint(16383)}
    values.update(extra)
    return b"".join(varint(key) + varint(len(value)) + value for key, value in values.items() if value is not None)


def hello(suites=(AES128,), alpn=("h3",), transport=parameters(), share=True, **options):
    options = {"versions": (0x0304,), "session": b"", "ticket": False, "points": False} | options
    extra = list(options.pop("extra", ()))
    if transport is not None:
        extra.append((57, transport))
    if share:
        public = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        options.setdefault("shares", None)
        if options["shares"] is None:
            extra.append((51, vector(words([X25519]) + vector(public))))
    return client_hello(suites, alpn=alpn, extra=extra, **options)


def close(code, kind=28):
    return bytes([kind]) + varint(code) + (varint(0) if kind == 28 else b"") + varint(0)


def probes():
    normal = hello()
    middle = len(normal) // 2
    return {
        "hello": crypto(normal),
        "split": crypto(normal[middle:], middle) + crypto(normal[:middle]),
        "alpn-unknown": crypto(hello(alpn=("spdy",))),
        "alpn-none": crypto(hello(alpn=())),
        "alpn-second": crypto(hello(alpn=("spdy", "h3"))),
        "no-name": crypto(hello(sni=None)),
        "other-name": crypto(hello(sni="other.test")),
        "session-id": crypto(hello(session=bytes(range(32)))),
        "no-share": crypto(hello(share=False, shares=())),
        "unknown-group": crypto(hello(share=False, shares=(), groups=(0x001E,))),
        "retry-p384-first": crypto(hello(share=False, shares=(), groups=(P384, P256, X25519))),
        "hybrid-offered": crypto(hello(groups=(MLKEM, X25519, P256))),
        "aes256-first": crypto(hello(suites=(AES256, AES128))),
        "chacha-first": crypto(hello(suites=(CHACHA, AES128))),
        "chacha-only": crypto(hello(suites=(CHACHA,))),
        "unknown-suite": crypto(hello(suites=(0x13FF,))),
        "tls12": crypto(hello(versions=(), suites=(0xC02F,), share=False)),
        "ecdsa-only": crypto(hello(signatures=(0x0403,))),
        "no-parameters": crypto(hello(transport=None)),
        "parameters-empty": crypto(hello(transport=b"")),
        "parameters-duplicate": crypto(hello(transport=parameters() + varint(1) + varint(1) + b"\1")),
        "parameters-server-only": crypto(hello(transport=parameters((0, SCID)))),
        "parameters-source-differs": crypto(hello(transport=parameters(source=b"other"))),
        "parameters-small-payload": crypto(hello(transport=parameters((3, varint(1199))))),
        "parameters-large-ack-exponent": crypto(hello(transport=parameters((10, varint(21))))),
        "compression": crypto(hello(compression=b"\1\0")),
        "early-data": crypto(hello(extra=((42, b""),))),
        "finished-first": crypto(b"\x14\0\0\x20" + bytes(32)),
        "garbage": crypto(b"\xff" * 64),
        "empty": b"",
        "ping": b"\1",
        "unknown-frame": b"\x3f" + crypto(normal),
        "stream-frame": b"\x08\0hello",
        "token": b"\x07\4abcd",
        "client-closes": close(0),
        "application-close": close(0, kind=29),
        "crypto-offset": crypto(normal, 1 << 20),
    }


def keys(secret):
    return expand(secret, "quic key", 16), expand(secret, "quic iv", 12), expand(secret, "quic hp", 16)


def read_varint(data, offset):
    size = 1 << (data[offset] >> 6)
    value = int.from_bytes(data[offset:offset + size], "big") & ((1 << (8 * size - 2)) - 1)
    return value, offset + size


def frames(data):
    """帧的概要，以及 CRYPTO 帧内容。连续的填充只记一次。"""
    names, content, offset = [], {}, 0
    while offset < len(data):
        kind, offset = read_varint(data, offset)
        name = FRAMES.get(kind, hex(kind))
        if kind in (2, 3):
            _, offset = read_varint(data, offset)
            _, offset = read_varint(data, offset)
            count, offset = read_varint(data, offset)
            for _ in range(1 + 2 * count + 3 * (kind == 3)):
                _, offset = read_varint(data, offset)
        elif kind == 6:
            start, offset = read_varint(data, offset)
            length, offset = read_varint(data, offset)
            content[start] = data[offset:offset + length]
            offset += length
        elif kind in (28, 29):
            code, offset = read_varint(data, offset)
            frame = None
            if kind == 28:
                frame, offset = read_varint(data, offset)
            length, offset = read_varint(data, offset)
            name = [name, code, frame, data[offset:offset + length].decode(errors="replace")]
            offset += length
        elif kind > 1:
            names.append(name)
            break
        if name != "padding" or not names or names[-1] != "padding":
            names.append(name)
    return names, content


def joined(pieces):
    data = b""
    for start in sorted(pieces):
        if start <= len(data):
            data = data[:start] + pieces[start]
    return data


def messages(data):
    result, offset = [], 0
    while offset + 4 <= len(data):
        size = int.from_bytes(data[offset + 1:offset + 4], "big")
        result.append(data[offset:offset + 4 + size])
        offset += 4 + size
    return result


def transport_parameters(data):
    result, offset = [], 0
    while offset < len(data):
        key, offset = read_varint(data, offset)
        length, offset = read_varint(data, offset)
        value = data[offset:offset + length]
        offset += length
        if key % 31 == 27:
            result.append(["grease"])
        elif key in OPAQUE_PARAMETERS or len(value) not in (1, 2, 4, 8):
            result.append([key, f"{len(value)} bytes"])
        else:
            result.append([key, read_varint(value, 0)[0]])
    return result


def grease_size(message):
    """加密扩展中保留参数占的字节数，quic-go 每次随机取长度。"""
    marker = message.find(b"\0\x39")
    data, offset = message[marker + 4:marker + 4 + int.from_bytes(message[marker + 2:marker + 4], "big")], 0
    while offset < len(data):
        start = offset
        key, offset = read_varint(data, offset)
        length, offset = read_varint(data, offset)
        offset += length
        if key % 31 == 27:
            return offset - start
    return 0


def encrypted_extensions(message):
    offset, result = 6, []
    while offset < len(message):
        kind, length = struct.unpack_from("!HH", message, offset)
        body = message[offset + 4:offset + 4 + length]
        offset += 4 + length
        result.append([kind, transport_parameters(body) if kind == 57 else body.hex()])
    return result


class Prober:
    """解开一个连接的服务端数据报。"""

    def __init__(self, sent, target):
        secret = hmac.digest(SALT, target, hashlib.sha256)
        self.keys = {0: keys(expand(secret, "server in", 32))}
        self.sent = sent
        self.crypto = {0: {}, 2: {}}
        self.shape = {"datagrams": []}

    def packet(self, data, offset):
        first = data[offset]
        if not first & 0x80:
            return ["short"], len(data)
        version = data[offset + 1:offset + 5]
        position = offset + 5
        identifiers = []
        for _ in range(2):
            identifiers.append(data[position + 1:position + 1 + data[position]])
            position += 1 + data[position]
        if version == bytes(4):
            versions = [data[i:i + 4].hex() for i in range(position, len(data), 4)]
            return ["versions", sorted(value for value in versions if value[1::2] != "aaaa")], len(data)
        kind = first >> 4 & 3
        if kind == 3:
            return ["retry", len(data) - position], len(data)
        if kind == 0:
            length, position = read_varint(data, position)
            position += length
        length, position = read_varint(data, position)
        end = position + length
        name = ("initial", "0rtt", "handshake")[kind]
        if kind not in self.keys:
            return [name, "undecrypted"], end
        key, iv, protection = self.keys[kind]
        engine = Cipher(algorithms.AES(protection), modes.ECB()).encryptor()
        mask = engine.update(data[position + 4:position + 20])
        header = bytearray(data[offset:position + 4])
        header[0] ^= mask[0] & 0x0F
        size = (header[0] & 3) + 1
        header = header[:position - offset + size]
        for index in range(size):
            header[position - offset + index] ^= mask[1 + index]
        number = int.from_bytes(header[-size:], "big")
        nonce = (int.from_bytes(iv, "big") ^ number).to_bytes(12, "big")
        plain = AESGCM(key).decrypt(nonce, data[position + size:end], bytes(header))
        names, content = frames(plain)
        self.crypto[kind].update(content)
        if kind == 0:
            self.shape["source"] = len(identifiers[1])
            self.derive()
        return [name, names], end

    def derive(self):
        """收齐 ServerHello 后推导 Handshake 密钥。"""
        complete = messages(joined(self.crypto[0]))
        if not complete or "hello" in self.shape or len(joined(self.crypto[0])) < len(complete[0]):
            return
        reply = complete[0]
        self.shape["hello"] = server_hello(reply)
        shared = [value for kind, value in shares(reply) if kind == X25519 and len(value) == 32]
        if self.shape["hello"]["retry"] or self.shape["hello"]["suite"] != "1301" or not shared:
            return
        empty = hashlib.sha256(b"").digest()
        early = hmac.digest(bytes(32), bytes(32), hashlib.sha256)
        derived = expand_with(early, b"derived", empty)
        secret = hmac.digest(derived, KEY.exchange(X25519PublicKey.from_public_bytes(shared[0])), hashlib.sha256)
        transcript = hashlib.sha256(self.sent + reply).digest()
        self.keys[2] = keys(expand_with(secret, b"s hs traffic", transcript))

    def datagram(self, data):
        packets, offset = [], 0
        while offset < len(data):
            if not any(data[offset:]):
                packets.append(["zeros"])
                break
            packet, offset = self.packet(data, offset)
            if packet == ["short"]:
                # 握手完成前的 1-RTT 数据何时发出、是否与握手包合并取决于调度。
                self.shape["early"] = True
                continue
            packets.append(packet)
        if not packets:
            return
        # 保留参数让未填满的数据报长短不定。
        self.shape["datagrams"].append([len(data) if len(data) >= 1200 else "partial", packets])

    def finish(self):
        flight = messages(joined(self.crypto[2]))
        if flight:
            self.shape["flight"] = [[message[0], len(message) - 4] for message in flight]
            if flight[0][0] == 8:
                self.shape["flight"][0][1] -= grease_size(flight[0])
                self.shape["encrypted-extensions"] = encrypted_extensions(flight[0])
        return self.shape


def expand_with(secret, label, context):
    label = b"tls13 " + label
    info = (32).to_bytes(2, "big") + vector(label, 1) + vector(context, 1)
    return hmac.digest(secret, info + b"\1", hashlib.sha256)


def shares(message):
    offset = 38 + 1 + message[38] + 5
    while offset < len(message):
        kind, length = struct.unpack_from("!HH", message, offset)
        if kind == 51 and length > 4:
            body = message[offset + 4:offset + 4 + length]
            yield int.from_bytes(body[:2], "big"), body[4:]
        offset += 4 + length


def identifier(label):
    """每个探测用不同的连接标识，否则会落进上一个探测的连接。"""
    return hashlib.sha256(label.encode()).digest()[:8]


def replies(port, datagram, quiet=0.12):
    """服务端在首次重传之前的全部回复。"""
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.connect((LOOPBACK, port))
        client.send(datagram)
        client.settimeout(0.6)
        received = []
        try:
            while True:
                received.append(client.recv(65535))
                client.settimeout(quiet)
        except (TimeoutError, ConnectionRefusedError):
            return received


def sent_hello(plain):
    """`plain` 中按偏移拼接的 ClientHello，用于计算握手摘要。"""
    return joined(frames(plain)[1]) if plain[:1] == b"\6" else b""


def packets(name):
    """不按 QUIC v1 Initial 发送的数据报，以及各自的连接标识。"""
    plain = crypto(hello())
    padded = plain + bytes(1162 - len(plain))

    def whole(label, size=8, **options):
        target = identifier(f"{name}/{label}")[:size]
        return initial(padded, dcid=target, scid=SCID, **options), target

    small, versions, draft, corrupted = map(whole, ("small-datagram", "unknown-version", "draft-version", "corrupted"))
    other = versions[0][:1] + bytes.fromhex("0a0a0a0a") + versions[0][5:]
    return {
        "small-datagram": (initial(plain, dcid=small[1], scid=SCID, pad=0), small[1]),
        "short-connection-id": whole("short-connection-id", 7),
        "with-token": whole("with-token", token=b"token"),
        "unknown-version": (other, versions[1]),
        "unknown-version-small": (other[:600], versions[1]),
        "unknown-version-no-fixed-bit": (bytes([other[0] & 0xBF]) + other[1:], versions[1]),
        "no-fixed-bit": (bytes([versions[0][0] & 0xBF]) + versions[0][1:], versions[1]),
        "draft-version": (draft[0][:1] + bytes.fromhex("ff00001d") + draft[0][5:], draft[1]),
        "corrupted": (corrupted[0][:-1] + bytes([corrupted[0][-1] ^ 1]), corrupted[1]),
        "short-header": (b"\x40" + bytes(range(1, 60)), SCID),
        "zeros": (bytes(1200), SCID),
        "text": (b"GET / HTTP/1.1\r\nHost: probe.test\r\n\r\n", SCID),
    }


def listeners(certificate, private_key):
    tls = {"certificate": certificate, "private-key": private_key}
    return {
        "hysteria2": tls | {"users": {"u": PASSWORD}},
        "tuic": tls | {"users": {UUID: PASSWORD}, "alpn": ["h3"]},
        "trusttunnel": tls | {"users": [{"username": "u", "password": PASSWORD}], "network": ["udp"]},
    }


def exercise(binary):
    results = {}
    with tempfile.TemporaryDirectory() as directory:
        _, certificate, private_key = server_credentials(Path(directory))
        for name, options in listeners(certificate.read_text(), private_key.read_text()).items():
            mixed, port = available_ports(2)
            listener = {"name": "server", "type": name, "listen": LOOPBACK, "port": port} | options
            config = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
            with running_service(binary, json.dumps(config), mixed):
                time.sleep(1)
                for label, plain in probes().items():
                    padded = plain + bytes(max(0, 1162 - len(plain)))
                    target = identifier(f"{name}/{label}")
                    prober = Prober(sent_hello(plain), target)
                    for reply in replies(port, initial(padded, dcid=target, scid=SCID)):
                        prober.datagram(reply)
                    results[f"{name}/{label}"] = prober.finish()
                for label, (datagram, target) in packets(name).items():
                    prober = Prober(hello(), target)
                    for reply in replies(port, datagram):
                        prober.datagram(reply)
                    results[f"{name}/packet/{label}"] = prober.finish()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--update", action="store_true", help="Rewrite quic_probe_expected.json.")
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
        print(f"quic-probe: {len(expected) - len(failures)}/{len(expected)} cases passed")
        if failures:
            raise SystemExit(1)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
