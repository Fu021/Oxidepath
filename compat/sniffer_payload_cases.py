"""HTTP、TLS 与 QUIC 域名探测对各种报文的判定，与固定版对比。

同一端口开启全部探测器，不改写目标，每个用例使用 127.1.0.0/16 中自己的目标地址，互不影响失败计数。
TCP 用例经 HTTP CONNECT 分段发送原始报文，UDP 用例经 SOCKS5 UDP 发送自行加密的 QUIC Initial，比较探测出
的域名（`sniffHost`）、命中的规则和该目标的嗅探日志，UDP 另比较是否等满三秒。另一组改写目标并设置
`skip-domain`，覆盖混合大小写域名的改写与跳过日志。端口在日志中记为 `<in>`、`<client>` 与 `<origin>`。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import tempfile
from threading import Lock, Thread
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "sniffer_payload_expected.json"
LINE = re.compile(r'level=(?:debug|info) msg="((?:\[Sniffer\]|\[TCP\]|\[UDP\]) (?:[^"\\]|\\.)*)"')
HOST = "sniff.test"
CLOSE = object()
# 与代理出站的本地地址不同，避免源端口偶然相同时触发回环检测。
CLIENT = "127.0.0.2"


# ---- HTTP ----

def http1(host=HOST, *, line="GET / HTTP/1.1", before=(), after=()):
    if isinstance(host, str):
        host = host.encode()
    head = [line.encode(), *before]
    if host is not None:
        head.append(b"Host: " + host)
    return b"\r\n".join([*head, *after, b"", b""])


PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def frame(kind, flags, stream, payload, length=None):
    length = len(payload) if length is None else length
    return length.to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


SETTINGS = frame(4, 0, 0, b"")
GET = b"\x82\x86\x84"  # :method GET、:scheme http、:path /


def text(value):
    value = value.encode()
    return bytes([len(value)]) + value


# RFC 7541 C.4.1 的 `www.example.com` 霍夫曼编码。
HUFFMAN = bytes.fromhex("8cf1e3c2e5f23a6ba0ab90f4ff")


def http2(*frames):
    return PREFACE + SETTINGS + b"".join(frames)


def headers(block, flags=5, stream=1, **options):
    return frame(1, flags, stream, block, **options)


AUTHORITY = b"\x01" + text(HOST)

HTTP_CASES = {
    "plain": [http1()],
    "mixed-case": [http1("Sniff.TEST")],
    "trailing-dot": [http1(HOST + ".")],
    "trailing-dots": [http1(HOST + "...")],
    "only-dots": [http1("..")],
    "port": [http1(HOST + ":8080")],
    "trailing-dot-port": [http1(HOST + ".:80")],
    "bad-port": [http1(HOST + ":http")],
    "two-colons": [http1("a:b:80")],
    "ipv4": [http1("192.0.2.1")],
    "ipv4-port": [http1("192.0.2.1:80")],
    "ipv6": [http1("[2001:db8::1]")],
    "ipv6-port": [http1("[2001:db8::1]:80")],
    "bracketed-name": [http1("[sniff.test]")],
    "empty": [http1("")],
    "blank": [http1("   ")],
    "padded": [http1(" \t" + HOST + " \t")],
    "space-before-colon": [http1(None, after=[b"Host : " + HOST.encode()])],
    "no-space": [http1(None, after=[b"hOsT:" + HOST.encode()])],
    "underscore": [http1("_a_b." + HOST)],
    "leading-hyphen": [http1("-a-." + HOST)],
    "star": [http1("*." + HOST)],
    "unicode": [http1("例子.test")],
    "latin1": [http1(b"\xe9." + HOST.encode())],
    "inner-space": [http1("a b.test")],
    "slash": [http1("a/b.test")],
    "userinfo": [http1("user@" + HOST)],
    "empty-label": [http1("a..test")],
    "leading-dot": [http1("." + HOST)],
    "single-label": [http1("intranet")],
    "digits": [http1("12345")],
    "short-ipv4": [http1("192.0.2")],
    "label-63": [http1("a" * 63 + ".test")],
    "label-64": [http1("a" * 64 + ".test")],
    "name-253": [http1(".".join(["a" * 49] * 5) + ".tst")],
    "name-254": [http1(".".join(["a" * 49] * 5) + ".test")],
    "name-255": [http1(".".join(["a" * 49] * 5) + ".tests")],
    "no-host": [http1(None, after=[b"Accept: */*"])],
    "two-hosts": [http1(HOST, after=[b"Host: other.test"])],
    "empty-then-host": [http1("", after=[b"Host: " + HOST.encode()])],
    "lower-method": [http1(line="get / HTTP/1.1")],
    "propfind": [http1(line="PROPFIND / HTTP/1.1")],
    "short-line": [http1(line="GET / HTTP/1")],
    "http10": [http1(line="GET / HTTP/1.0")],
    "no-version": [http1(line="GET /aaaaaaaaaaaaaaaaaaaaaaa")],
    "double-space": [http1(line="GET  /aaaaaaa HTTP/1.1")],
    "odd-version": [http1(line="GET / whatever else")],
    "options-star": [http1(line="OPTIONS * HTTP/1.1")],
    "absolute": [http1("other.test", line=f"GET http://{HOST}/x HTTP/1.1")],
    "absolute-port-query": [http1("other.test", line=f"GET http://{HOST}:81?q=/ HTTP/1.1")],
    "absolute-userinfo": [http1("other.test", line=f"GET http://u:p@Sniff.Test./x HTTP/1.1")],
    "absolute-ip": [http1(HOST, line="GET http://192.0.2.1/x HTTP/1.1")],
    "absolute-invalid": [http1(HOST, line="GET http://a..b/x HTTP/1.1")],
    "absolute-no-host": [http1(None, line=f"GET http://{HOST}/x HTTP/1.1")],
    "authority-form": [http1("other.test", line=f"CONNECT {HOST}:443 HTTP/1.1")],
    "line-only-absolute": [f"GET http://{HOST}/x HTTP/1.1\r\n".encode()],
    "lf-only": [http1().replace(b"\r\n", b"\n")],
    "host-line-only": [http1()[:-2]],
    "host-without-newline": [http1()[:-4]],
    "split-host": [http1()[:22], http1()[22:]],
    "split-method": [b"GE", http1()[2:]],
    "split-bytes": [http1()[index:index + 9] for index in range(0, len(http1()), 9)],
    "method-only": [b"GET"],
    "method-space": [b"GET "],
    "not-method": [b"GEX"],
    "pri-only": [b"PRI"],
    "pri-other": [b"PRI / HTTP/1.1\r\nHost: sniff.test\r\n\r\n"],
    "late-host": [http1(before=[b"X-Fill: " + b"a" * 9000])],
    "beyond-limit": [http1(before=[b"X-Fill: " + b"a" * 30000] * 3)],
    "garbage": [b"\x00\x01\x02\x03\x04\x05\x06\x07"],
    "silent": [],
    "partial-close": [b"GET / HTTP/1.1\r\n", CLOSE],
    "silent-close": [CLOSE],
    "h2-authority": [http2(headers(GET + AUTHORITY))],
    "h2-mixed-case": [http2(headers(GET + b"\x01" + text("Sniff.TEST.:80")))],
    "h2-huffman": [http2(headers(GET + b"\x01" + HUFFMAN))],
    "h2-indexed": [http2(headers(GET + b"\x41" + text(HOST)))],
    "h2-never-indexed": [http2(headers(GET + b"\x11" + text(HOST)))],
    "h2-host": [http2(headers(GET + b"\x0f\x17" + text(HOST)))],
    "h2-host-and-authority": [http2(headers(GET + b"\x0f\x17" + text("other.test") + AUTHORITY))],
    "h2-literal-name": [http2(headers(GET + b"\x00" + text(":authority") + text(HOST)))],
    "h2-dynamic": [http2(headers(GET + b"\x40" + text("host") + text(HOST) + b"\xbe"))],
    "h2-table-size": [http2(headers(b"\x20" + GET + AUTHORITY))],
    "h2-table-size-large": [http2(headers(b"\x3f\xe2\x1f" + GET + AUTHORITY))],
    "h2-bad-index": [http2(headers(GET + b"\xff\x20" + AUTHORITY))],
    "h2-bad-after": [http2(headers(GET + AUTHORITY + b"\xff\x20"))],
    "h2-none": [http2(headers(GET))],
    "h2-ip": [http2(headers(GET + b"\x01" + text("192.0.2.1:80")))],
    "h2-empty-authority": [http2(headers(GET + b"\x01\x00" + b"\x0f\x17" + text(HOST)))],
    "h2-padded": [http2(headers(b"\x04" + GET + AUTHORITY + bytes(4), 0x0d))],
    "h2-pad-too-long": [http2(headers(b"\xff" + GET + AUTHORITY, 0x0d))],
    "h2-priority": [http2(headers(bytes(5) + GET + AUTHORITY, 0x25))],
    "h2-continuation": [http2(headers(GET, 1), frame(9, 4, 1, AUTHORITY))],
    "h2-split-continuation": [http2(headers(GET + AUTHORITY[:5], 1), frame(9, 4, 1, AUTHORITY[5:]))],
    "h2-continuation-other-stream": [http2(headers(GET, 1), frame(9, 4, 3, AUTHORITY))],
    "h2-interleaved": [http2(headers(GET, 1), frame(8, 0, 0, bytes(3) + b"\x01"), frame(9, 4, 1, AUTHORITY))],
    "h2-window-first": [http2(frame(8, 0, 0, bytes(3) + b"\x01"), headers(GET + AUTHORITY))],
    "h2-unknown-frame": [http2(frame(0x42, 0, 0, b"abc"), headers(GET + AUTHORITY))],
    "h2-stream-zero": [http2(headers(GET + AUTHORITY, stream=0))],
    "h2-even-stream": [http2(headers(GET + AUTHORITY, stream=2))],
    "h2-no-settings": [PREFACE + headers(GET + AUTHORITY)],
    "h2-settings-ack": [PREFACE + frame(4, 1, 0, b"") + headers(GET + AUTHORITY)],
    "h2-settings-length": [PREFACE + frame(4, 0, 0, b"abc") + headers(GET + AUTHORITY)],
    "h2-later-ack": [http2(frame(4, 1, 0, b""), headers(GET + AUTHORITY))],
    "h2-oversize": [http2(headers(GET + AUTHORITY, length=20000))],
    "h2-partial-after-authority": [http2(headers(GET + AUTHORITY, length=200))],
    "h2-partial-authority": [http2(headers(GET + AUTHORITY[:-3], length=200)), AUTHORITY[-3:]],
    "h2-preface-only": [PREFACE],
    "h2-split-preface": [PREFACE[:10], PREFACE[10:] + SETTINGS, headers(GET + AUTHORITY)],
    "h2-second-request": [http2(headers(GET), headers(GET + AUTHORITY, stream=3))],
}


# ---- TLS ----

def extension(kind, payload):
    return struct.pack("!HH", kind, len(payload)) + payload


def server_name(name, kind=0):
    name = name.encode() if isinstance(name, str) else name
    return bytes([kind]) + struct.pack("!H", len(name)) + name


def sni(*entries):
    entries = b"".join(entries)
    return extension(0, struct.pack("!H", len(entries)) + entries)


USUAL = (
    extension(43, b"\x02\x03\x04") + extension(13, b"\x00\x02\x04\x03") + extension(10, b"\x00\x02\x00\x1d")
    + extension(51, b"\x00\x24\x00\x1d\x00\x20" + b"\x09" * 32)
)


def hello(name=HOST, *, before=b"", after=USUAL, session=b"\x07" * 32, ciphers=b"\x13\x01", kind=1, extensions=None,
          ext_delta=0, size_delta=0, compression=b"\x01\x00", tail=b"", trim=None):
    if extensions is None:
        extensions = before + (b"" if name is None else sni(server_name(name))) + after
    body = (
        b"\x03\x03" + b"\x05" * 32 + bytes([len(session)]) + session + struct.pack("!H", len(ciphers)) + ciphers
        + compression
    )
    if trim is None:
        body += struct.pack("!H", len(extensions) + ext_delta) + extensions + tail
    return bytes([kind]) + (len(body) + size_delta).to_bytes(3, "big") + body


def record(payload, *, kind=22, version=b"\x03\x01", length=None):
    return bytes([kind]) + version + struct.pack("!H", len(payload) if length is None else length) + payload


def through_name(message, name=HOST):
    """到 server_name 字段结束为止的前缀。"""
    end = message.index(name.encode()) + len(name)
    return message[:end]


FILL = extension(21, bytes(15000))
LONG = hello(before=FILL + extension(0x7777, bytes(6000)))

TLS_CASES = {
    "plain": [record(hello())],
    "mixed-case": [record(hello("Sniff.TEST"))],
    "trailing-dot": [record(hello(HOST + "."))],
    "ipv4": [record(hello("192.0.2.1"))],
    "ipv6": [record(hello("2001:db8::1"))],
    "underscore": [record(hello("_a_b." + HOST))],
    "unicode": [record(hello("例子.test"))],
    "star": [record(hello("*." + HOST))],
    "inner-space": [record(hello("a b.test"))],
    "empty": [record(hello(""))],
    "none": [record(hello(None))],
    "single-label": [record(hello("intranet"))],
    "with-port": [record(hello(HOST + ":443"))],
    "empty-list": [record(hello(extensions=sni() + USUAL))],
    "other-type-first": [record(hello(extensions=sni(server_name("other.test", 1), server_name(HOST)) + USUAL))],
    "other-type-only": [record(hello(extensions=sni(server_name("other.test", 1)) + USUAL))],
    "two-names": [record(hello(extensions=sni(server_name(HOST), server_name("other.test")) + USUAL))],
    "two-extensions": [record(hello(extensions=sni(server_name(HOST)) + sni(server_name("other.test")) + USUAL))],
    "list-length": [record(hello(extensions=extension(0, b"\x00\x05" + server_name(HOST)) + USUAL))],
    "short-extension": [record(hello(extensions=extension(0, b"\x00") + USUAL))],
    "bare": [record(hello(after=b""))],
    "no-signature-algorithms": [record(hello(after=extension(43, b"\x02\x03\x04")))],
    "duplicate-extension": [record(hello(after=USUAL + USUAL))],
    "malformed-later": [record(hello(after=extension(43, b"\x09")))],
    "no-extensions": [record(hello(trim=True))],
    "no-ciphers": [record(hello(ciphers=b""))],
    "odd-ciphers": [record(hello(ciphers=b"\x13\x01\x00"))],
    "session-33": [record(hello(session=b"\x07" * 33))],
    "no-compression": [record(hello(compression=b"\x00"))],
    "extension-length": [record(hello(ext_delta=1))],
    "trailing-body": [record(hello(tail=b"\x00\x00"))],
    "size-short": [record(hello(size_delta=-1))],
    "server-hello": [record(hello(kind=2))],
    "alert": [record(b"\x02\x28", kind=21)],
    "version-ssl3": [record(hello(), version=b"\x03\x00")],
    "version-0305": [record(hello(), version=b"\x03\x05")],
    "version-0200": [record(hello(), version=b"\x02\x00")],
    "version-04": [record(hello(), version=b"\x04\x01")],
    "record-empty": [record(b"") + record(hello())],
    "record-too-long": [record(hello(), length=16385)],
    "record-longer": [record(hello(), length=9000)],
    "through-name": [record(through_name(hello()), length=len(hello()))],
    "through-name-less-one": [record(through_name(hello())[:-1], length=len(hello()))],
    "two-records": [record(hello()[:20]) + record(hello()[20:])],
    "tiny-records": [b"".join(record(hello()[index:index + 7]) for index in range(0, len(hello()), 7))],
    "second-record-alert": [record(hello()[:20]) + record(b"\x02\x28", kind=21)],
    "second-record-empty": [record(hello()[:20]) + record(b"") + record(hello()[20:])],
    "split-header": [record(hello())[:3], record(hello())[3:]],
    "split-bytes": [record(hello())[index:index + 40] for index in range(0, len(record(hello())), 40)],
    "extra-data": [record(hello()) + record(b"\x01", kind=20)],
    "long": [record(LONG[:16000]) + record(LONG[16000:])],
    "first-byte": [b"\x16"],
    "header-only": [b"\x16\x03\x01\x02\x00"],
    "header-type": [b"\x16\x03\x01\x02\x00\x02"],
    "partial-close": [record(hello())[:60], CLOSE],
}


# ---- QUIC ----

VERSIONS = {
    "draft29": (0xFF00001D, 0, 1, 2, 3, "quic", "afbfec289993d24c9e9786f19c6111e04390a899"),
    "v1": (1, 0, 1, 2, 3, "quic", "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    "v2": (0x6B3343CF, 1, 2, 3, 0, "quicv2", "0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}


def expand(secret, label, length):
    label = b"tls13 " + label.encode()
    info = struct.pack("!H", length) + bytes([len(label)]) + label + b"\x00\x01"
    return hmac.new(secret, info, hashlib.sha256).digest()[:length]


def varint(value):
    if value < 64:
        return bytes([value])
    if value < 16384:
        return struct.pack("!H", value | 0x4000)
    return struct.pack("!I", value | 0x80000000)


DCID = bytes(range(8))


def initial(frames, *, dcid=DCID, key_dcid=None, number=0, number_length=4, version="v1", token=b"", scid=b"",
            corrupt=False, pad=1162, declared=None, wire=None):
    code, kind, *_, prefix, salt = VERSIONS[version]
    if len(frames) < pad:
        frames = frames + bytes(pad - len(frames))
    secret = hmac.new(bytes.fromhex(salt), dcid if key_dcid is None else key_dcid, hashlib.sha256).digest()
    client = expand(secret, "client in", 32)
    key, iv, hp = expand(client, prefix + " key", 16), expand(client, prefix + " iv", 12), expand(client, prefix + " hp", 16)
    length = number_length + len(frames) + 16
    head = (
        bytes([0xC0 | kind << 4 | number_length - 1]) + (code if wire is None else wire).to_bytes(4, "big")
        + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + varint(len(token)) + token
        + struct.pack("!H", (length if declared is None else declared) | 0x4000)
    )
    truncated = (number & (1 << 8 * number_length) - 1).to_bytes(number_length, "big")
    nonce = (int.from_bytes(iv, "big") ^ number).to_bytes(12, "big")
    sealed = AESGCM(key).encrypt(nonce, frames, head + truncated)
    if corrupt:
        sealed = sealed[:-1] + bytes([sealed[-1] ^ 1])
    protected = truncated + sealed
    engine = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = engine.update(protected[4:20])
    number_bytes = bytes(a ^ b for a, b in zip(truncated, mask[1:]))
    return bytes([head[0] ^ mask[0] & 0x0F]) + head[1:] + number_bytes + sealed


def other_packet(kind, version="v1", dcid=DCID, body=bytes(40)):
    code = VERSIONS[version][0]
    head = bytes([0xC0 | kind << 4]) + code.to_bytes(4, "big") + bytes([len(dcid)]) + dcid + b"\x00"
    return head + (body if kind == VERSIONS[version][4] else struct.pack("!H", len(body) | 0x4000) + body)


def crypto(data, offset=0):
    return b"\x06" + varint(offset) + varint(len(data)) + data


HELLO = hello()
FIRST, SECOND = crypto(HELLO[:70]), crypto(HELLO[70:], 70)
NEW_DCID = b"\xaa" * 8

QUIC_CASES = {
    "v1": [initial(crypto(HELLO))],
    "v2": [initial(crypto(HELLO), version="v2")],
    "draft29": [initial(crypto(HELLO), version="draft29")],
    "unknown-version": [initial(crypto(HELLO), wire=0xFF00001C)],
    "negotiation": [initial(crypto(HELLO), wire=0)],
    "mixed-case": [initial(crypto(hello("Sniff.TEST")))],
    "trailing-dot": [initial(crypto(hello(HOST + ".")))],
    "ipv4": [initial(crypto(hello("192.0.2.1")))],
    "underscore": [initial(crypto(hello("_a_b." + HOST)))],
    "inner-space": [initial(crypto(hello("a b.test")))],
    "no-sni": [initial(crypto(hello(None)))],
    "token": [initial(crypto(HELLO), token=b"t" * 70, scid=b"s" * 8)],
    "through-name": [initial(crypto(through_name(HELLO)))],
    "bare": [initial(crypto(hello(after=b"")))],
    "two-packets": [initial(FIRST), initial(SECOND, number=1)],
    "reversed": [initial(SECOND, number=1), initial(FIRST)],
    "overlap": [initial(crypto(HELLO[:90])), initial(crypto(HELLO[60:], 60), number=1)],
    "coalesced": [initial(FIRST, pad=300) + initial(SECOND, number=1, pad=300)],
    "incomplete": [initial(FIRST)],
    "small-number": [initial(FIRST, number_length=1), initial(SECOND, number=1, number_length=1)],
    "number-wrap": [initial(FIRST, number=200, number_length=1), initial(SECOND, number=300, number_length=1)],
    "number-jump": [initial(FIRST), initial(SECOND, number=70000, number_length=2)],
    "corrupt-first": [initial(FIRST, corrupt=True), initial(crypto(HELLO), number=1)],
    "corrupt-only": [initial(crypto(HELLO), corrupt=True)],
    "corrupt-coalesced": [initial(FIRST, corrupt=True, pad=300) + initial(crypto(HELLO), number=1, pad=300)],
    "server-dcid": [initial(FIRST), initial(SECOND, dcid=NEW_DCID, key_dcid=DCID, number=1)],
    "retry-dcid": [initial(FIRST), initial(crypto(HELLO), dcid=NEW_DCID, number=1, token=b"retry")],
    "retry-then-old": [
        initial(FIRST), initial(FIRST, dcid=NEW_DCID, number=1), initial(SECOND, number=2),
    ],
    "third-dcid": [
        initial(FIRST), initial(FIRST, dcid=NEW_DCID, number=1), initial(SECOND, dcid=b"\xbb" * 8, number=2),
    ],
    "empty-dcid": [initial(crypto(HELLO), dcid=b"")],
    "short-dcid": [initial(crypto(HELLO), dcid=b"\x01")],
    "long-dcid": [initial(crypto(HELLO), dcid=b"\x01" * 21)],
    "long-scid": [initial(crypto(HELLO), scid=b"\x01" * 21)],
    "ping-ack": [initial(b"\x01\x02\x05\x00\x01\x01\x00\x00" + b"\x03\x05\x00\x00\x01\x01\x01\x01" + crypto(HELLO))],
    "truncated-ack": [initial(crypto(FIRST) + bytes(1100) + b"\x02\x05\x00", pad=0)],
    "connection-close": [initial(b"\x1c\x00\x00\x02ok" + crypto(HELLO))],
    "application-close": [initial(b"\x1d\x00\x02ok" + crypto(HELLO))],
    "stream-frame": [initial(b"\x08\x00abc")],
    "stream-after": [initial(crypto(HELLO) + b"\x08\x00")],
    "long-frame-type": [initial(b"\x40\x01" + crypto(HELLO))],
    "empty-crypto": [initial(crypto(b"")), initial(crypto(HELLO), number=1)],
    "far-offset": [initial(crypto(b"abc", 70000)), initial(crypto(HELLO), number=1)],
    "server-hello": [initial(crypto(hello(kind=2)))],
    "huge-hello": [initial(crypto(b"\x01\x02\x00\x00\x03\x03"))],
    "handshake-first": [other_packet(2) + initial(crypto(HELLO), pad=300)],
    "handshake-datagram": [other_packet(2), initial(crypto(HELLO))],
    "zero-rtt-first": [other_packet(1) + initial(crypto(HELLO), pad=300)],
    "initial-then-handshake": [initial(crypto(HELLO), pad=300) + other_packet(2)],
    "retry-packet": [other_packet(3), initial(crypto(HELLO))],
    "initial-then-short": [initial(FIRST, pad=300) + b"\x40" + bytes(30), initial(SECOND, number=1)],
    "initial-then-zero": [initial(FIRST, pad=300) + bytes(30), initial(SECOND, number=1)],
    "initial-then-unfixed": [initial(FIRST, pad=300) + b"\x80" + bytes(30), initial(SECOND, number=1)],
    "short-first": [b"\x40" + bytes(60), initial(crypto(HELLO))],
    "version-switch": [initial(FIRST), initial(SECOND, number=1, wire=0x6B3343CF)],
    "declared-long": [initial(crypto(HELLO), declared=1190)],
    "declared-short": [initial(crypto(HELLO), pad=300, declared=18)],
    "empty-name": [initial(crypto(hello(""))), initial(crypto(HELLO), number=1)],
    # 会话内发往其他目标的数据报同样参与探测。
    "other-target": [initial(FIRST), ("127.3.0.1", initial(SECOND, number=1))],
    "other-target-garbage": [initial(FIRST), ("127.3.0.1", b"garbage"), initial(SECOND, number=1)],
    "tiny": [b"\xc0\x00\x00\x00\x01"],
}


@contextmanager
def wildcard_origins():
    """在全部回环地址的同一端口上接收 TCP 与 UDP，不回应。"""
    while True:
        with socket.create_server(("0.0.0.0", 0), backlog=128) as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            try:
                udp.bind(("0.0.0.0", tcp.getsockname()[1]))
            except OSError:
                continue
            held = []

            def accept():
                try:
                    while True:
                        held.append(tcp.accept()[0])
                except OSError:
                    pass

            Thread(target=accept, daemon=True).start()
            try:
                yield tcp.getsockname()[1]
            finally:
                tcp.shutdown(socket.SHUT_RDWR)
                for connection in held:
                    connection.close()
            return


class Service:
    def __init__(self, directory, mixed, controller, origin):
        self.log, self.mixed, self.controller, self.origin = directory / "proxy.log", mixed, controller, origin
        self.sources, self.sources_lock = set(), Lock()

    def lines(self, client, destination, host=None):
        """涉及该客户端端口或目标地址的日志。"""
        found = []
        for line in LINE.findall(self.log.read_text(encoding="utf-8", errors="replace")):
            line = json.loads(f'"{line}"')
            target = re.compile(rf"{re.escape(destination)}(?!\d)")
            own = re.search(rf"{re.escape(CLIENT)}:{client}(?!\d)", line) and (target.search(line) or "127.1." not in line)
            if own or f"[Sniffer] [{destination}]" in line or host is not None and line == f"[Sniffer] Skip sni[{host}]":
                line = re.sub(rf":{client}\b", ":<client>", line)
                line = re.sub(rf":{self.mixed}\b", ":<in>", line)
                line = re.sub(rf":{self.origin}\b", ":<origin>", line)
                found.append(target.sub("<target>", line))
        return found

    def observe(self, client, destination, network, deadline, skipped=None):
        route = f"[{network}] {CLIENT}:<client> --> "
        while not any(line.startswith(route) for line in self.lines(client, destination)):
            if time.monotonic() >= deadline:
                raise AssertionError(f"no route log for {client} -> {destination}: {self.log.read_text()[-4000:]}")
            time.sleep(0.02)
        elapsed = time.monotonic()
        result = {"log": sorted(self.lines(client, destination, skipped))}
        end = time.monotonic() + 1
        while time.monotonic() < end:
            entry = next((
                item for item in request(self.controller, "/connections")["body"]["connections"] or []
                if item["metadata"]["sourcePort"] == str(client) and item["metadata"]["network"] == network.lower()
            ), None)
            if entry is not None:
                result["sniff-host"] = entry["metadata"]["sniffHost"]
                break
            time.sleep(0.02)
        return result, elapsed

    def stream(self, destination, chunks, skipped=None):
        with socket.create_connection((LOOPBACK, self.mixed), timeout=5, source_address=(CLIENT, 0)) as client:
            port = client.getsockname()[1]
            client.sendall(f"CONNECT {destination}:{self.origin} HTTP/1.1\r\n\r\n".encode())
            response = b""
            while not response.endswith(b"\r\n\r\n"):
                response += client.recv(1)
            closed = False
            for index, chunk in enumerate(chunks):
                if index:
                    time.sleep(0.1)
                if chunk is CLOSE:
                    client.shutdown(socket.SHUT_WR)
                    closed = True
                else:
                    client.sendall(chunk)
            result, _ = self.observe(port, destination, "TCP", time.monotonic() + 8, skipped)
            if closed:
                # 源站不回应，半关闭后连接可能已从列表移除。
                result.pop("sniff-host", None)
            return result

    def source(self):
        """源端口未被之前的用例用过。UDP 会话按源地址共用，重复的端口会并入旧会话，不再单独路由。"""
        while True:
            client = socket.socket(type=socket.SOCK_DGRAM)
            client.bind((CLIENT, 0))
            port = client.getsockname()[1]
            with self.sources_lock:
                if port not in self.sources:
                    self.sources.add(port)
                    return client
            client.close()

    def datagrams(self, destination, packets, skipped=None):
        with self.source() as client:
            for index, packet in enumerate(packets):
                if index:
                    time.sleep(0.1)
                address, packet = packet if isinstance(packet, tuple) else (destination, packet)
                head = b"\0\0\0\x01" + socket.inet_aton(address) + self.origin.to_bytes(2, "big")
                client.sendto(head + packet, (LOOPBACK, self.mixed))
            sent = time.monotonic()
            result, elapsed = self.observe(client.getsockname()[1], destination, "UDP", sent + 8, skipped)
            result["waited"] = elapsed - sent > 2
            return result


@contextmanager
def service(binary, origin, ready, sniffer, extra):
    from run import running_service

    mixed, controller = available_ports(2, udp=True)
    ports = {"ports": [origin]}
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "log-level": "debug",
        "sniffer": {"enable": True, "sniff": {"HTTP": ports, "TLS": ports, "QUIC": ports}} | sniffer,
        "rules": [f"DOMAIN-SUFFIX,{HOST},DIRECT", "MATCH,DIRECT"],
    } | extra
    with running_service(binary, json.dumps(config), mixed) as directory:
        wait_for_controller(controller)
        wait_for_stream(mixed, ready)
        time.sleep(1)  # 固定版在监听之后才应用日志级别与嗅探设置。
        yield Service(Path(directory), mixed, controller, origin)


def exercise(binary, only=None):
    results = {}
    with ExitStack() as stack:
        origin = stack.enter_context(wildcard_origins())
        ready = stack.enter_context(stream_origin())
        jobs = [
            (f"{kind}-{label}", kind, payload)
            for kind, cases in (("http", HTTP_CASES), ("tls", TLS_CASES), ("quic", QUIC_CASES))
            for label, payload in cases.items()
        ]
        with service(binary, origin, ready, {"override-destination": False}, {}) as running:

            def run_job(item):
                index, (name, kind, payload) = item
                destination = f"127.1.{index // 200}.{index % 200 + 1}"
                try:
                    return name, (running.datagrams if kind == "quic" else running.stream)(destination, payload)
                except Exception as error:
                    error.add_note(f"sniffer payload case {name}")
                    raise

            wanted = [item for item in enumerate(jobs) if only is None or only in item[1][0]]
            with ThreadPoolExecutor(8) as pool:
                results.update(pool.map(run_job, wanted))
        if only is None or "override" in only:
            settings = {"override-destination": True, "skip-domain": ["skip.test"]}
            hosts = {"hosts": {f"*.{HOST}": LOOPBACK, HOST: LOOPBACK}}
            with service(binary, origin, ready, settings, hosts) as running:
                index = 0
                # 跳过日志不含地址，按各自的大小写写法区分。
                for label, names in (("a", ("A.Sniff.Test",) * 3), ("skip", ("Skip.Test", "Skip.TEST", "SKIP.Test"))):
                    for kind, name in zip(("http", "tls", "quic"), names):
                        payload = [
                            http1(name) if kind == "http" else record(hello(name)) if kind == "tls"
                            else initial(crypto(hello(name)))
                        ]
                        index += 1
                        destination = f"127.2.0.{index}"
                        send = running.datagrams if kind == "quic" else running.stream
                        skipped = (name.lower() if kind == "http" else name) if label == "skip" else None
                        results[f"override-{label}-{kind}"] = send(destination, payload, skipped)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite sniffer_payload_expected.json.")
    parser.add_argument("--only", help="Run cases whose name contains this text.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference, args.only)
            if args.update:
                assert args.only is None
                again = exercise(reference)
                unstable = [key for key in observed if observed[key] != again[key]]
                assert not unstable, {key: (observed[key], again[key]) for key in unstable}
                EXPECTED.write_text(json.dumps(observed, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
            else:
                print(json.dumps(observed, indent=1, sort_keys=True, ensure_ascii=False))
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = exercise(args.candidate.resolve(), args.only)
            keys = expected.keys() | actual.keys() if args.only is None else actual.keys()
            failures = [key for key in keys if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}:\n  expected {expected.get(key)}\n  got      {actual.get(key)}")
            print(f"sniffer-payload: {len(keys) - len(failures)}/{len(keys)} cases passed")
            if failures:
                raise SystemExit(1)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
