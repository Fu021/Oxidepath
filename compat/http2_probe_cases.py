"""以原始字节主动探测 HTTP/2 监听器，与固定版对比。

依次探测 VLESS 的 gRPC（明文 HTTP/2）与 XHTTP 监听器、TrustTunnel 监听器和控制器的 DoH。连接前言部分发送错误的前言与首帧；
帧部分变换各类帧的长度、流编号与标志；首部部分变换 HPACK 编码、伪首部、首部名称与取值；流部分在不合时宜的状态下
发送帧。每次探测后再发送 PING 和一个普通请求，判断连接是否仍可使用。比较应答的帧、首部的顺序与编码、
重置码、GOAWAY 的错误码、末流编号与附带文字，以及连接是否关闭。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402
from hpack import Decoder  # noqa: E402
from http2_idle_cases import PREFACE, frame  # noqa: E402
from websocket_frame_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "http2_probe_expected.json"
DATA, HEADERS, PRIORITY, RESET, SETTINGS, PUSH, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = range(10)
END_STREAM, END_HEADERS, PADDED, HAS_PRIORITY, ACK = 1, 4, 8, 32, 1
NAMES = ("DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS", "PUSH_PROMISE", "PING", "GOAWAY", "WINDOW_UPDATE",
         "CONTINUATION")
QUIET, PAUSE = 0.7, 0.15


def text(value):
    data = value if isinstance(value, bytes) else value.encode()
    size = len(data)
    if size < 127:
        return bytes([size]) + data
    size -= 127
    prefix = bytearray(b"\x7f")
    while size >= 128:
        prefix.append(size & 127 | 128)
        size >>= 7
    return bytes([*prefix, size]) + data


def block(*fields):
    return b"".join(b"\0" + text(name) + text(value) for name, value in fields)


def base(method="GET", path="/probe", scheme="https", authority="lab.test"):
    return [(":method", method), (":scheme", scheme), (":path", path), (":authority", authority)]


def headers(fields, number=1, flags=END_STREAM | END_HEADERS):
    return frame(HEADERS, flags, number, fields if isinstance(fields, bytes) else block(*fields))


def setting(*pairs):
    return frame(SETTINGS, 0, 0, b"".join(struct.pack(">HI", *pair) for pair in pairs))


def window(number, value):
    return frame(WINDOW_UPDATE, 0, number, struct.pack(">I", value))


def without(name):
    return [field for field in base() if field[0] != name]


def scenarios():
    """名称 -> 依次发送的字节，每段之间稍候。"""
    start = PREFACE, setting()
    opened = headers(base("POST"), flags=END_HEADERS)
    ended = headers(base("POST"))
    result = {
        "raw-bad-preface": b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n" + setting(),
        "raw-preface-only": PREFACE,
        "raw-preface-partial": PREFACE[:10],
        "raw-first-ping": (PREFACE, frame(PING, 0, 0, b"12345678")),
        "raw-first-headers": (PREFACE, headers(base())),
        "raw-first-ack": (PREFACE, frame(SETTINGS, ACK)),
        "raw-first-unknown": (PREFACE, frame(0x20, 0, 0, b"x")),
        "raw-http1": b"GET /probe HTTP/1.1\r\nHost: lab.test\r\n\r\n",
        "raw-http1-upgrade": b"GET /probe HTTP/1.1\r\nHost: lab.test\r\nConnection: Upgrade, HTTP2-Settings\r\n"
                             b"Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
    }
    frames = {
        "plain": b"",
        "settings-stream": frame(SETTINGS, 0, 1),
        "settings-length": frame(SETTINGS, 0, 0, b"12345"),
        "settings-ack-payload": frame(SETTINGS, ACK, 0, b"123456"),
        "settings-ack-twice": frame(SETTINGS, ACK) * 2,
        "settings-window-too-big": setting((4, 1 << 31)),
        "settings-window-zero": setting((4, 0)),
        "settings-frame-small": setting((5, 100)),
        "settings-frame-big": setting((5, 1 << 24)),
        "settings-push": setting((2, 1)),
        "settings-push-invalid": setting((2, 2)),
        "settings-table-zero": setting((1, 0)),
        "settings-list-small": setting((6, 1)),
        "settings-connect": setting((8, 1)),
        "settings-connect-invalid": setting((8, 2)),
        "settings-unknown": setting((0x99, 7)),
        "settings-duplicate": setting((3, 1), (3, 2)),
        "settings-many": setting(*((0x100 + index, 1) for index in range(101))),
        "settings-repeated": setting() * 3,
        "ping-length": frame(PING, 0, 0, b"1234567"),
        "ping-stream": frame(PING, 0, 1, b"12345678"),
        "ping-ack": frame(PING, ACK, 0, b"12345678"),
        "window-length": frame(WINDOW_UPDATE, 0, 0, b"123"),
        "window-zero": window(0, 0),
        "window-zero-idle": window(1, 0),
        "window-idle": window(1, 10),
        "window-overflow": window(0, (1 << 31) - 1),
        "window-reserved": window(0, 1 << 31 | 5),
        "priority-stream-0": frame(PRIORITY, 0, 0, b"\0\0\0\0\1"),
        "priority-length": frame(PRIORITY, 0, 1, b"\0\0\0\1"),
        "priority-self": frame(PRIORITY, 0, 1, b"\0\0\0\1\1"),
        "priority-idle": frame(PRIORITY, 0, 1, b"\0\0\0\3\1"),
        "reset-length": frame(RESET, 0, 1, b"\0\0\0"),
        "reset-stream-0": frame(RESET, 0, 0, b"\0\0\0\0"),
        "reset-idle": frame(RESET, 0, 1, b"\0\0\0\0"),
        "goaway-stream": frame(GOAWAY, 0, 1, bytes(8)),
        "goaway-short": frame(GOAWAY, 0, 0, bytes(7)),
        "goaway-normal": frame(GOAWAY, 0, 0, bytes(8)),
        "goaway-error": frame(GOAWAY, 0, 0, struct.pack(">II", 0, 2) + b"why"),
        "push-promise": frame(PUSH, END_HEADERS, 1, b"\0\0\0\2" + block(*base())),
        "push-promise-stream-0": frame(PUSH, END_HEADERS, 0, b"\0\0\0\2"),
        "unknown-frame": frame(0x20, 0xff, 0, b"x") + frame(0x21, 0, 1, b"y"),
        "continuation-alone": frame(CONTINUATION, END_HEADERS, 1, block(*base())),
        "continuation-stream-0": frame(CONTINUATION, END_HEADERS, 0),
        "data-stream-0": frame(DATA, 0, 0, b"x"),
        "data-idle": frame(DATA, 0, 1, b"x"),
        "data-pad-too-big": frame(DATA, PADDED, 1, b"\5abc"),
        "data-pad-missing": frame(DATA, PADDED, 1),
        "headers-stream-0": headers(base(), 0),
        "headers-even": headers(base(), 2),
        "headers-pad-too-big": frame(HEADERS, END_HEADERS | END_STREAM | PADDED, 1, b"\5abc"),
        "headers-pad-missing": frame(HEADERS, END_HEADERS | END_STREAM | PADDED, 1),
        "headers-priority-short": frame(HEADERS, END_HEADERS | END_STREAM | HAS_PRIORITY, 1, b"\0\0"),
        "headers-priority-self": frame(HEADERS, END_HEADERS | END_STREAM | HAS_PRIORITY, 1, b"\0\0\0\1\1" + block(*base())),
        "headers-priority": frame(HEADERS, END_HEADERS | END_STREAM | HAS_PRIORITY, 1, b"\0\0\0\0\1" + block(*base())),
        "headers-padded": frame(HEADERS, END_HEADERS | END_STREAM | PADDED, 1, b"\3" + block(*base()) + bytes(3)),
        "headers-continued": headers(block(*base())[:9], flags=END_STREAM) + frame(CONTINUATION, 0, 1, block(*base())[9:20])
        + frame(CONTINUATION, END_HEADERS, 1, block(*base())[20:]),
        "headers-interrupted": headers(base(), flags=END_STREAM) + frame(PING, 0, 0, b"12345678"),
        "headers-continued-wrong": headers(base(), flags=END_STREAM) + frame(CONTINUATION, END_HEADERS, 3),
        "headers-unfinished": headers(base(), flags=END_STREAM),
        "headers-empty": headers(b""),
        "frame-16385": frame(0x20, 0, 0, bytes(16385)),
        "frame-max": frame(0x20, 0, 0, bytes(1 << 20)),
        "frame-too-large": (1 << 20 | 1).to_bytes(3, "big") + b"\0\0" + bytes(4),
        "data-too-large": (1 << 20 | 1).to_bytes(3, "big") + b"\0\0\0\0\0\1",
        "data-too-large-open": (opened, (1 << 20 | 1).to_bytes(3, "big") + b"\0\0\0\0\0\1"),
        # HPACK
        "hpack-index-0": headers(block(*base()) + b"\x80"),
        "hpack-index-missing": headers(block(*base()) + b"\xc8"),
        "hpack-truncated": headers(block(*base()) + b"\0\5ab"),
        "hpack-integer": headers(block(*base()) + b"\xff" + b"\xff" * 10),
        "hpack-huffman": headers(block(*base()) + b"\0\x81a\x84\xff\xff\xff\xff"),
        "hpack-table-size": headers(b"\x20" + block(*base())),
        "hpack-table-size-late": headers(block(*base()) + b"\x20"),
        "hpack-table-size-big": headers(b"\x3f\xe2\x1f" + block(*base())),
        "hpack-dynamic": headers(block(*base()) + b"\x40\1a\1b\xbe"),
        # 首部
        "no-method": headers(without(":method")),
        "no-scheme": headers(without(":scheme")),
        "no-path": headers(without(":path")),
        "no-authority": headers(without(":authority")),
        "host-only": headers([*without(":authority"), ("host", "other.test")]),
        "host-differs": headers([*base(), ("host", "other.test")]),
        "duplicate-path": headers([*base(), (":path", "/other")]),
        "pseudo-after": headers([*base()[:3], ("a", "b"), base()[3]]),
        "pseudo-unknown": headers([*base(), (":x", "y")]),
        "pseudo-status": headers([*base(), (":status", "200")]),
        "pseudo-protocol": headers([*base("CONNECT"), (":protocol", "websocket")]),
        "pseudo-protocol-get": headers([*base(), (":protocol", "websocket")]),
        "upper-name": headers([*base(), ("Abc", "x")]),
        "empty-name": headers([*base(), ("", "x")]),
        "space-name": headers([*base(), ("a b", "x")]),
        "underscore-name": headers([*base(), ("a_b", "x")]),
        "value-newline": headers([*base(), ("a", "x\ny")]),
        "value-nul": headers([*base(), ("a", "x\0y")]),
        "value-high": headers([*base(), ("a", b"\xff\x80")]),
        "value-padded": headers([*base(), ("a", " x ")]),
        "connection": headers([*base(), ("connection", "close")]),
        "keep-alive": headers([*base(), ("keep-alive", "1")]),
        "proxy-connection": headers([*base(), ("proxy-connection", "1")]),
        "transfer-encoding": headers([*base(), ("transfer-encoding", "chunked")]),
        "upgrade": headers([*base(), ("upgrade", "x")]),
        "te-trailers": headers([*base(), ("te", "trailers")]),
        "te-gzip": headers([*base(), ("te", "gzip")]),
        "te-twice": headers([*base(), ("te", "trailers"), ("te", "trailers")]),
        "expect": headers([*base("POST"), ("expect", "100-continue")], flags=END_HEADERS),
        "path-relative": headers(base(path="probe")),
        "path-empty": headers(base(path="")),
        "path-star": headers(base(path="*")),
        "path-star-options": headers(base("OPTIONS", "*")),
        "path-absolute": headers(base(path="http://lab.test/probe")),
        "path-space": headers(base(path="/a b")),
        "path-escape": headers(base(path="/%zz")),
        "path-high": headers(base(path=b"/\xff")),
        "path-control": headers(base(path="/\x01")),
        "path-double": headers(base(path="//probe/../x")),
        "scheme-other": headers(base(scheme="ftp")),
        "scheme-empty": headers(base(scheme="")),
        "scheme-http": headers(base(scheme="http")),
        "method-empty": headers(base("")),
        "method-space": headers(base("G T")),
        "method-lower": headers(base("get")),
        "method-other": headers(base("BREW")),
        "method-head": headers(base("HEAD")),
        "authority-empty": headers(base(authority="")),
        "authority-space": headers(base(authority="a b")),
        "authority-user": headers(base(authority="u@lab.test")),
        "authority-port": headers(base(authority="lab.test:x")),
        "connect": headers([(":method", "CONNECT"), (":authority", "lab.test:80")]),
        "connect-path": headers(base("CONNECT")),
        "connect-no-authority": headers([(":method", "CONNECT")]),
        "length-invalid": headers([*base("POST"), ("content-length", "x")]),
        "length-negative": headers([*base("POST"), ("content-length", "-1")]),
        "length-mismatch-empty": headers([*base("POST"), ("content-length", "5")]),
        "length-twice": headers([*base("POST"), ("content-length", "0"), ("content-length", "0")]),
        "length-exceeded": (headers([*base("POST"), ("content-length", "2")], flags=END_HEADERS),
                            frame(DATA, END_STREAM, 1, b"12345")),
        "length-short": (headers([*base("POST"), ("content-length", "9")], flags=END_HEADERS),
                         frame(DATA, END_STREAM, 1, b"12345")),
        "many-headers": headers([*base(), *((f"h{index}", "x") for index in range(300))]),
        "list-too-large": headers([*base(), *(("a", "b") for _ in range(31000))]),
        "list-too-large-body": (headers([*base("POST"), *(("a", "b") for _ in range(31000))], flags=END_HEADERS),
                                frame(DATA, END_STREAM, 1, b"x")),
        "expect-body": (headers([*base("POST"), ("expect", "100-continue"), ("content-length", "1")], flags=END_HEADERS),
                        frame(DATA, END_STREAM, 1, b"x")),
        "te-empty": headers([*base(), ("te", "")]),
        "connection-body": (headers([*base("POST"), ("connection", "x")], flags=END_HEADERS), frame(DATA, 0, 1, b"x")),
        "cookies": headers([*base(), ("cookie", "a=1"), ("cookie", "b=2")]),
        # 流的状态
        "even-after": (headers(base()), headers(base(), 4)),
        "stream-down": (headers(base(), 5), headers(base(), 3)),
        "stream-again": (headers(base()), headers(base())),
        "data-after-end": (ended, frame(DATA, END_STREAM, 1, b"x")),
        "data-open": (opened, frame(DATA, END_STREAM, 1, b"12345")),
        "data-large": (opened, frame(DATA, 0, 1, bytes(100000)) + frame(DATA, END_STREAM, 1, bytes(100000))),
        "hpack-dynamic-invalid": (headers(block(*base()) + b"\x40\1A\1b"), headers(block(*base()) + b"\xbe", 3)),
        "headers-after-malformed": (headers(without(":method")), headers(base())),
        "data-after-malformed": (headers(without(":method")), frame(DATA, 0, 1, b"x")),
        "continued-malformed": headers(block(*base(), ("A", "b")), flags=END_STREAM)
        + frame(CONTINUATION, END_HEADERS, 1, block(("c", "d"))),
        "data-padded": (opened, frame(DATA, END_STREAM | PADDED, 1, b"\2ab\0\0")),
        "data-empty-many": (opened, frame(DATA, 0, 1) * 50),
        "trailers": (opened, headers([("a", "b")])),
        "trailers-open": (opened, headers([("a", "b")], flags=END_HEADERS)),
        "trailers-pseudo": (opened, headers(base())),
        "trailers-twice": (opened, headers([("a", "b")]) * 2),
        "trailers-upper": (opened, headers([("A", "b")])),
        "reset-open": (opened, frame(RESET, 0, 1, b"\0\0\0\x08")),
        "reset-twice": (opened, frame(RESET, 0, 1, b"\0\0\0\x08") * 2),
        "data-after-reset": (opened, frame(RESET, 0, 1, b"\0\0\0\x08"), frame(DATA, 0, 1, b"x")),
        "headers-after-reset": (opened, frame(RESET, 0, 1, b"\0\0\0\x08"), headers([("a", "b")])),
        "window-after-reset": (opened, frame(RESET, 0, 1, b"\0\0\0\x08"), window(1, 10)),
        "window-zero-open": (opened, window(1, 0)),
        "window-overflow-open": (opened, window(1, (1 << 31) - 1)),
        "priority-self-open": (opened, frame(PRIORITY, 0, 1, b"\0\0\0\1\1")),
        "goaway-open": (opened, frame(GOAWAY, 0, 0, bytes(8))),
        "ping-flood": frame(PING, 0, 0, b"12345678") * 20,
    }
    result = {name: value if isinstance(value, tuple) else (value,) for name, value in result.items()}
    result |= {name: (*start, *(value if isinstance(value, tuple) else (value,))) for name, value in frames.items()}
    result["large-headers"] = *start, b"".join(
        frame(kind, flags, 1, payload) for kind, flags, payload in split(block(*base(), ("a", "x" * (1 << 20) + "y" * 5000)))
    )
    return result


def split(data, size=16384):
    """把首部块拆成 HEADERS 与 CONTINUATION。"""
    parts = [data[offset:offset + size] for offset in range(0, len(data), size)]
    for index, part in enumerate(parts):
        yield (
            CONTINUATION if index else HEADERS,
            (0 if index else END_STREAM) | (END_HEADERS if index == len(parts) - 1 else 0), part,
        )


def collect(stream, duration):
    """读到安静 `duration` 秒或连接结束。"""
    data, end = b"", "open"
    deadline = (last := time.monotonic()) + duration
    while (left := deadline - time.monotonic()) > 0:
        stream.settimeout(left)
        try:
            chunk = stream.recv(1 << 16)
        except TimeoutError:
            break
        except OSError:
            chunk = b""
        if not chunk:
            end = "closed later" if time.monotonic() - last > 0.5 else "closed"
            break
        data, last = data + chunk, time.monotonic()
    return data, end


def describe(data, decoder):
    """把字节拆成帧。每条流的内容按编号归并，避免比较不同流之间的先后。"""
    if not re.match(rb"^\0\0", data):
        head, _, body = data.partition(b"\r\n\r\n")
        return {"text": re.sub(r"Date: [^\r]*", "Date:", head.decode("latin-1")), "body": len(body)} if data else {}
    streams, offset = {}, 0
    while offset + 9 <= len(data):
        size, kind, flags = int.from_bytes(data[offset:offset + 3], "big"), data[offset + 3], data[offset + 4]
        number = int.from_bytes(data[offset + 5:offset + 9], "big")
        payload = data[offset + 9:offset + 9 + size]
        offset += 9 + size
        name = NAMES[kind] if kind < len(NAMES) else hex(kind)
        if kind == HEADERS:
            fields = decoder.decode(payload)
            value = [field[:1] if field[0] in ("date", "x-padding") else field for field in fields]
        elif kind in (RESET, WINDOW_UPDATE):
            value = int.from_bytes(payload, "big")
        elif kind == GOAWAY:
            value = [*struct.unpack(">II", payload[:8]), payload[8:].decode("latin-1")]
        elif kind == SETTINGS:
            value = [list(pair) for pair in struct.iter_unpack(">HI", payload)]
        else:
            value = payload.decode("latin-1") if size < 100 else size
        frames = streams.setdefault(str(number), [])
        # Go 是否合并对几个连续 SETTINGS 的确认取决于调度。
        if name != "SETTINGS" or not frames or frames[-1] != [name, flags, value]:
            frames.append([name, flags, value])
    return streams


def probe(port, context, payload):
    stream = socket.create_connection((LOOPBACK, port), 10)
    with stream:
        if context is not None:
            stream = context.wrap_socket(stream, server_hostname="lab.test")
        decoder, result = Decoder(), {}
        for step in ("probe", "after"):
            for index, chunk in enumerate(payload):
                # 未优化的构建解析大段首部较慢。
                time.sleep(0 if not index else 0.5 if len(payload[index - 1]) > 1 << 16 else PAUSE)
                try:
                    stream.sendall(chunk)
                except OSError:
                    pass
            # 首步要等到出错后的延迟关闭。
            data, end = collect(stream, QUIET * (3 if step == "probe" else 1))
            result[step] = describe(data, decoder)
            result["end"] = end
            if end != "open":
                break
            payload = (frame(PING, 0, 0, b"liveness"), headers(base(), 9))
        stream.close()
    return result


def exercise(binary):
    from reload_cases import available_ports
    from run import running_process
    from tls_fixtures import certificate_authority, issue_certificate
    from websocket_upgrade_cases import wait_for_port

    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "lab.test", "subjectAltName=DNS:lab.test\n",
        )
        identity = {"certificate": certificate.read_text(), "private-key": key.read_text()}
    grpc, xhttp, tunnel, mixed = available_ports(4)
    users = [{"username": "u", "uuid": UUID}]
    common = {"listen": LOOPBACK, "proxy": "DIRECT"}
    config = {
        "mixed-port": mixed, "log-level": "warning",
        "listeners": [
            common | {"name": "grpc", "type": "vless", "port": grpc, "users": users, "grpc-service-name": "lab",
                      "allow-insecure": True},
            common | {"name": "xhttp", "type": "vless", "port": xhttp, "users": users, "xhttp-config": {"path": "/x"},
                      **identity},
            common | {"name": "tunnel", "type": "trusttunnel", "port": tunnel,
                      "users": [{"username": "u", "password": "p"}], **identity},
        ],
        "rules": ["MATCH,DIRECT"],
    }
    targets = {"grpc": (grpc, None), "xhttp": (xhttp, context), "trusttunnel": (tunnel, context)}
    with running_process(binary, json.dumps(config), mixed), ThreadPoolExecutor(24) as pool:
        for port in (grpc, xhttp, tunnel):
            wait_for_port(port)
        pending = {
            f"{kind}-{name}": pool.submit(probe, *target, payload)
            for kind, target in targets.items() for name, payload in scenarios().items()
        }
        return {name: result.result() for name, result in pending.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite http2_probe_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        lines = ",\n".join(f" {json.dumps(name)}: {json.dumps(observed[name], sort_keys=True)}" for name in sorted(observed))
        if args.observe:
            print(f"{{\n{lines}\n}}")
        if args.update:
            EXPECTED.write_text(f"{{\n{lines}\n}}\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
        failures = sorted(key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key))
        for key in failures:
            print(f"{key}: expected {json.dumps(expected.get(key), sort_keys=True)}")
            print(f"{' ' * len(key)}  got {json.dumps(actual.get(key), sort_keys=True)}")
        if failures:
            raise SystemExit(f"http2-probe: {len(failures)} of {len(expected)} cases failed")
        print(f"http2-probe: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
