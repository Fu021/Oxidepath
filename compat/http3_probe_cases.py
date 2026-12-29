"""HTTP/3 入站收到异常输入时的反应，与固定版对比。

Hysteria2 与 TrustTunnel（QUIC）入站对外是 HTTP/3 服务，未认证的探测者也能打开任意流。用例向两者发送残缺、
越界或顺序错误的帧与请求头，比较连接的关闭码和原因文字、各流的重置码和停止码、应答状态与服务端主动打开的流。
原始字节由 `http3_probe_fixture` 发送，每个场景独占一条连接。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
from threading import Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

import qpack  # noqa: E402
from controller_cases import LOOPBACK  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from run import ROOT, running_service  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "http3_probe_expected.json"
# 固定版等目标先发数据才应答，关闭 Fast Open 的客户端此时还在等接通（#3706）。
# Oxidepath 拨通后先发成功应答，目标保持静默时应答后没有载荷。
KEPT = {
    f"{kind}-authentication-relay-{case}": ["relay", 0, "", ""]
    for kind in ("hysteria2", "hysteria2-file")
    for case in ("silent", "wait-for-accept")
}
FIXTURE = ROOT.parent / "target/debug/examples/http3_probe_fixture"
NAME = "http3-probe.test"
PASSWORD = "http3-probe-password"
VARYING = "date", "last-modified", "hysteria-padding"
FRAMES = {0: "data", 1: "headers", 4: "settings", 7: "goaway"}


def varint(value):
    for width, prefix in ((1, 0), (2, 1), (4, 2), (8, 3)):
        if value < 1 << (8 * width - 2):
            return (value | prefix << (8 * width - 2)).to_bytes(width, "big")
    raise ValueError(value)


def read_varint(data, offset):
    width = 1 << (data[offset] >> 6)
    value = int.from_bytes(data[offset:offset + width], "big") & ((1 << (8 * width - 2)) - 1)
    return value, offset + width


def frame(kind, body=b"", length=None):
    return varint(kind) + varint(len(body) if length is None else length) + body


def prefixed(value, bits, flags):
    limit = (1 << bits) - 1
    if value < limit:
        return bytes([flags | value])
    result, value = bytes([flags | limit]), value - limit
    while value >= 128:
        result, value = result + bytes([value & 127 | 128]), value >> 7
    return result + bytes([value])


def fields(*pairs):
    """不用动态表和 Huffman 编码的 QPACK 字段区。"""
    block = b"\0\0"
    for name, value in pairs:
        name, value = (item.encode("latin-1") for item in (name, value))
        block += prefixed(len(name), 3, 0x20) + name + prefixed(len(value), 7, 0) + value
    return block


GET = ((":method", "GET"), (":scheme", "https"), (":authority", NAME), (":path", "/"))
POST = ((":method", "POST"), *GET[1:])


def headers(*pairs):
    return frame(1, fields(*pairs))


def without(name):
    return headers(*(pair for pair in GET if pair[0] != name))


def replaced(name, value):
    return headers(*((key, value if key == name else current) for key, current in GET))


SETTINGS = frame(4)


def uni(kind, data=b"", end=None):
    return {"open": "uni", "data": (varint(kind) + data).hex(), "end": end}


def bi(data, end="fin"):
    return {"open": "bi", "data": data.hex(), "end": end}


def setting(*pairs):
    return frame(4, b"".join(varint(key) + varint(value) for key, value in pairs))


# 场景结束前再发一次普通请求，确认连接是否还能使用。
CONTROL = {
    "settings-then-fin": [uni(0, SETTINGS, "fin")],
    "settings-then-reset": [uni(0, SETTINGS, 0x100)],
    "empty": [uni(0, end="fin")],
    "reset-before-settings": [uni(0, b"\4", 0x100)],
    "truncated-settings": [uni(0, b"\4\2\6", "fin")],
    "data-first": [uni(0, frame(0, b"x"))],
    "headers-first": [uni(0, headers(*GET))],
    "goaway-first": [uni(0, frame(7, b"\0"))],
    "goaway-bad-length": [uni(0, frame(7, b"\0\0"))],
    "max-push-id-first": [uni(0, frame(0xd, b"\0") + SETTINGS)],
    "unknown-first": [uni(0, frame(0x21, b"xx") + SETTINGS)],
    "reserved-first": [uni(0, frame(2, b"x"))],
    "settings-twice": [uni(0, SETTINGS + SETTINGS)],
    "settings-then-data": [uni(0, SETTINGS + frame(0, b"x"))],
    "settings-then-reserved": [uni(0, SETTINGS + frame(6, b"x"))],
    "settings-then-goaway": [uni(0, SETTINGS + frame(7, b"\0"))],
    "settings-then-goaway-invalid-id": [uni(0, SETTINGS + frame(7, b"\1"))],
    "settings-then-cancel-push": [uni(0, SETTINGS + frame(3, b"\0"))],
    "settings-duplicate": [uni(0, setting((6, 1), (6, 1)))],
    "settings-duplicate-unknown": [uni(0, setting((0x21, 1), (0x21, 1)))],
    "settings-http2-id": [uni(0, setting((2, 1)))],
    "settings-datagram-invalid": [uni(0, setting((0x33, 2)))],
    "settings-datagram": [uni(0, setting((0x33, 1)))],
    "settings-connect-invalid": [uni(0, setting((8, 2)))],
    "settings-partial-value": [uni(0, frame(4, b"\6"))],
    "settings-too-long": [uni(0, frame(4, length=8193))],
    "settings-many": [uni(0, setting(*((0x4000 + index, 1) for index in range(1000))))],
    "control-twice": [uni(0, SETTINGS), uni(0, SETTINGS)],
    "encoder-twice": [uni(0, SETTINGS), uni(2), uni(2)],
    "decoder-twice": [uni(0, SETTINGS), uni(3), uni(3)],
    "encoder-fin": [uni(0, SETTINGS), uni(2, end="fin")],
    "encoder-insert": [uni(0, SETTINGS), uni(2, b"\x3f\xe1\x1f\x43abc\x03xyz")],
    "encoder-invalid": [uni(0, SETTINGS), uni(2, b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff")],
    "decoder-invalid": [uni(0, SETTINGS), uni(3, b"\x81\x81\x00")],
    "push-stream": [uni(0, SETTINGS), uni(1, b"\0")],
    "unknown-stream": [uni(0, SETTINGS), uni(0x21, b"grease")],
    "unknown-stream-fin": [uni(0, SETTINGS), uni(0x21, b"grease", "fin")],
    "webtransport-stream": [uni(0, SETTINGS), uni(0x54, b"\0data")],
    "empty-stream-fin": [uni(0, SETTINGS), {"open": "uni", "data": "", "end": "fin"}],
    "partial-stream-type": [uni(0, SETTINGS), {"open": "uni", "data": "40", "end": "fin"}],
    "datagram": [uni(0, SETTINGS), {"datagram": "00"}],
    "datagram-empty": [uni(0, SETTINGS), {"datagram": ""}],
}
REQUEST = {
    "get": bi(headers(*GET)),
    "get-without-fin": bi(headers(*GET), None),
    "get-then-reset": bi(headers(*GET), 0x10c),
    "empty": bi(b""),
    "reset": bi(b"", 0x10c),
    "partial-type": bi(b"\x40"),
    "partial-length": bi(b"\1"),
    "partial-headers": bi(b"\1\x20\0\0"),
    "partial-headers-reset": bi(b"\1\x20\0\0", 0x10c),
    "partial-unknown": bi(b"\x21\x20xx"),
    "data-first": bi(frame(0, b"x")),
    "data-first-empty": bi(frame(0)),
    "settings-first": bi(SETTINGS),
    "settings-first-invalid": bi(frame(4, b"\6")),
    "goaway-first": bi(frame(7, b"\0")),
    "reserved-first": bi(frame(2, b"x")),
    "unknown-first": bi(frame(0x21, b"xx") + headers(*GET)),
    "cancel-push-first": bi(frame(3, b"\0") + headers(*GET)),
    "push-promise-first": bi(frame(5, b"\0") + headers(*GET)),
    "max-push-id-first": bi(frame(0xd, b"\0") + headers(*GET)),
    "hysteria-tcp-first": bi(varint(0x401) + b"\x0b127.0.0.1:9\0"),
    "webtransport-first": bi(varint(0x41) + b"\0data"),
    "http1": bi(b"GET / HTTP/1.1\r\nHost: http3-probe.test\r\n\r\n"),
    "headers-empty": bi(frame(1)),
    "headers-no-fields": bi(frame(1, b"\0\0")),
    "headers-huge": bi(frame(1, length=1 << 21), None),
    "qpack-dynamic-count": bi(frame(1, b"\2\0" + fields(*GET)[2:])),
    "qpack-base": bi(frame(1, b"\0\1" + fields(*GET)[2:])),
    "qpack-dynamic-reference": bi(frame(1, b"\0\0\x80")),
    "qpack-post-base": bi(frame(1, b"\0\0\x10")),
    "qpack-static-range": bi(frame(1, b"\0\0\xff\x64")),
    "qpack-truncated": bi(frame(1, b"\0\0\x27\x05ab")),
    "qpack-huffman-invalid": bi(frame(1, b"\0\0\xd1\xd7\xc1\x50\x84\xff\xff\xff\xff")),
    "missing-method": bi(without(":method")),
    "missing-scheme": bi(without(":scheme")),
    "missing-path": bi(without(":path")),
    "missing-authority": bi(without(":authority")),
    "host-instead-of-authority": bi(headers(GET[0], GET[1], GET[3], ("host", NAME))),
    "host-differs": bi(headers(*GET, ("host", "other.test"))),
    "authority-empty": bi(replaced(":authority", "")),
    "authority-invalid": bi(replaced(":authority", "a b")),
    "authority-userinfo": bi(replaced(":authority", "user@" + NAME)),
    "path-empty": bi(replaced(":path", "")),
    "path-relative": bi(replaced(":path", "index")),
    "path-asterisk": bi(replaced(":path", "*")),
    "path-absolute": bi(replaced(":path", "http://other.test/")),
    "path-space": bi(replaced(":path", "/a b")),
    "path-escape": bi(replaced(":path", "/%zz")),
    "path-non-ascii": bi(replaced(":path", "/\xe9")),
    "scheme-empty": bi(replaced(":scheme", "")),
    "scheme-http": bi(replaced(":scheme", "http")),
    "scheme-invalid": bi(replaced(":scheme", "a b")),
    "method-invalid": bi(replaced(":method", "G T")),
    "method-lower": bi(replaced(":method", "get")),
    "method-long": bi(replaced(":method", "PROPFIND")),
    "head": bi(replaced(":method", "HEAD")),
    "options-asterisk": bi(headers((":method", "OPTIONS"), GET[1], GET[2], (":path", "*"))),
    "connect": bi(headers((":method", "CONNECT"), (":authority", "127.0.0.1:9"))),
    "connect-with-path": bi(headers((":method", "CONNECT"), *GET[1:])),
    "connect-without-authority": bi(headers((":method", "CONNECT"))),
    "connect-extended": bi(headers((":method", "CONNECT"), *GET[1:], (":protocol", "websocket"))),
    "connect-extended-invalid": bi(headers((":method", "CONNECT"), *GET[1:], (":protocol", "a b"))),
    "protocol-without-connect": bi(headers(*GET, (":protocol", "websocket"))),
    "pseudo-duplicate": bi(headers(*GET, (":path", "/"))),
    "pseudo-unknown": bi(headers(*GET, (":other", "x"))),
    "pseudo-status": bi(headers(*GET, (":status", "200"))),
    "pseudo-after-regular": bi(headers(GET[0], ("accept", "*/*"), *GET[1:])),
    "name-uppercase": bi(headers(*GET, ("Accept", "*/*"))),
    "name-space": bi(headers(*GET, ("a b", "x"))),
    "name-empty": bi(headers(*GET, ("", "x"))),
    "value-newline": bi(headers(*GET, ("x-a", "a\nb"))),
    "value-nul": bi(headers(*GET, ("x-a", "a\0b"))),
    "value-tab": bi(headers(*GET, ("x-a", "a\tb"))),
    "value-non-ascii": bi(headers(*GET, ("x-a", "\xe9"))),
    "value-spaces": bi(headers(*GET, ("x-a", " a "))),
    "connection": bi(headers(*GET, ("connection", "close"))),
    "keep-alive": bi(headers(*GET, ("keep-alive", "1"))),
    "proxy-connection": bi(headers(*GET, ("proxy-connection", "close"))),
    "transfer-encoding": bi(headers(*GET, ("transfer-encoding", "chunked"))),
    "upgrade": bi(headers(*GET, ("upgrade", "websocket"))),
    "te": bi(headers(*GET, ("te", "gzip"))),
    "te-trailers": bi(headers(*GET, ("te", "trailers"))),
    "length-invalid": bi(headers(*POST, ("content-length", "x"))),
    "length-negative": bi(headers(*POST, ("content-length", "-1"))),
    "length-empty": bi(headers(*POST, ("content-length", ""))),
    "length-same-twice": bi(headers(*POST, ("content-length", "0"), ("content-length", "0"))),
    "length-differs": bi(headers(*POST, ("content-length", "0"), ("content-length", "1"))),
    "length-short": bi(headers(*POST, ("content-length", "1")) + frame(0, b"abc")),
    "length-long": bi(headers(*POST, ("content-length", "9")) + frame(0, b"abc")),
    "post": bi(headers(*POST) + frame(0, b"abc")),
    "post-without-fin": bi(headers(*POST) + frame(0, b"abc"), None),
    "post-partial-data": bi(headers(*POST) + frame(0, b"abc", 9)),
    "post-settings": bi(headers(*POST) + SETTINGS),
    "post-reserved": bi(headers(*POST) + frame(2)),
    "post-trailers": bi(headers(*POST) + frame(0, b"abc") + headers(("x-trailer", "1"))),
    "post-trailers-pseudo": bi(headers(*POST) + headers((":path", "/"))),
    "post-after-trailers": bi(headers(*POST) + headers(("x-trailer", "1")) + frame(0, b"abc")),
}




def authentication(password):
    return headers(
        (":method", "POST"), GET[1], (":authority", "hysteria"), (":path", "/auth"),
        ("hysteria-auth", password), ("hysteria-cc-rx", "0"),
    )


def relay(address, padding=b"\0", payload=b""):
    return varint(0x401) + varint(len(address)) + address.encode() + padding + payload


def authenticated(origins):
    """认证后的请求与转发。目标依次为立即回显、只接受连接而不发数据、未监听的端口和被规则拒绝的端口。"""
    accepted, pause = bi(authentication(PASSWORD)), {"wait": 60}
    echo, silent, unreachable = (f"{LOOPBACK}:{port}" for port in origins)
    return {
        "accepted": [accepted],
        "refused": [bi(authentication("wrong"))],
        "without-fin": [bi(authentication(PASSWORD), None)],
        "repeated": [accepted, pause, bi(authentication("wrong"))],
        "malformed": [accepted, pause, bi(frame(0, b"x"))],
        "relay-echo": [accepted, pause, bi(relay(echo, payload=b"hello"), None)],
        "relay-echo-fin": [accepted, pause, bi(relay(echo, payload=b"hello"))],
        "relay-silent": [accepted, pause, bi(relay(silent, payload=b"hello"), None)],
        # 未启用 Fast Open 的客户端只写目标地址，等应答后才会发载荷。
        "relay-wait-for-accept": [accepted, pause, bi(relay(echo), None)],
        "relay-unreachable": [accepted, pause, bi(relay(unreachable), None)],
        "relay-rejected": [accepted, pause, bi(relay(f"{LOOPBACK}:9"), None)],
        "relay-invalid": [accepted, pause, bi(varint(0x401) + b"\1x\0")],
        "relay-partial": [accepted, pause, bi(varint(0x401) + b"\x20x")],
    }


def relayed(data):
    """转发流的应答：状态、说明和填充之后的内容。"""
    if not data:
        return []
    size, offset = read_varint(data, 1)
    message, offset = data[offset:offset + size], offset + size
    size, offset = read_varint(data, offset)
    return ["relay", data[0], message.decode(), data[offset + size:].decode()]


def reply(result, raw=False):
    """把应答拆成帧，正文只留长度。"""
    data, offset, seen = bytes.fromhex(result["data"]), 0, []
    if raw:
        data, seen = b"", relayed(data)
    while offset < len(data):
        try:
            kind, offset = read_varint(data, offset)
            length, offset = read_varint(data, offset)
        except IndexError:
            seen.append("partial")
            break
        body, offset = data[offset:offset + length], offset + length
        name = FRAMES.get(kind, hex(kind))
        if kind == 1:
            seen.append([name, *fields_of(body)])
        elif kind == 0:
            if seen and isinstance(seen[-1], list) and seen[-1][0] == name:
                seen[-1][1] += length
            else:
                seen.append([name, length])
        else:
            seen.append([name, body.hex()])
    return seen + ([result["end"]] if result["end"] is not None else [])


def fields_of(block):
    """响应头按名称排序，随机或随时间变化的值只留名称；固定版按 map 顺序写出，次序本身是随机的。"""
    decoded = [[name, "" if name in VARYING else value, form] for name, value, form in qpack.decode(block)]
    return decoded[:1] + sorted(decoded[1:])


def normalize(result, raw):
    """`raw` 为转发流的序号。"""
    return {
        "closed": result["closed"],
        "server": sorted(stream["data"] + ("" if stream["end"] is None else f" {stream['end']}") for stream in result["server"]),
        "streams": [
            ({"stopped": stream["stopped"]} if stream["stopped"] is not None else {})
            | ({"reply": reply(stream["reply"], index == raw)} if "reply" in stream else {})
            for index, stream in enumerate(result["streams"])
        ],
    }


def scenarios(origins):
    ready, probe = [{"wait": 80}], [{"wait": 120}, bi(headers(*GET))]
    for name, steps in CONTROL.items():
        yield f"control-{name}", ready + steps + probe
    for name, step in REQUEST.items():
        yield f"request-{name}", ready + [uni(0, SETTINGS), step] + probe
    for name, steps in authenticated(origins).items():
        yield f"authentication-{name}", ready + [uni(0, SETTINGS)] + steps + probe
    yield "request-before-control", ready + [bi(headers(*GET))]
    yield "request-stalled-headers", ready + [uni(0, SETTINGS), bi(b"\1\x20\0\0", None)] + probe
    yield "idle", [{"wait": 100}]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def exercise(binary):
    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "http3-probe", f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n",
        )
        site = directory / "www"
        site.mkdir()
        (site / "index.html").write_text("<h1>probe</h1>\n", encoding="utf-8")
        controller, *ports = available_ports(4, udp=True)
        shared = {"listen": LOOPBACK, "certificate": certificate.read_text(), "private-key": key.read_text()}
        kinds = {
            "hysteria2": {"type": "hysteria2", "users": {"probe": PASSWORD}},
            "hysteria2-file": {"type": "hysteria2", "users": {"probe": PASSWORD}, "masquerade": site.as_uri()},
            "trusttunnel": {
                "type": "trusttunnel", "users": [{"username": "probe", "password": PASSWORD}], "network": ["udp"],
            },
        }
        config = {
            "external-controller": f"{LOOPBACK}:{controller}",
            "listeners": [
                {"name": name, "port": port} | shared | options
                for port, (name, options) in zip(ports, kinds.items(), strict=True)
            ],
            "rules": ["DST-PORT,9,REJECT", "MATCH,DIRECT"],
        }
        with (
            socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo) as echo, socket.create_server((LOOPBACK, 0)) as silent,
            running_service(binary, json.dumps(config), controller),
        ):
            echo.daemon_threads = True
            Thread(target=echo.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            unreachable, = available_ports(1)
            cases = dict(scenarios((echo.server_address[1], silent.getsockname()[1], unreachable)))
            time.sleep(0.5)
            for port, kind in zip(ports, kinds, strict=True):
                observed = subprocess.run(
                    [FIXTURE, f"{LOOPBACK}:{port}", NAME], input=json.dumps(list(cases.values())),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
                )
                assert observed.returncode == 0, observed.stderr
                for name, result in zip(cases, json.loads(observed.stdout), strict=True):
                    results[f"{kind}-{name}"] = normalize(result, 2 if "-relay-" in name else None)
            echo.shutdown()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite http3_probe_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        lines = (f"{json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}" for key, value in sorted(observed.items()))
        text = "{\n" + ",\n".join(lines) + "\n}\n"
        if args.observe:
            print(text, end="")
        if args.update:
            EXPECTED.write_text(text, encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        for name, reply in KEPT.items():
            expected[name]["streams"][2]["reply"] = reply
        actual = exercise(args.candidate.resolve())
        failures = sorted(key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key))
        for key in failures:
            print(f"{key}: expected {json.dumps(expected.get(key), ensure_ascii=False)}")
            print(f"{' ' * len(key)}  got {json.dumps(actual.get(key), ensure_ascii=False)}")
        if failures:
            raise SystemExit(f"http3-probe: {len(failures)} of {len(expected)} cases failed")
        print(f"http3-probe: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
