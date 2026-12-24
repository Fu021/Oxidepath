"""HTTP/2 传输的流结束时写出的帧，与固定版对比。

入站由用例扮演 HTTP/2 客户端，向 VLESS 的 gRPC、XHTTP 监听器和 TrustTunnel 监听器发起流；出站由用例扮演服务端，
接受 VLESS 的 gRPC、`network: h2` 与 XHTTP 连接，以及 TrustTunnel 连接。双向通过数据后，其中一端半关闭或复位、流被结束或重置、发出残缺的消息、收到 GOAWAY，或经
控制器断开连接。用例记录被测程序在这条流上写出的 DATA、HEADERS、RST_STREAM 和 GOAWAY，以及另一端是否断开，
再向同一方向写一次数据。SETTINGS、WINDOW_UPDATE 和 PING 不计入。
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, request  # noqa: E402
from http2_idle_cases import PREFACE, frame, header_block  # noqa: E402
from websocket_frame_cases import UUID, Watched, enter, entrance, receive_until, request_header  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "http2_close_expected.json"
DATA, HEADERS, RESET, SETTINGS, PING, GOAWAY, WINDOW_UPDATE = 0, 1, 3, 4, 6, 7, 8
END_STREAM, END_HEADERS, ACK = 1, 4, 1
SETTLE = 0.6


def message(data):
    """gRPC 的一条消息。"""
    return b"\0" + struct.pack(">I", len(data) + 2) + b"\x0a" + bytes([len(data)]) + data


class Peer:
    """HTTP/2 的一侧，逐帧收集一条流上的内容。"""

    def __init__(self, stream, wrap, number=1):
        self.stream, self.wrap, self.number = stream, wrap, number
        self.data, self.frames, self.content, self.end = b"", [], b"", "open"

    def send(self, data, flags=0):
        self.raw(frame(DATA, flags, self.number, self.wrap(data) if data else b""))

    def raw(self, data):
        try:
            self.stream.sendall(data)
        except OSError:
            pass

    def handle(self):
        while len(self.data) >= 9 and len(self.data) >= 9 + (length := int.from_bytes(self.data[:3], "big")):
            kind, flags, number = self.data[3], self.data[4], int.from_bytes(self.data[5:9], "big")
            payload, self.data = self.data[9:9 + length], self.data[9 + length:]
            if kind in (SETTINGS, PING) and not flags & ACK:
                self.raw(frame(kind, ACK, 0, payload if kind == PING else b""))
            elif kind == DATA:
                self.content += payload
                self.raw(frame(WINDOW_UPDATE, 0, 0, struct.pack(">I", len(payload) or 1)))
                self.frames.append(["DATA", bool(flags & END_STREAM), len(payload)])
            elif kind == HEADERS:
                self.number = number
                self.frames.append(["HEADERS", bool(flags & END_STREAM)])
            elif kind == RESET:
                self.frames.append(["RST_STREAM", int.from_bytes(payload, "big")])
            elif kind == GOAWAY:
                self.frames.append(["GOAWAY", int.from_bytes(payload[4:8], "big")])

    def read(self, timeout):
        self.stream.settimeout(timeout)
        try:
            chunk = self.stream.recv(65536)
        except TimeoutError:
            return False
        except OSError:
            chunk = b""
        if not chunk:
            self.end = "closed"
            return False
        self.data += chunk
        self.handle()
        return True

    def receive(self, marker):
        deadline = time.monotonic() + 10
        while marker not in self.content:
            if time.monotonic() > deadline or not self.read(5):
                raise EOFError(self.frames)
        self.content = b""

    def collect(self, duration=SETTLE):
        deadline = time.monotonic() + duration
        while self.end == "open" and (left := deadline - time.monotonic()) > 0:
            self.read(left)

    def leave(self):
        self.stream.close()
        self.end = "gone"

    def take(self):
        frames, self.frames = self.frames, []
        return frames


# 名称 -> 对 HTTP/2 一侧、另一端和控制器端口执行的动作
ENDINGS = {
    "far-eof": lambda near, far, api: far.finish("eof"),
    "far-reset": lambda near, far, api: far.finish("reset"),
    "end-stream": lambda near, far, api: near.send(b"", END_STREAM),
    "end-stream-with-data": lambda near, far, api: near.send(b"last", END_STREAM),
    "trailers": lambda near, far, api: near.raw(
        frame(HEADERS, END_STREAM | END_HEADERS, near.number, header_block(("grpc-status", "0"))),
    ),
    **{f"reset-{code}": lambda near, far, api, code=code: near.raw(frame(RESET, 0, near.number, struct.pack(">I", code)))
       for code in (0, 2, 8)},
    "partial-message": lambda near, far, api: near.raw(
        frame(DATA, END_STREAM, near.number, b"\0\0\0\0\x40\x0a\x3epartial"),
    ),
    "goaway": lambda near, far, api: near.raw(frame(GOAWAY, 0, 0, struct.pack(">II", near.number, 0))),
    "near-close": lambda near, far, api: near.leave(),
    "controller": lambda near, far, api: request(api, "/connections", "DELETE"),
}


def tunnel(port, context):
    """经 TrustTunnel 监听器连接目标。"""
    with socket.create_server((LOOPBACK, 0)) as target:
        target.settimeout(10)
        stream = context.wrap_socket(socket.create_connection((LOOPBACK, port), 10), server_hostname="lab.test")
        near = Peer(stream, bytes)
        login = base64.b64encode(b"u:p").decode()
        near.raw(PREFACE + frame(SETTINGS) + frame(HEADERS, END_HEADERS, 1, header_block(
            (":method", "CONNECT"), (":authority", f"{LOOPBACK}:{target.getsockname()[1]}"),
            ("proxy-authorization", f"Basic {login}"),
        )))
        near.send(b"hello")
        far, _ = target.accept()
        far.settimeout(10)
    receive_until(far, b"hello")
    far.sendall(b"world")
    near.receive(b"world")
    return near, Watched(far)


def inbound(port):
    with socket.create_server((LOOPBACK, 0)) as target:
        target.settimeout(10)
        near = Peer(socket.create_connection((LOOPBACK, port), 10), message)
        near.raw(PREFACE + frame(SETTINGS) + frame(HEADERS, END_HEADERS, 1, header_block(
            (":method", "POST"), (":scheme", "http"), (":path", "/lab/Tun"), (":authority", "lab.test"),
            ("content-type", "application/grpc"), ("te", "trailers"),
        )))
        near.send(request_header("vless", target.getsockname()[1]) + b"hello")
        far, _ = target.accept()
        far.settimeout(10)
    receive_until(far, b"hello")
    far.sendall(b"world")
    near.receive(b"world")
    return near, Watched(far)


def xhttp(port, context, session):
    """经 XHTTP 监听器连接目标。`session` 为真时下行用 GET，请求头经另一条流的 POST 送达。"""
    def head(number, method, path, flags):
        return frame(HEADERS, END_HEADERS | flags, number, header_block(
            (":method", method), (":scheme", "https"), (":path", path), (":authority", "lab.test"),
            ("referer", "http://l/?x_padding=" + "X" * 100),
        ))

    with socket.create_server((LOOPBACK, 0)) as target:
        target.settimeout(10)
        stream = context.wrap_socket(socket.create_connection((LOOPBACK, port), 10), server_hostname="lab.test")
        near = Peer(stream, bytes)
        near.raw(PREFACE + frame(SETTINGS))
        hello = request_header("vless", target.getsockname()[1]) + b"hello"
        if session:
            path = f"/x/{target.getsockname()[1]}"
            near.raw(head(1, "GET", path, END_STREAM) + head(3, "POST", f"{path}/0", 0))
            near.raw(frame(DATA, END_STREAM, 3, hello))
        else:
            near.raw(head(1, "POST", "/x/", 0) + frame(DATA, 0, 1, hello))
        far, _ = target.accept()
        far.settimeout(10)
    receive_until(far, b"hello")
    far.sendall(b"world")
    near.receive(b"world")
    near.collect(0.1)
    near.number = 1
    return near, Watched(far)


def outbound(kind, server, context, port, user):
    far = enter(port, ("192.0.2.1", 80), user)
    far.sendall(b"hello")
    accepted, _ = server.accept()
    accepted.settimeout(10)
    stream = context.wrap_socket(accepted, server_side=True)
    near = Peer(stream, message if kind == "grpc" else bytes)
    near.data = receive_until(stream, PREFACE).partition(PREFACE)[2]
    near.raw(frame(SETTINGS))
    near.handle()
    # 固定版的 h2 出站收到应答首部后才发送数据。
    while not near.frames and near.read(10):
        pass
    head = [(":status", "200")] + ([("content-type", "application/grpc")] if kind == "grpc" else [])
    near.raw(frame(HEADERS, END_HEADERS, near.number, header_block(*head)))
    near.receive(b"hello")
    near.send(b"world" if kind == "trusttunnel" else b"\0\0world")
    receive_until(far, b"world")
    return near, Watched(far)


def observe(near, far, ending, api):
    near.take()
    ENDINGS[ending](near, far, api)
    result = {}
    for step in ("first", "reply"):
        if step == "reply":
            if ending.startswith("far") or ending == "controller":
                near.send(b"more")
            else:
                far.send(b"answer")
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda side: side.end == "gone" or side.collect(), (near, far)))
        result[step] = {
            "frames": near.take(), "near": near.end, "data": far.take().decode("latin-1"), "far": far.end,
        }
    near.stream.close()
    far.stream.close()
    return result


def exercise(binary):
    from http_origin_idle_cases import warm
    from reload_cases import available_ports
    from run import running_process
    from tls_fixtures import certificate_authority, issue_certificate
    from websocket_upgrade_cases import wait_for_port

    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "lab.test", "subjectAltName=DNS:lab.test\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        context.set_alpn_protocols(["h2"])
        identity = {"certificate": certificate.read_text(), "private-key": key.read_text()}
    visitor = ssl.create_default_context()
    visitor.check_hostname, visitor.verify_mode = False, ssl.CERT_NONE
    visitor.set_alpn_protocols(["h2"])
    kinds = ("grpc", "h2", "trusttunnel", "xhttp")
    listener, tunnels, streams, mixed, api, proxy = available_ports(6)
    # 每个用例单独使用一个节点，避免复用已有的 HTTP/2 连接。
    nodes = {(kind, ending): socket.create_server((LOOPBACK, 0)) for kind in kinds for ending in ENDINGS}
    entry, rules = entrance(proxy, [f"{kind}-{ending}" for kind, ending in nodes])
    vless = {"type": "vless", "uuid": UUID, "tls": True, "servername": "lab.test"}
    transports = {
        "grpc": vless | {"network": "grpc", "grpc-opts": {"grpc-service-name": "lab"}},
        "h2": vless | {"network": "h2", "h2-opts": {"host": ["lab.test"], "path": "/lab"}},
        "trusttunnel": {"type": "trusttunnel", "username": "u", "password": "p", "sni": "lab.test"},
        "xhttp": vless | {"network": "xhttp", "alpn": ["h2"], "xhttp-opts": {"path": "/x", "mode": "stream-one"}},
    }
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{api}", "log-level": "warning",
        "listeners": [
            {"name": "inbound", "type": "vless", "listen": LOOPBACK, "port": listener, "proxy": "DIRECT",
             "users": [{"username": "u", "uuid": UUID}], "grpc-service-name": "lab", "allow-insecure": True},
            {"name": "tunnel", "type": "trusttunnel", "listen": LOOPBACK, "port": tunnels, "proxy": "DIRECT",
             "users": [{"username": "u", "password": "p"}], **identity},
            {"name": "streams", "type": "vless", "listen": LOOPBACK, "port": streams, "proxy": "DIRECT",
             "users": [{"username": "u", "uuid": UUID}], "xhttp-config": {"path": "/x"}, **identity},
            entry,
        ],
        "proxies": [
            {"name": f"{kind}-{ending}", "server": LOOPBACK, "port": server.getsockname()[1],
             "skip-cert-verify": True, **transports[kind]}
            for (kind, ending), server in nodes.items()
        ],
        "rules": [*rules, "MATCH,DIRECT"],
    }
    results = {}
    with running_process(binary, json.dumps(config), mixed), ThreadPoolExecutor(8) as pool:
        for port in (listener, tunnels, streams, api, proxy):
            wait_for_port(port)
        warm(mixed)
        # 控制器会断开所有连接，单独放在最后。
        for group in ([name for name in ENDINGS if name != "controller"], ["controller"]):
            pairs = {f"inbound-grpc-{ending}": (inbound(listener), ending) for ending in group}
            for ending in group:
                pairs[f"inbound-trusttunnel-{ending}"] = (tunnel(tunnels, visitor), ending)
                for name, session in {"xhttp-one": False, "xhttp-session": True}.items():
                    pairs[f"inbound-{name}-{ending}"] = (xhttp(streams, visitor, session), ending)
            for kind in kinds:
                for ending in group:
                    server = nodes[kind, ending]
                    server.settimeout(10)
                    pairs[f"outbound-{kind}-{ending}"] = (outbound(kind, server, context, proxy, f"{kind}-{ending}"), ending)
            pending = {name: pool.submit(observe, *pair, ending, api) for name, (pair, ending) in pairs.items()}
            results |= {name: result.result() for name, result in pending.items()}
    for server in nodes.values():
        server.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite http2_close_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        text = json.dumps(observed, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
        if args.observe:
            print(text, end="")
        if args.update:
            EXPECTED.write_text(text, encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
        failures = sorted(key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key))
        for key in failures:
            print(f"{key}: expected {json.dumps(expected.get(key), ensure_ascii=False)}")
            print(f"{' ' * len(key)}  got {json.dumps(actual.get(key), ensure_ascii=False)}")
        if failures:
            raise SystemExit(f"http2-close: {len(failures)} of {len(expected)} cases failed")
        print(f"http2-close: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
