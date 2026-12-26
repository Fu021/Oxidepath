"""TLS 连接结束时的线路行为，与固定版对比。

入站由用例扮演 TLS 客户端，经 Trojan、VLESS、HTTP 和 SOCKS5 监听器连接目标；出站由用例扮演 TLS 服务端。
双向通过数据后，让其中一端半关闭、复位、发出 close_notify、残缺或损坏的记录，或经控制器断开连接，记录
TLS 一侧随后依次收到的告警和 TCP 结束，以及另一端是否断开。另覆盖认证失败与目标拒绝连接。

握手之前或中途，用例还向监听器和出站发送各种残缺、错误版本、明文告警等记录，比较被测程序发回的记录与连接结局。
"""

import argparse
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
from websocket_frame_cases import PASSWORD, UUID, Watched, receive_until, request_header  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "tls_close_expected.json"
SETTLE = 0.6


class Secure:
    """经内存缓冲驱动的 TLS 一侧，分别看到告警与 TCP 的结束。"""

    def __init__(self, stream, context, server=False):
        stream.settimeout(10)
        self.stream, self.data, self.events = stream, b"", []
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server, None if server else "tls.test")
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                self.incoming.write(stream.recv(65536) or b"")
        self.flush()

    def flush(self):
        if data := self.outgoing.read():
            try:
                self.stream.sendall(data)
            except OSError:
                pass

    def send(self, data):
        self.tls.write(data)
        self.flush()

    def notify(self):
        try:
            self.tls.unwrap()
        except ssl.SSLError:
            pass
        self.flush()

    def pump(self):
        while not self.events:
            try:
                chunk = self.tls.read(65536)
            except ssl.SSLWantReadError:
                return
            except ssl.SSLZeroReturnError:
                chunk = b""
            except ssl.SSLError as error:
                self.events.append(error.reason or "error")
                return
            if not chunk:
                self.events.append("close_notify")
            self.data += chunk

    def receive(self, marker):
        while marker not in self.data:
            self.pump()
            if marker in self.data:
                break
            chunk = self.stream.recv(65536)
            if not chunk:
                raise EOFError(self.data)
            self.incoming.write(chunk)
        self.data = b""

    def collect(self, duration=SETTLE):
        deadline = time.monotonic() + duration
        while (left := deadline - time.monotonic()) > 0 and "closed" not in self.events:
            self.stream.settimeout(left)
            try:
                chunk = self.stream.recv(65536)
            except TimeoutError:
                break
            except OSError:
                chunk = b""
            if chunk:
                self.incoming.write(chunk)
                self.pump()
            else:
                self.events.append("closed")

    def reset(self):
        self.stream.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.stream.close()


BROKEN = b"\x17\x03\x03\0\x20" + bytes(32)
# 名称 -> 对 TLS 一侧、另一端和控制器端口执行的动作
ENDINGS = {
    "far-eof": lambda near, far, api: far.finish("eof"),
    "far-reset": lambda near, far, api: far.finish("reset"),
    "near-notify": lambda near, far, api: near.notify(),
    "near-eof": lambda near, far, api: near.stream.shutdown(socket.SHUT_WR),
    "near-notify-eof": lambda near, far, api: (near.notify(), near.stream.shutdown(socket.SHUT_WR)),
    "near-broken-record": lambda near, far, api: near.stream.sendall(BROKEN),
    "near-partial-record": lambda near, far, api: (
        near.stream.sendall(BROKEN[:20]), near.stream.shutdown(socket.SHUT_WR),
    ),
    "near-oversized-record": lambda near, far, api: near.stream.sendall(b"\x17\x03\x03\x41\x01" + bytes(32)),
    "near-plaintext": lambda near, far, api: near.stream.sendall(b"GET / HTTP/1.1\r\n\r\n"),
    "controller": lambda near, far, api: request(api, "/connections", "DELETE"),
}


def record(kind, payload, version=0x0303, declared=None):
    length = len(payload) if declared is None else declared
    return struct.pack(">BHH", kind, version, length) + payload


CCS, ALERT, HANDSHAKE, DATA = 20, 21, 22, 23
# 名称 -> 代替第一条握手记录的字节
OPENINGS = {
    "zeros": bytes(64), "sslv2": b"\x80\x2e\x01\x03\x01" + bytes(50), "data": record(DATA, bytes(16)),
    "ccs": record(CCS, b"\x01"), "ccs-twice": record(CCS, b"\x01") * 2, "alert": record(ALERT, b"\x02\x28"),
    "close-notify": record(ALERT, b"\x01\0"), "long-alert": record(ALERT, b"\x02\x28\0"),
    "oversized": record(HANDSHAKE, bytes(100), declared=0x4801), "empty": record(HANDSHAKE, b"") + bytes(20),
    "malformed": record(HANDSHAKE, b"\x02\0\0\x01\0"), "unexpected": record(HANDSHAKE, b"\x0e\0\0\0"),
    "version-0401": record(HANDSHAKE, b"\x02\0\0\x01\0", 0x0401),
    "version-2001": record(HANDSHAKE, b"\x02\0\0\x01\0", 0x2001), "type": record(64, b"\x02\0\0\x01\0"),
    "end": b"",
}
# 名称 -> 跟在第一条有效握手记录之后的字节
FOLLOWING = {
    "text": b"HTTP/1.1 400 Bad Request\r\n\r\n", "data": record(DATA, bytes(32)), "alert": record(ALERT, b"\x02\x28"),
    "ccs-then-data": record(CCS, b"\x01") + record(DATA, bytes(32)), "bad-ccs": record(CCS, b"\x02"),
    "handshake": record(HANDSHAKE, b"\x14\0\0\0"), "type": record(64, bytes(32)),
    "version-0301": record(DATA, bytes(32), 0x0301), "oversized": record(DATA, bytes(32), declared=0x4101), "end": b"",
}
INBOUND = ("trojan", "vless", "http", "socks")
OUTBOUND = ("trojan", "trojan-chrome", "vless", "vless-chrome", "http", "socks")


def client_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context


def greet(kind, near, port):
    """让入站连接目标端口。"""
    address = socket.inet_aton(LOOPBACK)
    if kind == "http":
        near.send(f"CONNECT {LOOPBACK}:{port} HTTP/1.1\r\nHost: {LOOPBACK}:{port}\r\n\r\n".encode())
        near.receive(b"\r\n\r\n")
        near.send(b"hello")
    elif kind == "socks":
        near.send(b"\x05\x01\0")
        near.receive(b"\x05\0")
        near.send(b"\x05\x01\0\x01" + address + struct.pack(">H", port))
        near.receive(b"\x05\0\0")
        near.send(b"hello")
    else:
        near.send(request_header(kind, port) + b"hello")


def connect_inbound(port):
    # 多个入站同时连着不同目标。先绑定端口，避免内核为测试客户端复用
    # 直连出站仍在使用的源地址，误触发代理自身的回环检测。
    return socket.create_connection((LOOPBACK, port), 10, source_address=(LOOPBACK, 0))


def inbound(kind, port):
    with socket.create_server((LOOPBACK, 0)) as target:
        target.settimeout(10)
        near = Secure(connect_inbound(port), client_context())
        greet(kind, near, target.getsockname()[1])
        far, _ = target.accept()
        far.settimeout(10)
    receive_until(far, b"hello")
    far.sendall(b"world")
    near.receive(b"world")
    return near, Watched(far)


def rejected(kind, port):
    """认证失败，或目标端口拒绝连接。"""
    near = Secure(connect_inbound(port), client_context())
    if kind == "bad-trojan":
        near.send(bytes(56) + request_header("trojan", 9)[56:])
    elif kind == "bad-vless":
        near.send(b"\0" + bytes(16) + request_header("vless", 9)[17:])
    elif kind == "bad-http":
        near.send(b"\0\0\0\0\r\n\r\n")
    elif kind == "bad-socks":
        near.send(b"\x05\x01\x7f")
    else:
        with socket.create_server((LOOPBACK, 0)) as closed:
            refused = closed.getsockname()[1]
        kind = kind.removeprefix("refused-")
        if kind == "socks":
            near.send(b"\x05\x01\0")
            near.receive(b"\x05\0")
            near.send(b"\x05\x01\0\x01" + socket.inet_aton(LOOPBACK) + struct.pack(">H", refused))
        elif kind == "http":
            near.send(f"CONNECT {LOOPBACK}:{refused} HTTP/1.1\r\nHost: {LOOPBACK}\r\n\r\n".encode())
        else:
            near.send(request_header(kind, refused) + b"hello")
    # 固定版对被拒绝的连接会重试拨号。
    near.collect(8)
    near.stream.close()
    return near.events


def outbound(kind, server, context, port):
    far = socket.create_connection((LOOPBACK, port), 10)
    far.sendall(b"\x05\x01\0")
    far.recv(2)
    far.sendall(b"\x05\x01\0\x01" + socket.inet_aton("192.0.2.1") + struct.pack(">H", 80))
    far.recv(10)
    far.sendall(b"hello")
    near = Secure(server.accept()[0], context, True)
    if kind == "http":
        near.receive(b"\r\n\r\n")
        near.send(b"HTTP/1.1 200 OK\r\n\r\n")
    elif kind == "socks":
        near.receive(b"\x05")
        near.send(b"\x05\0")
        near.receive(b"\x05\x01\0")
        near.send(b"\x05\0\0\x01" + bytes(6))
    near.receive(b"hello")
    near.send((b"\0\0" if kind.startswith("vless") else b"") + b"world")
    receive_until(far, b"world")
    return near, Watched(far)


def first_flight(context, server, hello=b""):
    """本机 TLS 实现写出的第一条握手记录。"""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server, None if server else "tls.test")
    incoming.write(hello)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = outgoing.read()
    return data[:5 + int.from_bytes(data[3:5], "big")]


def answers(stream, data, ending):
    """发送 `data`，返回对方写出的记录和是否断开。加密的记录只列长度，应答客户端的整段首飞略去长度。"""
    stream.sendall(data)
    if ending:
        stream.shutdown(socket.SHUT_WR)
    side = Watched(stream)
    side.collect(1)
    stream.close()
    records, data = [], side.data
    while data:
        length = int.from_bytes(data[3:5], "big")
        payload = data[5:5 + length]
        records.append(data[:3].hex() + (" " + payload.hex() if length < 8 else f" {length}" if length < 64 else ""))
        data = data[5 + length:]
    return {"records": records, "end": side.end}


def probe_outbound(server, context, port, opening, following):
    with socket.create_connection((LOOPBACK, port), 10) as far:
        far.sendall(b"\x05\x01\0")
        far.recv(2)
        far.sendall(b"\x05\x01\0\x01" + socket.inet_aton("192.0.2.1") + struct.pack(">H", 80))
        far.recv(10)
        far.sendall(b"hello")
        near, _ = server.accept()
        near.settimeout(10)
        hello = b""
        while len(hello) < 5 or len(hello) < 5 + int.from_bytes(hello[3:5], "big"):
            hello += near.recv(65536)
        data = OPENINGS[opening] if following is None else first_flight(context, True, hello) + FOLLOWING[following]
        return answers(near, data, "end" in (opening, following))


def observe(near, far, ending, api):
    ENDINGS[ending](near, far, api)
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda side: isinstance(side, Watched) and side.end == "gone" or side.collect(), (near, far)))
    result = {"tls": near.events, "far": far.end}
    near.stream.close()
    far.stream.close()
    return result


def exercise(binary):
    from http_origin_idle_cases import warm
    from reload_cases import available_ports
    from run import running_process
    from tls_fixtures import certificate_authority, issue_certificate
    from websocket_upgrade_cases import wait_for_port

    results = {}
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "tls.test", "subjectAltName=DNS:tls.test\n",
        )
        files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
    ports = dict(zip(INBOUND, available_ports(len(INBOUND))))
    entries = dict(zip(OUTBOUND, available_ports(len(OUTBOUND))))
    mixed, api = available_ports(2)
    users = {
        "trojan": [{"username": "u", "password": PASSWORD}], "vless": [{"username": "u", "uuid": UUID}],
        "http": [], "socks": [],
    }
    servers = {name: socket.create_server((LOOPBACK, 0)) for name in OUTBOUND}
    for server in servers.values():
        server.settimeout(10)
    options = {
        "trojan": {"type": "trojan", "password": PASSWORD, "sni": "tls.test"},
        "vless": {"type": "vless", "uuid": UUID, "tls": True, "servername": "tls.test"},
        "http": {"type": "http", "tls": True, "sni": "tls.test"},
        "socks": {"type": "socks5", "tls": True},
    }
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{api}", "log-level": "warning",
        "listeners": [
            {"name": name, "type": name, "listen": LOOPBACK, "port": port, "proxy": "DIRECT", "users": users[name],
             "certificate": "server.pem", "private-key": "server-key.pem"} for name, port in ports.items()
        ] + [
            {"name": f"to-{name}", "type": "mixed", "listen": LOOPBACK, "port": port, "proxy": name}
            for name, port in entries.items()
        ],
        "proxies": [
            {"name": name, "server": LOOPBACK, "port": server.getsockname()[1], "skip-cert-verify": True,
             **options[name.removesuffix("-chrome")]}
            | ({"client-fingerprint": "chrome"} if name.endswith("-chrome") else {})
            for name, server in servers.items()
        ],
        "rules": ["MATCH,DIRECT"],
    }
    with running_process(binary, json.dumps(config), mixed, files), ThreadPoolExecutor(8) as pool:
        for port in (*ports.values(), *entries.values(), api):
            wait_for_port(port)
        warm(mixed)
        for ending in ENDINGS:
            pairs = {f"inbound-{name}": inbound(name, port) for name, port in ports.items()}
            pairs |= {
                f"outbound-{name}": outbound(name, servers[name], context, port) for name, port in entries.items()
            }
            pending = {name: pool.submit(observe, *pair, ending, api) for name, pair in pairs.items()}
            results |= {f"{name}-{ending}": result.result() for name, result in pending.items()}
        pending = {
            f"{prefix}-{name}": pool.submit(rejected, f"{prefix}-{name}", ports[name])
            for prefix in ("bad", "refused") for name in INBOUND
        }
        results |= {name: result.result() for name, result in pending.items()}
        plans = {f"opening-{name}": (name, None) for name in OPENINGS}
        plans |= {f"following-{name}": (None, name) for name in FOLLOWING}
        hello = first_flight(client_context(), False)
        pending = {}
        for name, (opening, following) in plans.items():
            data = OPENINGS[opening] if following is None else hello + FOLLOWING[following]
            stream = connect_inbound(ports["trojan"])
            pending[f"inbound-{name}"] = pool.submit(answers, stream, data, "end" in (opening, following))
        results |= {name: result.result() for name, result in pending.items()}
        for node in ("vless", "vless-chrome"):
            for name, plan in plans.items():
                results[f"outbound-{node}-{name}"] = probe_outbound(servers[node], context, entries[node], *plan)
                # 拨号失败后固定版会重试，丢掉这些连接。
                servers[node].settimeout(0.2)
                try:
                    while True:
                        servers[node].accept()[0].close()
                except TimeoutError:
                    servers[node].settimeout(10)
    for server in servers.values():
        server.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite tls_close_expected.json.")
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
        actual = exercise(args.candidate.resolve())
        failures = sorted(key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key))
        for key in failures:
            print(f"{key}: expected {json.dumps(expected.get(key), ensure_ascii=False)}")
            print(f"{' ' * len(key)}  got {json.dumps(actual.get(key), ensure_ascii=False)}")
        if failures:
            raise SystemExit(f"tls-close: {len(failures)} of {len(expected)} cases failed")
        print(f"tls-close: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
