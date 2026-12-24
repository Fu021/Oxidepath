"""HTTP/2 与 HTTP/3 连接空闲后的关闭。

服务端：没有流的连接空闲 30 秒后，mihomo 发出 GOAWAY，再过 1 秒关闭。PING 不算活动，流未结束时不关闭。
用例以原始 HTTP/2 客户端连接各入站，记录 GOAWAY 的时刻、最后的流编号、错误码和随后关闭的间隔。

客户端：TrustTunnel 出站在最后一条流结束 30 秒后关闭连接，gRPC 出站一直保留，sing-mux 的 HTTP/2 会话
30 秒没有读到数据时发 PING，15 秒内没有应答就断开，DoH 同样每 30 秒发 PING。对端为应答 200 的 HTTP/2 服务，另记录关闭前有无多余的帧。
`--long` 只测空闲上限为 300 秒的 XHTTP 复用连接，不随默认用例运行。

HTTP/3：两端使用同一个程序，经 UDP 中继建立 TrustTunnel 隧道，空闲 40 秒后再建一条，统计客户端发起的连接数。

时间取整到秒。
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
from threading import Lock, Thread
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))

LOOPBACK = "127.0.0.1"
NAME = "lab.test"
UUID = "5c5d62c4-7f4b-4b62-9a50-2b1f8a0a7c11"
PASSWORD = "http2-idle-loopback-secret"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RESET, SETTINGS, PING, GOAWAY = 0, 1, 3, 4, 6, 7
END_STREAM, END_HEADERS, ACK = 1, 4, 1
LIMIT = 42


def frame(kind, flags=0, stream=0, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def header_block(*fields):
    return b"".join(
        b"\0" + bytes([len(name)]) + name.encode() + bytes([len(value)]) + value.encode() for name, value in fields
    )


class Frames:
    """逐帧读取，读到结尾时返回 None。"""

    def __init__(self, stream):
        self.stream = stream
        self.data = b""

    def next(self, deadline):
        while len(self.data) < 9 or len(self.data) < 9 + int.from_bytes(self.data[:3], "big"):
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            self.stream.settimeout(left)
            data = self.stream.recv(1 << 16)
            if not data:
                return None
            self.data += data
        size = 9 + int.from_bytes(self.data[:3], "big")
        head, self.data = self.data[:size], self.data[size:]
        return head[3], head[4], int.from_bytes(head[5:9], "big") & 0x7fffffff, head[9:]


def server_idle(connect, request, kind):
    """`kind`：untouched 不发请求，finished 在第 5 秒发一个会被拒绝的请求，ping 每 5 秒发 PING，held 保持一条流。"""
    with connect() as stream:
        start = time.monotonic()
        stream.sendall(PREFACE + frame(SETTINGS))
        if kind == "held":
            stream.sendall(request(True))
        frames, goaway, answered, events = Frames(stream), None, 0, [5]
        if kind == "ping":
            events = [5, 10, 15, 20, 25]
        elif kind != "finished":
            events = []
        while True:
            due = start + (events[0] if events else LIMIT)
            try:
                received = frames.next(due)
            except TimeoutError:
                if not events:
                    return {"open": True, "goaway": goaway}
                events.pop(0)
                stream.sendall(frame(PING, payload=b"idletest") if kind == "ping" else request(False))
                continue
            except OSError as error:
                return {"error": type(error).__name__, "goaway": goaway}
            now = time.monotonic() - start
            if received is None:
                return {
                    "closed-after": None if goaway is None else round(now - goaway[0]),
                    "goaway": goaway and [round(goaway[0]), *goaway[1:]], "pings": answered,
                }
            code, flags, _, payload = received
            if code == SETTINGS and not flags & ACK:
                stream.sendall(frame(SETTINGS, ACK))
            elif code == PING and flags & ACK:
                answered += 1
            elif code == GOAWAY:
                goaway = [now, int.from_bytes(payload[:4], "big"), int.from_bytes(payload[4:8], "big")]


def post(path):
    """不带有效正文的 gRPC 请求，路径不符时返回 404。"""
    def build(_):
        return frame(HEADERS, END_HEADERS | END_STREAM, 1, header_block(
            (":method", "POST"), (":scheme", "https"), (":path", path), (":authority", NAME),
            ("content-type", "application/grpc"), ("te", "trailers"),
        ))
    return build


def tunnel(held):
    """TrustTunnel 的 CONNECT，不带认证时返回 407。"""
    fields = [(":method", "CONNECT"), (":authority", "_udp2")]
    if held:
        login = base64.b64encode(f"u:{PASSWORD}".encode()).decode()
        fields.append(("proxy-authorization", f"Basic {login}"))
    return frame(HEADERS, END_HEADERS | (0 if held else END_STREAM), 1, header_block(*fields))


def sing_mux(port):
    """经明文 VLESS 建立 sing-mux 的 HTTP/2 会话。"""
    host = b"sp.mux.sing-box.arpa"
    stream = socket.create_connection((LOOPBACK, port), 10)
    target = (444).to_bytes(2, "big") + b"\x02" + bytes([len(host)]) + host
    stream.sendall(b"\0" + uuid.UUID(UUID).bytes + b"\0\x01" + target + b"\0\x02")
    return Skip(stream, 2)


class Skip:
    """丢弃开头若干字节的套接字。"""

    def __init__(self, stream, count):
        self.stream, self.count = stream, count

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stream.close()

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def recv(self, size):
        while self.count:
            data = self.stream.recv(self.count)
            if not data:
                return data
            self.count -= len(data)
        return self.stream.recv(size)


def servers(binary, certificate, key, origin):
    from reload_cases import available_ports
    from run import running_service
    from shadowsocks_cases import wait_for_stream

    tls = {"certificate": certificate, "private-key": key}
    ids, login = [{"username": "u", "uuid": UUID}], [{"username": "u", "password": PASSWORD}]
    vless = {"type": "vless", "users": ids, "allow-insecure": True}
    kinds = "untouched", "finished", "ping", "held"
    cases = {
        "vless-grpc": (vless | {"grpc-service-name": "svc"}, post("/missing"), kinds[:3]),
        "vless-xhttp": (vless | {"xhttp-config": {"path": "/x"}}, post("/missing"), kinds[:3]),
        "vmess-grpc": ({"type": "vmess", "users": [ids[0] | {"alterId": 0}], "grpc-service-name": "svc"},
                       post("/missing"), kinds[:2]),
        "trojan-grpc": ({"type": "trojan", "users": login, "grpc-service-name": "svc", **tls},
                        post("/missing"), kinds[:2]),
        "trusttunnel": ({"type": "trusttunnel", "users": login, **tls}, tunnel, kinds),
        "sing-mux": (vless | {"mux-option": {"padding": False}}, post("/missing"), kinds[:1]),
    }
    mixed, *ports = available_ports(len(cases) + 1)
    config = {
        "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
        "listeners": [
            {"name": name, "listen": LOOPBACK, "port": port, **listener}
            for port, (name, (listener, _, _)) in zip(ports, cases.items())
        ],
    }
    context = ssl._create_unverified_context()
    context.set_alpn_protocols(["h2"])

    def connect(name, port):
        if name == "sing-mux":
            return sing_mux(port)
        stream = socket.create_connection((LOOPBACK, port), 10)
        if name in ("trojan-grpc", "trusttunnel"):
            stream = context.wrap_socket(stream, server_hostname=NAME)
        return stream

    with running_service(binary, json.dumps(config), mixed), ThreadPoolExecutor(32) as workers:
        wait_for_stream(mixed, origin)
        pending = {
            f"server-{name}-{kind}": workers.submit(
                server_idle, lambda name=name, port=port: connect(name, port), request, kind,
            )
            for port, (name, (_, request, wanted)) in zip(ports, cases.items()) for kind in wanted
        }
        return {name: future.result() for name, future in pending.items()}


class Upstream:
    """对每个请求应答 200，请求结束时结束应答，记录流结束到客户端关闭连接的时间。`answer` 为应答的正文。"""

    def __init__(self, certificate, key, mux=False, answer=b""):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate, key)
        self.context.set_alpn_protocols(["h2"])
        self.socket = socket.create_server((LOOPBACK, 0))
        self.port = self.socket.getsockname()[1]
        self.mux, self.answer = mux, answer
        self.closed, self.pings = [], []
        self.connections = 0
        Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                stream, _ = self.socket.accept()
            except OSError:
                return
            Thread(target=self.serve, args=(stream,), daemon=True).start()

    def serve(self, stream):
        try:
            if not self.mux:
                stream = self.context.wrap_socket(stream, server_side=True, suppress_ragged_eofs=False)
        except OSError:
            return
        self.connections += 1
        with stream:
            preface = b""
            while not preface.endswith(PREFACE):
                data = stream.recv(1)
                if not data:
                    return
                preface += data
            if self.mux:
                stream.sendall(b"\0\0")
            stream.sendall(frame(SETTINGS))
            frames, finished, last, open_streams = Frames(stream), time.monotonic(), [], set()
            while True:
                try:
                    received = frames.next(time.monotonic() + 1000)
                except ssl.SSLEOFError:
                    received, clean = None, False
                except OSError as error:
                    received, clean = None, type(error).__name__
                else:
                    clean = True
                if received is None:
                    self.closed.append([round(time.monotonic() - finished), clean, last])
                    return
                kind, flags, number, payload = received
                if kind == SETTINGS and not flags & ACK:
                    stream.sendall(frame(SETTINGS, ACK))
                elif kind == PING and not flags & ACK:
                    # sing-mux 的 PING 不应答，观察客户端何时放弃。
                    self.pings.append(round(time.monotonic() - finished))
                    if not self.mux:
                        stream.sendall(frame(PING, ACK, payload=payload))
                elif kind == HEADERS:
                    open_streams.add(number)
                    stream.sendall(frame(HEADERS, END_HEADERS, number, b"\x88"))
                if number and flags & END_STREAM and kind in (DATA, HEADERS) or kind == RESET:
                    if number in open_streams and kind != RESET:
                        stream.sendall(frame(DATA, END_STREAM, number, self.answer))
                    open_streams.discard(number)
                    finished, last = time.monotonic(), []
                elif kind not in (SETTINGS, PING, 8):
                    last.append(kind)


def dns_answer(name):
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0\0\1\0\1"
    record = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton("192.0.2.1")
    return b"\0\0\x81\x80\0\1\0\1\0\0\0\0" + question + record


def clients(binary, certificate, key, ready, long):
    from dns_cases import dns_query
    from reload_cases import available_ports
    from run import running_service
    from shadowsocks_cases import wait_for_stream

    web = {"tls": True, "skip-cert-verify": True, "servername": NAME}
    vless = {"type": "vless", "uuid": UUID, **web}

    def xhttp(options):
        return vless | {
            "network": "xhttp", "alpn": ["h2"], "xhttp-opts": {"path": "/x", "mode": "stream-one", **options},
        }

    cases = {
        "trusttunnel": ({"type": "trusttunnel", "username": "u", "password": PASSWORD,
                         "skip-cert-verify": True, "sni": NAME}, 40),
        "vless-grpc": (vless | {"network": "grpc", "grpc-opts": {"grpc-service-name": "svc"}}, 40),
        "vless-xhttp": (xhttp({}), 1),
        "sing-mux": ({"type": "vless", "uuid": UUID, "smux": {
            "enabled": True, "protocol": "h2mux", "max-connections": 1,
        }}, 50),
    }
    if long:
        cases = {"vless-xhttp-reused": (xhttp({"reuse-settings": {"max-concurrency": "16-32"}}), 310)}
    resolvers = {} if long else {"doh-direct.test": "", "doh-proxied.test": "plain&"}
    mixed, dns, *ports = available_ports(len(cases) + 2)
    upstreams = {name: Upstream(certificate, key, name == "sing-mux") for name in cases}
    upstreams |= {name: Upstream(certificate, key, answer=dns_answer(name)) for name in resolvers}
    config = {
        "dns": {
            "enable": True, "ipv6": False, "listen": f"{LOOPBACK}:{dns}", "nameserver": [f"{LOOPBACK}:9"],
            "nameserver-policy": {
                name: f"https://{LOOPBACK}:{upstreams[name].port}/dns-query#{route}skip-cert-verify=true"
                for name, route in resolvers.items()
            },
        },
        "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
        "proxies": [
            {"name": name, "server": LOOPBACK, "port": upstreams[name].port, **outbound}
            for name, (outbound, _) in cases.items()
        ] + [{"name": "plain", "type": "direct"}],
        "listeners": [
            {"name": f"in-{name}", "type": "mixed", "listen": LOOPBACK, "port": port, "proxy": name}
            for port, name in zip(ports, cases)
        ],
    }

    def measure(name, port, wait):
        upstream = upstreams[name]
        for _ in range(2):
            with socket.create_connection((LOOPBACK, port), 10) as client:
                client.sendall(f"CONNECT {NAME}:80 HTTP/1.1\r\nHost: {NAME}:80\r\n\r\n".encode())
                client.recv(1024)
                client.sendall(b"data")
                time.sleep(0.5)
            time.sleep(0.5)
        time.sleep(wait)
        return {"connections": upstream.connections, "closed": list(upstream.closed), "pings": list(upstream.pings)}

    def resolve(name):
        assert dns_query(dns, f"{name}.", 1)["answers"][0][-1] == "192.0.2.1", f"{name} was not resolved"
        time.sleep(40)
        upstream = upstreams[name]
        return {"connections": upstream.connections, "closed": list(upstream.closed), "pings": list(upstream.pings)}

    with running_service(binary, json.dumps(config), mixed), ThreadPoolExecutor(8) as workers:
        wait_for_stream(mixed, ready)
        pending = {
            f"client-{name}": workers.submit(measure, name, port, wait)
            for port, (name, (_, wait)) in zip(ports, cases.items())
        } | {f"client-{name}": workers.submit(resolve, name) for name in resolvers}
        return {name: future.result() for name, future in pending.items()}


class Datagrams:
    """UDP 中继，统计客户端发起过的连接。"""

    def __init__(self, upstream):
        self.upstream = upstream
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((LOOPBACK, 0))
        self.port = self.socket.getsockname()[1]
        self.lock, self.links, self.started = Lock(), {}, []
        Thread(target=self.forward, daemon=True).start()

    def forward(self):
        while True:
            try:
                data, client = self.socket.recvfrom(1 << 16)
            except OSError:
                return
            link = self.links.get(client)
            if link is None:
                link = self.links[client] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                link.connect((LOOPBACK, self.upstream))
                self.started.append(time.monotonic())
                Thread(target=self.back, args=(link, client), daemon=True).start()
            link.send(data)

    def back(self, link, client):
        while True:
            try:
                self.socket.sendto(link.recv(1 << 16), client)
            except OSError:
                return


def http3(binary, certificate, key, origin):
    from reload_cases import available_ports
    from run import running_service
    from shadowsocks_cases import stream_probe, wait_for_stream

    listen, mixed, proxy, entry = available_ports(4)
    relay = Datagrams(listen)
    server = {
        "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
        "listeners": [{
            "name": "in", "type": "trusttunnel", "listen": LOOPBACK, "port": listen, "network": ["udp"],
            "users": [{"username": "u", "password": PASSWORD}], "certificate": certificate, "private-key": key,
        }],
    }
    client = {
        "mixed-port": proxy, "rules": ["MATCH,DIRECT"],
        "proxies": [{
            "name": "out", "type": "trusttunnel", "server": LOOPBACK, "port": relay.port, "quic": True,
            "username": "u", "password": PASSWORD, "skip-cert-verify": True, "sni": NAME,
        }],
        "listeners": [{"name": "entry", "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": "out"}],
    }
    counts = []
    with (
        running_service(binary, json.dumps(server), mixed),
        running_service(binary, json.dumps(client), proxy),
    ):
        wait_for_stream(mixed, origin)
        wait_for_stream(proxy, origin)
        for wait in (0, 1, 40):
            time.sleep(wait)
            assert stream_probe(entry, LOOPBACK, origin, b"idle")
            counts.append(len(relay.started))
    relay.socket.close()
    return {"http3-trusttunnel": counts}


def observe(binary, only=None, long=False):
    from shadowsocks_cases import stream_origin
    from tls_fixtures import certificate_authority, issue_certificate

    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "http2-idle",
            f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n",
        )
        texts = certificate.read_text(), key.read_text()
        parts = {
            "server": lambda: servers(binary, *texts, origin),
            "client": lambda: clients(binary, certificate, key, origin, long),
            "http3": lambda: http3(binary, *texts, origin),
        }
        if long:
            parts = {"client": parts["client"]}
        with ThreadPoolExecutor(3) as workers:
            pending = [workers.submit(part) for name, part in parts.items() if not only or name in only]
            results = {}
            for future in pending:
                results |= future.result()
    return results


def main():
    import run

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--long", action="store_true", help="只测空闲上限为 300 秒的出站")
    parser.add_argument("--only", nargs="*", choices=("server", "client", "http3"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        reference = run.install_reference(args.reference_archive, Path(directory))
        with ThreadPoolExecutor(1) as worker:
            repeat = worker.submit(observe, reference, args.only, args.long)
            expected = observe(reference, args.only, args.long)
            if args.observe:
                print(json.dumps(expected, indent=1))
            run.compare(expected, repeat.result(), "reference repeat")
        if args.candidate:
            run.compare(expected, observe(args.candidate.resolve(), args.only, args.long), "candidate")
            print(f"Candidate matches reference on {len(expected)} idle connections.")


if __name__ == "__main__":
    main()
