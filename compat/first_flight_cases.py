"""出站首段数据与请求头的合并。

固定版的 VLESS、sing-mux、启用早期数据的 WebSocket 等连接在建立后不立即发请求头。隧道拨通时
把已从客户端收到的数据与请求头一次写出，没有数据才单独发请求头。首包的条数和长度在线路上可见，
因此逐个协议记录客户端到服务端方向的分段并直接比较：

- `together` 的数据与 CONNECT 一起到达；`during-dial` 的数据在应答之后、拨号完成之前到达；
  `silent` 在拨通后仍没有数据。
- 明文传输记录每次到达的长度，TLS 传输记录握手后每条应用数据记录的长度，只取首段数据及之前的部分。
- 长度含随机填充的协议只比较条数。
- UDP 关联和延迟测试不经过隧道，请求头随首个数据报或 HTTP 请求发出，以 VLESS 与 sing-mux 为例比较。
- 服务端始终使用固定版。
"""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import sys
import tempfile
from threading import Lock, Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

LOOPBACK = "127.0.0.1"
DEADLINE = 10
UUID = "5c5d62c4-7f4b-4b62-9a50-2b1f8a0a7c11"
PASSWORD = "first-flight-loopback-secret"
PAYLOAD = bytes(range(32, 127))
# 服务端的首个应答推迟这么久，拨号因此长于客户端发出数据所需的时间。
LATENCY = 0.15
# 同一次写出可能分几次到达，间隔短于此值的算作一段。
QUIET = 0.004
FULL_RECORD = 1203


class Wire:
    """转发到上游，记录客户端方向每段数据的到达时间与内容。"""

    def __init__(self, upstream):
        self.upstream = upstream
        self.socket = socket.create_server((LOOPBACK, 0))
        self.port = self.socket.getsockname()[1]
        self.lock = Lock()
        self.connections = []
        Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.socket.accept()
            except OSError:
                return
            Thread(target=self.serve, args=(client,), daemon=True).start()

    def serve(self, client):
        record = []
        with self.lock:
            self.connections.append(record)
        try:
            with client, socket.create_connection((LOOPBACK, self.upstream), DEADLINE) as server:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                server.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                Thread(target=self.answer, args=(server, client), daemon=True).start()
                while data := client.recv(65536):
                    with self.lock:
                        record.append((time.monotonic(), data))
                    server.sendall(data)
        except OSError:
            pass

    def answer(self, server, client):
        first = True
        try:
            while data := server.recv(65536):
                if first:
                    time.sleep(LATENCY)
                    first = False
                client.sendall(data)
            client.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def reset(self):
        with self.lock:
            self.connections.clear()

    def segments(self):
        """首个连接的分段，相邻到达的合为一段。"""
        with self.lock:
            record = list(self.connections[0]) if self.connections else []
        result = []
        for moment, data in record:
            if result and moment - result[-1][0] < QUIET:
                result[-1] = (moment, result[-1][1] + data)
            else:
                result.append((moment, data))
        return [data for _, data in result]

    def close(self):
        self.socket.close()


def tls_records(data):
    """客户端方向的应用数据记录长度，不含握手结束消息。"""
    lengths, finished = [], False
    while len(data) >= 5:
        size = int.from_bytes(data[3:5], "big")
        if data[0] == 0x17:
            if finished:
                lengths.append(size)
            finished = True
        data = data[5 + size:]
    return lengths


def nodes(certificate, key):
    """名称对应入站、出站字段和观测方式：`length` 比较长度，`count` 只比较条数。"""
    from vless_encryption_cases import X25519_PRIV_1, X25519_PUB_1

    tls_in = {"certificate": certificate, "private-key": key}
    web_tls = {"tls": True, "skip-cert-verify": True, "servername": "lab.test"}
    tls_out = {"skip-cert-verify": True, "sni": "lab.test"}
    ids = {"username": "u", "uuid": UUID}
    vless_in, vless = {"type": "vless", "users": [ids]}, {"type": "vless", "uuid": UUID}
    vmess_in = {"type": "vmess", "users": [ids | {"alterId": 0}]}
    vmess = {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm"}
    trojan_in = {"type": "trojan", "users": [{"username": "u", "password": PASSWORD}], **tls_in}
    trojan = {"type": "trojan", "password": PASSWORD, **tls_out}
    ws = {"network": "ws", "ws-opts": {"path": "/ws"}}
    early = {"network": "ws", "ws-opts": {
        "path": "/ws", "max-early-data": 2048, "early-data-header-name": "Sec-WebSocket-Protocol",
    }}
    ss = {"cipher": "aes-128-gcm", "password": PASSWORD}
    encryption = "mlkem768x25519plus.native.{}.100-40-40.0-0-0.{}"
    mux = {"smux": {"enabled": True, "protocol": "smux"}}
    return {
        "vless-tls": (vless_in | tls_in, vless | web_tls, "length"),
        "vless-ws": (vless_in | tls_in | {"ws-path": "/ws"}, vless | web_tls | ws, "length"),
        "vless-ws-early": (vless_in | tls_in | {"ws-path": "/ws"}, vless | web_tls | early, "count"),
        "vless-grpc": (
            vless_in | tls_in | {"grpc-service-name": "g"},
            vless | web_tls | {"network": "grpc", "grpc-opts": {"grpc-service-name": "g"}}, "count",
        ),
        "vless-vision": (
            {"type": "vless", "users": [ids | {"flow": "xtls-rprx-vision"}], **tls_in},
            vless | web_tls | {"flow": "xtls-rprx-vision"}, "count",
        ),
        "vless-encryption": (
            vless_in | {"decryption": encryption.format("600s", X25519_PRIV_1)},
            vless | {"encryption": encryption.format("1rtt", X25519_PUB_1)}, "length",
        ),
        "vless-smux": (vless_in | tls_in, vless | web_tls | mux, "length"),
        "vmess-tls": (vmess_in | tls_in, vmess | web_tls, "count"),
        "vmess-ws": (vmess_in | tls_in | {"ws-path": "/ws"}, vmess | web_tls | ws, "count"),
        "vmess-ws-early": (vmess_in | tls_in | {"ws-path": "/ws"}, vmess | web_tls | early, "count"),
        "trojan": (trojan_in, trojan, "length"),
        "trojan-ws": (trojan_in | {"ws-path": "/ws"}, trojan | ws, "length"),
        "trojan-ws-early": (trojan_in | {"ws-path": "/ws"}, trojan | early, "count"),
        "trojan-h2mux": (trojan_in, trojan | {"smux": {"enabled": True, "protocol": "h2mux"}}, "count"),
        "trojan-smux": (trojan_in, trojan | mux, "length"),
        "anytls": (
            {"type": "anytls", "users": {"u": PASSWORD}, **tls_in},
            {"type": "anytls", "password": PASSWORD, **tls_out}, "count",
        ),
        "ss": ({"type": "shadowsocks", **ss}, {"type": "ss", **ss}, "length"),
    }


def probe(proxy, origin, mode, wire):
    target = f"{LOOPBACK}:{origin}"
    request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
    with socket.create_connection((LOOPBACK, proxy), DEADLINE) as client:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.sendall(request + (PAYLOAD if mode == "together" else b""))
        with client.makefile("rb") as stream:
            if stream.readline().split()[1:2] != [b"200"]:
                return "rejected", []
            while stream.readline() not in (b"\r\n", b""):
                pass
            if mode == "silent":
                time.sleep(4 * LATENCY)
            if mode != "together":
                client.sendall(PAYLOAD)
            completed = stream.read(len(PAYLOAD)) == PAYLOAD
            # 关闭连接的告警和复用确认不属于首段数据，先取记录再断开。
            return completed, wire.segments()


def datagram(proxy, origin, wire):
    """经 SOCKS5 关联发一个数据报。"""
    with socket.create_connection((LOOPBACK, proxy), DEADLINE) as control, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        control.sendall(b"\x05\x01\x00")
        control.recv(2)
        control.sendall(b"\x05\x03\x00\x01" + bytes(6))
        relay = int.from_bytes(control.recv(10)[8:], "big")
        client.settimeout(DEADLINE)
        client.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(LOOPBACK) + origin.to_bytes(2, "big") + PAYLOAD,
                      (LOOPBACK, relay))
        return client.recv(65536)[10:] == PAYLOAD, wire.segments()


def delay(controller, origin, wire):
    """测一次延迟，被测地址是明文 HTTP。"""
    from controller_cases import request

    # 端口会出现在 Host 里，路径补足总长度。
    path = "generate_204".ljust(18 - len(str(origin)), "0")
    answer = request(controller, f"/proxies/out/delay?timeout=5000&url=http://{LOOPBACK}:{origin}/{path}")
    return "delay" in answer["body"], wire.segments()


@contextmanager
def answering():
    """回显数据报，并对 HTTP 请求回 204。"""
    with socket.create_server((LOOPBACK, 0)) as http, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((LOOPBACK, 0))

        def answer():
            while True:
                client, _ = http.accept()
                with client:
                    client.recv(65536)
                    client.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")

        def echo():
            while True:
                data, peer = udp.recvfrom(65536)
                udp.sendto(data, peer)

        for serve in (answer, echo):
            Thread(target=quietly, args=(serve,), daemon=True).start()
        yield http.getsockname()[1], udp.getsockname()[1]


def quietly(serve):
    try:
        serve()
    except OSError:
        pass


def observe(client_binary, reference, only=None):
    from reload_cases import available_ports
    from run import running_service
    from shadowsocks_cases import stream_origin, wait_for_stream
    from tls_fixtures import certificate_authority, issue_certificate

    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready,
        answering() as (http, udp),
    ):
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "lab",
            "subjectAltName=DNS:lab.test\nextendedKeyUsage=serverAuth\n",
        )
        for name, (inbound, outbound, view) in nodes(certificate.read_text(), key.read_text()).items():
            if only and name not in only:
                continue
            upstream, server_port, proxy, controller = available_ports(4)
            wire = Wire(upstream)
            server = {
                "mixed-port": server_port, "rules": ["MATCH,DIRECT"],
                "listeners": [{"name": "in", "listen": LOOPBACK, "port": upstream, **inbound}],
            }
            modes = ("together", "during-dial", "silent")
            if name in ("vless-tls", "vless-smux"):
                modes += ("udp", "delay")
            for mode in modes:
                client = {
                    "mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,out"],
                    "proxies": [{"name": "out", "server": LOOPBACK, "port": wire.port, "udp": True, **outbound}],
                    "external-controller": f"{LOOPBACK}:{controller}",
                }
                with (
                    running_service(reference, json.dumps(server), server_port),
                    running_service(client_binary, json.dumps(client), proxy),
                ):
                    wait_for_stream(server_port, ready)
                    wait_for_stream(proxy, ready)
                    wire.reset()
                    if mode == "udp":
                        completed, segments = datagram(proxy, udp, wire)
                    elif mode == "delay":
                        completed, segments = delay(controller, http, wire)
                    else:
                        completed, segments = probe(proxy, origin, mode, wire)
                if inbound.get("certificate"):
                    lengths = tls_records(b"".join(segments))
                    if mode == "delay":
                        # 测完即断开，去掉关闭告警和复用的结束帧。
                        lengths = [length for length in lengths if length > 25]
                else:
                    lengths = [len(segment) for segment in segments]
                results[f"{name}-{mode}"] = [
                    completed,
                    # 随机填充可能让一次写出超过 Go 的初始记录上限而拆开，满长的记录不另计。
                    lengths if view == "length" else sum(length != FULL_RECORD for length in lengths),
                ]
            wire.close()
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
            print(f"Candidate matches reference on {len(expected)} first flights.")


if __name__ == "__main__":
    main()
