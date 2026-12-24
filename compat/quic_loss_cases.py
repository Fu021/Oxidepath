"""QUIC 协议在丢包和乱序线路上的大流量传输。

中继给两个方向各加固定时延，并按用例丢弃或打乱数据报。每个用例的两端使用同一个程序，因此同时覆盖
拥塞控制、丢包恢复和接收端的乱序重组：

- `gaps` 用 Brutal 固定速率发送，开头的数据报隔一个丢一个，接收端在重传到达前累积两千个左右的缺口。
- `jitter` 使用 BBR，数据报随机丢弃千分之五，并在 4 毫秒内乱序。
- `window` 只有 300 毫秒往返时延。流接收窗口从 1.5 MiB 起步，要自动增长才能在一个往返内送出 3 MiB。

只记录结论：数据是否完整、发出的数据是否少于正文的 2.4 倍，以及 `window` 中一个往返内的发送量是否超过 3 MiB。
用时随机器变化，不作比较。
"""

import argparse
from collections import deque
from contextlib import contextmanager
import hashlib
from heapq import heappop, heappush
import json
from pathlib import Path
import random
from select import select
import socket
import sys
import tempfile
from threading import Event, Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

LOOPBACK = "127.0.0.1"
NAME = "loss.test"
UUID = "5c5d62c4-7f4b-4b62-9a50-2b1f8a0a7c11"
PASSWORD = "quic-loss-loopback-secret"
CHUNK = hashlib.shake_256(b"oxidepath quic loss").digest(1 << 16)
DEADLINE = 60
FULL_DATAGRAM = 1000


class Line:
    """单线程转发，`shape` 只作用于携带正文的方向。"""

    def __init__(self, upstream, shape, upload):
        self.upstream, self.shape, self.upload = (LOOPBACK, upstream), shape, upload
        self.incoming, self.outgoing = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
        for item in (self.incoming, self.outgoing):
            item.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
            item.bind((LOOPBACK, 0))
            item.setblocking(False)
        self.port = self.incoming.getsockname()[1]
        self.random = random.Random(7)
        self.large = self.bytes = 0
        self.flight, self.burst = deque(), [0, 0]
        self.armed = False
        self.stopped = Event()
        self.worker = Thread(target=self.run, daemon=True)
        self.worker.start()

    def arm(self):
        """连接建立后才开始整形，握手不受影响。"""
        self.large = self.bytes = 0
        self.armed = True

    def due(self, now, size, shaped):
        """返回送达时刻，丢弃时返回 `None`。"""
        delay = self.shape["delay"]
        if not shaped or not self.armed or size < FULL_DATAGRAM:
            return now + delay
        self.large += 1
        self.bytes += size
        self.flight.append((now, size))
        self.burst[0] += size
        while self.flight[0][0] < now - 2 * delay:
            self.burst[0] -= self.flight.popleft()[1]
        self.burst[1] = max(self.burst)
        if self.large <= self.shape.get("alternate", 0) and self.large % 2:
            return None
        if self.random.random() < self.shape.get("loss", 0):
            return None
        return now + delay + self.random.random() * self.shape.get("jitter", 0)

    def run(self):
        peer, pending, order = None, [], 0
        while not self.stopped.is_set():
            wait = max(0, pending[0][0] - time.monotonic()) if pending else 0.05
            readable, _, _ = select([self.incoming, self.outgoing], [], [], min(wait, 0.05))
            for source in readable:
                from_client = source is self.incoming
                for _ in range(64):
                    try:
                        packet, sender = source.recvfrom(65535)
                    except (BlockingIOError, ConnectionError):
                        break
                    if from_client:
                        peer = sender
                    due = self.due(time.monotonic(), len(packet), from_client == self.upload)
                    if due is not None and peer is not None:
                        order += 1
                        heappush(pending, (due, order, from_client, packet))
            now = time.monotonic()
            while pending and pending[0][0] <= now:
                _, _, to_server, packet = heappop(pending)
                try:
                    if to_server:
                        self.outgoing.sendto(packet, self.upstream)
                    else:
                        self.incoming.sendto(packet, peer)
                except (BlockingIOError, ConnectionError):
                    pass

    def close(self):
        self.stopped.set()
        self.worker.join()
        self.incoming.close()
        self.outgoing.close()


def digest(size):
    result = hashlib.sha256()
    for start in range(0, size, len(CHUNK)):
        result.update(CHUNK[:size - start])
    return result.digest()


def receive(stream, size):
    result, left = hashlib.sha256(), size
    while left:
        data = stream.recv(min(left, 1 << 16))
        if not data:
            return None
        result.update(data)
        left -= len(data)
    return result.digest()


def send(stream, size):
    for start in range(0, size, len(CHUNK)):
        stream.sendall(CHUNK[:size - start])


@contextmanager
def origin():
    """收到 `D` 后发送正文，收到 `U` 后接收正文并回报摘要。后面 8 字节是长度。"""
    server = socket.create_server((LOOPBACK, 0))

    def serve(client):
        with client:
            client.settimeout(DEADLINE)
            try:
                while order := client.recv(9, socket.MSG_WAITALL):
                    size = int.from_bytes(order[1:], "big")
                    if order[:1] == b"D":
                        send(client, size)
                    else:
                        client.sendall(receive(client, size) or b"\0" * 32)
            except OSError:
                pass

    def accept():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            Thread(target=serve, args=(client,), daemon=True).start()

    Thread(target=accept, daemon=True).start()
    try:
        yield server.getsockname()[1]
    finally:
        server.close()


def tunnel(proxy, port):
    """拨通隧道并走一个往返。端口就绪早于规则生效，期间的连接会被断开，因此重试。"""
    deadline = time.monotonic() + DEADLINE
    while True:
        client = socket.create_connection((LOOPBACK, proxy), DEADLINE)
        try:
            client.settimeout(5)
            client.sendall(f"CONNECT {LOOPBACK}:{port} HTTP/1.1\r\nHost: {LOOPBACK}:{port}\r\n\r\n".encode())
            head = b""
            while not head.endswith(b"\r\n\r\n"):
                data = client.recv(1)
                if not data:
                    raise ConnectionError("proxy closed the tunnel")
                head += data
            client.sendall(b"D" + (16).to_bytes(8, "big"))
            if receive(client, 16) == digest(16):
                client.settimeout(DEADLINE)
                return client
        except OSError:
            pass
        client.close()
        if time.monotonic() > deadline:
            raise TimeoutError("the tunnel never opened")
        time.sleep(0.05)


def transfer(proxy, port, line, size, upload):
    with tunnel(proxy, port) as client:
        line.arm()
        try:
            if upload:
                client.sendall(b"U" + size.to_bytes(8, "big"))
                send(client, size)
                complete = client.recv(32, socket.MSG_WAITALL) == digest(size)
            else:
                client.sendall(b"D" + size.to_bytes(8, "big"))
                complete = receive(client, size) == digest(size)
        except OSError:
            complete = False
        result = {"complete": complete, "within-budget": line.bytes < 2.4 * size}
        if line.shape.get("window"):
            result["window-grew"] = line.burst[1] > 3 * MEGABYTE
        return result


def nodes(certificate, key):
    tls_in = {"certificate": certificate, "private-key": key}
    tls_out = {"skip-cert-verify": True, "sni": NAME}
    hysteria = {"type": "hysteria2", "users": {"u": PASSWORD}, **tls_in}
    rate = {"up": "200 Mbps", "down": "200 Mbps"}
    return {
        "hysteria2": (hysteria, {"type": "hysteria2", "password": PASSWORD, **tls_out}),
        "hysteria2-brutal": (hysteria | rate, {"type": "hysteria2", "password": PASSWORD, **tls_out, **rate}),
        "tuic": (
            {"type": "tuic", "users": {UUID: PASSWORD}, "congestion-controller": "bbr", "alpn": ["h3"], **tls_in},
            {"type": "tuic", "uuid": UUID, "password": PASSWORD, "congestion-controller": "bbr", "alpn": ["h3"], **tls_out},
        ),
        "shadowquic": (
            {"type": "shadowquic", "users": [{"username": "u", "password": PASSWORD}],
             "jls-upstream": {"addr": f"{LOOPBACK}:9", "sni": NAME}, "congestion-controller": "bbr"},
            {"type": "shadowquic", "username": "u", "password": PASSWORD, "sni": NAME, "congestion-controller": "bbr"},
        ),
    }


MEGABYTE = 1 << 20
GAPS = ({"delay": 0.1, "alternate": 4000}, 8 * MEGABYTE)
JITTER = ({"delay": 0.035, "jitter": 0.004, "loss": 0.005}, 8 * MEGABYTE)
WINDOW = ({"delay": 0.15, "window": True}, 40 * MEGABYTE)
CASES = {
    "gaps": (("hysteria2-brutal",), GAPS),
    "jitter": (("hysteria2", "tuic", "shadowquic"), JITTER),
    "window": (("tuic", "shadowquic"), WINDOW),
}


def observe(binary, only=None, timing=False):
    from reload_cases import available_ports
    from run import running_service
    from tls_fixtures import certificate_authority, issue_certificate

    results = {}
    with tempfile.TemporaryDirectory() as temporary, origin() as port:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "quic-loss",
            f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n",
        )
        protocols = nodes(certificate.read_text(), key.read_text())
        for case, (names, (shape, size)) in CASES.items():
            for name in names:
                inbound, outbound = protocols[name]
                for upload in (False, True):
                    label = f"{case}-{name}-{'upload' if upload else 'download'}"
                    if only and not any(part in label for part in only):
                        continue
                    listen, mixed, proxy = available_ports(3, udp=True)
                    server = {
                        "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
                        "listeners": [{"name": "in", "listen": LOOPBACK, "port": listen, **inbound}],
                    }
                    line = Line(listen, shape, upload)
                    client = {
                        "mixed-port": proxy, "rules": ["MATCH,out"],
                        "proxies": [{"name": "out", "server": LOOPBACK, "port": line.port, **outbound}],
                    }
                    with (
                        running_service(binary, json.dumps(server), mixed),
                        running_service(binary, json.dumps(client), proxy),
                    ):
                        started = time.monotonic()
                        results[label] = transfer(proxy, port, line, size, upload)
                        if timing:
                            print(label, results[label], f"{time.monotonic() - started:.1f}s",
                                  f"{line.bytes / size:.2f}x", f"{line.burst[1] / MEGABYTE:.1f} MiB/rtt", file=sys.stderr)
                    line.close()
    return results


def main():
    import run

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--timing", action="store_true", help="向标准错误输出用时和发送量")
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        reference = run.install_reference(args.reference_archive, Path(directory))
        expected = observe(reference, args.only, args.timing)
        run.compare(expected, observe(reference, args.only), "reference repeat")
        if args.observe:
            print(json.dumps(expected, indent=1))
        if args.candidate:
            run.compare(expected, observe(args.candidate.resolve(), args.only, args.timing), "candidate")
            print(f"Candidate matches reference on {len(expected)} lossy QUIC transfers.")


if __name__ == "__main__":
    main()
