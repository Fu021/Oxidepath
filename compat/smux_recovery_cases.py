"""只用回环检查 h2mux 外层连接静默断流时的恢复、活动流和请求次数。"""

import argparse
from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
import select
import socket
import socketserver
import tempfile
from threading import Event
import time

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import PASSWORD, stream_origin, stream_probe, wait_for_stream


# 给 5 秒的无应答期限留余量，远低于原有的 30 秒保活间隔。只判断恢复后走哪条连接。
WAIT = 8


class Outer(socketserver.BaseRequestHandler):
    """暂停首条连接的转发，不发 FIN/RST，也不损坏恢复后需要继续使用的字节流。"""

    def handle(self):
        tap = self.server
        first = tap.requests.empty()
        tap.requests.put(self.client_address)
        try:
            with socket.create_connection((LOOPBACK, tap.upstream), TIMEOUT) as relay:
                while ready := select.select([self.request, relay], [], [], 30)[0]:
                    for source in ready:
                        data = source.recv(65536)
                        if not data:
                            return
                        if first and tap.pause.is_set():
                            tap.paused.set()
                            if not tap.resume.wait(25):
                                return
                        (relay if source is self.request else self.request).sendall(data)
        except (ConnectionError, TimeoutError):
            pass


class Echo(socketserver.BaseRequestHandler):
    """每个字节代表一条不同的应用请求，逐一计数以检查重放。"""

    def handle(self):
        self.request.settimeout(30)
        try:
            while tag := self.request.recv(1):
                self.server.requests.put(tag.decode())
                if tag == b"h":
                    self.server.waiting.set()
                    if not self.server.release.wait(25):
                        return
                self.request.sendall(tag)
        except (ConnectionError, TimeoutError):
            pass


@contextmanager
def send(proxy, port, tag):
    endpoint = f"{LOOPBACK}:{port}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode() + tag)
        yield client, stream


def reply(stream, tag):
    assert stream.readline().split()[1:2] == [b"200"]
    while stream.readline() not in (b"", b"\r\n"):
        pass
    assert stream.read(1) == tag


def inspect(binary, directory):
    from run import running_service

    with stream_origin() as ready, forward_relay(Outer) as tap, forward_relay(Echo) as origin:
        port = origin.server_address[1]
        origin.waiting, origin.release = Event(), Event()
        tap.pause, tap.paused, tap.resume = Event(), Event(), Event()
        tap.upstream, mixed, proxy = available_ports(3, udp=True)
        base = {"cipher": "aes-128-gcm", "password": PASSWORD}
        listener = base | {"name": "Server", "type": "shadowsocks", "listen": LOOPBACK, "port": tap.upstream,
                           "mux-option": {"padding": False}}
        server = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
        node = base | {"name": "Relay", "type": "ss", "server": LOOPBACK, "port": tap.server_address[1],
                       "smux": {"enabled": True, "protocol": "h2mux", "max-connections": 1}}
        client = {"mixed-port": proxy, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
        with (
            tempfile.TemporaryDirectory(dir=directory) as upstream,
            tempfile.TemporaryDirectory(dir=directory) as downstream,
            running_service(binary, json.dumps(server), mixed, directory=Path(upstream)),
            running_service(binary, json.dumps(client), proxy, directory=Path(downstream)),
        ):
            wait_for_stream(mixed, ready)
            wait_for_stream(proxy, ready)
            with send(proxy, port, b"a") as (held, stream):
                reply(stream, b"a")
                # 固定版首次收到数据时才刷出 HTTP/2 应答头，握手只等待 5 秒。
                # 先完成握手，再让目标暂时不回 h，旧流仍有应答，不能淘汰这条连接。
                with send(proxy, port, b"b") as (second, slow):
                    reply(slow, b"b")
                    second.sendall(b"h")
                    try:
                        assert origin.waiting.wait(TIMEOUT)
                        held.sendall(b"c")
                        assert stream.read(1) == b"c"
                        time.sleep(WAIT)
                        assert stream_probe(proxy, LOOPBACK, port, b"d")
                        assert tap.requests.qsize() == 1
                    finally:
                        origin.release.set()
                    assert slow.read(1) == b"h"
                # 等前面已经结束的流处理完，确保下一次暂停时旧流还能双向通信。
                held.sendall(b"i")
                assert stream.read(1) == b"i"
                tap.pause.set()
                with send(proxy, port, b"e") as (_, stalled):
                    try:
                        assert tap.paused.wait(TIMEOUT)
                        held.sendall(b"j")
                        time.sleep(WAIT)
                        try:
                            recovered = stream_probe(proxy, LOOPBACK, port, b"f", timeout=3)
                        except (ConnectionError, TimeoutError):
                            recovered = False
                        count = tap.requests.qsize()
                        # 暂停期间旧请求不应在新连接重发。
                        with origin.requests.mutex:
                            assert all(tag not in origin.requests.queue for tag in "ej")
                    finally:
                        tap.resume.set()
                    if recovered:
                        reply(stalled, b"e")
                    assert stream.read(1) == b"j"
                held.sendall(b"g")
                assert stream.read(1) == b"g"
        with origin.requests.mutex:
            counts = Counter(origin.requests.queue)
        # 固定版 e 的握手和 f 的客户端已超时，请求可能被取消。恢复时所有请求必须各收到一次。
        for tag in "ef":
            assert counts[tag] in ({1} if recovered else {0, 1}), counts
            del counts[tag]
        assert counts == Counter("abcdghij"), counts
        return {"recovered": recovered, "connections": count}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not (args.candidate or args.reference_archive):
        parser.error("请提供 --candidate 或 --reference-archive")
    temporary = Path(__file__).resolve().parents[1] / "tmp"
    temporary.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=temporary) as directory:
        binaries = []
        if args.reference_archive:
            from run import install_reference
            binaries.append((True, install_reference(args.reference_archive, Path(directory))))
        if args.candidate:
            binaries.append((False, args.candidate.resolve(strict=True)))
        failed = False
        for reference, binary in binaries:
            result = inspect(binary, directory)
            print(binary.name, json.dumps(result), flush=True)
            failed |= result != {"recovered": not reference, "connections": 1 if reference else 2}
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
