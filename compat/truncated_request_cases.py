"""HTTP 请求首部中途断开时的应答，与固定版对比。

WebSocket、XHTTP 与 TrustTunnel 入站由同一段代码读取 HTTP/1.1 首部。客户端在首部的不同位置结束发送，
作为连接上的第一个或第二个请求，记录收到的应答和连接是否随即关闭。TLS 监听器用 close_notify 结束，
没有加密的监听器用半关闭。全部结束后确认进程不再占用 CPU。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402
from http_inbound_cases import forward_relay  # noqa: E402
from reality_cases import Cover, configure_cover  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from silent_client_cases import TLS, request_listeners  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "truncated_request_expected.json"
LISTENERS = ("vmess-plain-ws", "vmess-ws", "trojan-ws", "vless-ws", "vless-xhttp", "trusttunnel")
REQUEST = b"GET /none HTTP/1.1\r\nHost: a\r\n\r\n"
CUTS = {
    "nothing": 0, "two-bytes": 2, "method": 4, "target": 9, "line": 18, "line-cr": 19, "line-end": 20,
    "field": 27, "field-cr": 28, "field-end": 29, "last-cr": 30,
}
DATE = re.compile(rb"Date: [^\r]+")
# 判断空转的观察时间和 CPU 占用上限。
SETTLE = 1
BUSY = 0.3


class Wire:
    """能单独结束发送方向的连接。"""

    def __init__(self, port, secure):
        self.socket = socket.create_connection((LOOPBACK, port), TIMEOUT)
        self.session = None
        if secure:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            self.session = context.wrap_bio(self.incoming, self.outgoing)
            while True:
                try:
                    self.session.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    self.flush()
                    self.incoming.write(self.socket.recv(65536))
            self.flush()

    def flush(self):
        if data := self.outgoing.read():
            self.socket.sendall(data)

    def send(self, data):
        if self.session is None:
            self.socket.sendall(data)
        else:
            self.session.write(data)
            self.flush()

    def finish(self):
        if self.session is None:
            self.socket.shutdown(socket.SHUT_WR)
        else:
            try:
                self.session.unwrap()
            except ssl.SSLWantReadError:
                pass
            self.flush()

    def receive(self):
        """返回一段数据，对端结束时返回空串。"""
        while self.session is not None:
            try:
                return self.session.read(65536)
            except ssl.SSLWantReadError:
                data = self.socket.recv(65536)
                if not data:
                    return b""
                self.incoming.write(data)
            except ssl.SSLZeroReturnError:
                return b""
        return self.socket.recv(65536)


def observe(port, secure, first, cut):
    wire = Wire(port, secure)
    with wire.socket:
        if first:
            wire.send(REQUEST)
            head = b""
            while not head.endswith(b"not found\n"):
                chunk = wire.receive()
                if not chunk:
                    return {"first": "closed"}
                head += chunk
        if cut:
            wire.send(REQUEST[:cut])
        wire.finish()
        answer = b""
        try:
            while chunk := wire.receive():
                answer += chunk
            closed = "closed"
        except TimeoutError:
            closed = "open"
        except ConnectionError:
            closed = "reset"
    return {"answer": DATE.sub(b"Date: <now>", answer).decode(), "end": closed}


def used(process):
    fields = Path(f"/proc/{process.pid}/stat").read_text().rpartition(")")[2].split()
    return (int(fields[11]) + int(fields[12])) / 100


def exercise(binary):
    from run import running_process

    with tempfile.TemporaryDirectory() as directory, forward_relay(Cover) as origin:
        _, certificate, key = configure_cover(origin, Path(directory))
        files = {TLS["certificate"]: Path(certificate).read_bytes(), TLS["private-key"]: Path(key).read_bytes()}
        options = {name: request_listeners()[name] for name in LISTENERS}
        ready, *ports = available_ports(len(options) + 1)
        listeners = [
            {"name": name, "listen": LOOPBACK, "port": port} | options[name] for name, port in zip(options, ports)
        ]
        config = json.dumps({"mixed-port": ready, "listeners": listeners, "rules": ["MATCH,DIRECT"]})
        with running_process(binary, config, ready, files) as (_, process), ThreadPoolExecutor(16) as pool:
            time.sleep(0.5)
            running = {
                f"{name}-{'second' if first else 'first'}-{label}": pool.submit(
                    observe, port, "certificate" in options[name], first, cut,
                )
                for name, port in zip(options, ports)
                for first in (False, True)
                # TrustTunnel 对未认证请求的应答由其他用例比较，这里只看第一个请求。
                if not (first and name == "trusttunnel")
                for label, cut in CUTS.items()
            }
            observed = {name: future.result() for name, future in running.items()}
            before = used(process)
            time.sleep(SETTLE)
            observed["idle-afterwards"] = used(process) - before < BUSY
    return json.loads(json.dumps(observed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite truncated_request_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        text = json.dumps(observed, indent=2, sort_keys=True)
        print(text)
        if args.update:
            EXPECTED.write_text(text + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
        for name in sorted(failures):
            print(f"{name}: expected {expected.get(name)}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"truncated-request: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
