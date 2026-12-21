"""SOCKS5 入站 UDP 会话的 60 秒空闲期限，与固定版对比。

每个用例单独启动被测进程，经 SOCKS5 UDP ASSOCIATE 按时间表向同一目标发送数据报。直连用例的
目标是回环 UDP 源站，Shadowsocks 用例的节点指向不加密的回环中继，两者都记录每个数据报的来源端口：
会话超时后会换用新的本地套接字。SOCKS5 出站用例
让节点指向伪服务端，记录发送前已建立的 TCP 连接数和已关闭的控制连接数：会话超时后关闭控制连接，
下一个数据报重新建立关联。用例覆盖间隔 50 秒与 70 秒的空闲、源站或中继在 30 秒后回包对期限的
刷新、持续发送，以及中继端口为 0 时发送失败不刷新期限。Trojan 用例的节点指向在 TLS 上解析 UDP
帧的伪服务端，同样按 TCP 连接数判断会话是否重建。各用例并行运行，每轮约 90 秒。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from proxy_handshake_reply_cases import upstream  # noqa: E402
from proxy_udp_dial_retry_cases import associate  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402
from socks5_udp_reply_cases import ipv4, received  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "udp_session_timeout_expected.json"
TARGET = "127.0.0.2"
REPLY_DELAY = 30

# name: (route, sending times in seconds, the origin or relay answers the first datagram late,
# the SOCKS5 relay port is 0)
CASES = {
    "direct-idle-50": ("direct", [0, 50], False, False),
    "direct-idle-70": ("direct", [0, 70], False, False),
    "direct-steady": ("direct", [0, 40, 80], False, False),
    "direct-reply-refresh": ("direct", [0, 80], True, False),
    "socks5-idle-50": ("socks5", [0, 50], False, False),
    "socks5-idle-70": ("socks5", [0, 70], False, False),
    "socks5-steady": ("socks5", [0, 40, 80], False, False),
    "socks5-reply-refresh": ("socks5", [0, 80], True, False),
    "socks5-failed-send": ("socks5", [0, 35, 70], False, True),
    "shadowsocks-idle-50": ("shadowsocks", [0, 50], False, False),
    "shadowsocks-idle-70": ("shadowsocks", [0, 70], False, False),
    "shadowsocks-reply-refresh": ("shadowsocks", [0, 80], True, False),
    "trojan-idle-50": ("trojan", [0, 50], False, False),
    "trojan-idle-70": ("trojan", [0, 70], False, False),
    "trojan-reply-refresh": ("trojan", [0, 80], True, False),
}


class Datagrams:
    """A UDP endpoint that records each datagram and may answer the first one late."""

    def __init__(self, host, delayed, framing):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((host, 0))
        self.port = self.socket.getsockname()[1]
        self.delayed = delayed
        self.framing = framing
        self.sources = []
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.serve, daemon=True)
        self.worker.start()

    def serve(self):
        self.socket.settimeout(0.1)
        while not self.stop.is_set():
            try:
                packet, source = self.socket.recvfrom(65535)
            except TimeoutError:
                continue
            self.sources.append(source[1])
            if self.delayed and len(self.sources) == 1:
                answer = self.framing + ipv4(TARGET, 9) + b"late" if self.framing is not None else b"late"
                timer = threading.Timer(REPLY_DELAY, self.socket.sendto, (answer, source))
                timer.daemon = True
                timer.start()

    def close(self):
        self.stop.set()
        self.worker.join()
        self.socket.close()


@contextmanager
def datagrams(host, delayed, framing):
    endpoint = Datagrams(host, delayed, framing)
    try:
        yield endpoint
    finally:
        endpoint.close()


def socks5_server(relay, closed):
    def answer(connection):
        connection.recv(64)
        connection.sendall(b"\x05\x00")
        connection.recv(512)
        connection.sendall(b"\x05\x00\x00" + ipv4(LOOPBACK, relay))
        connection.settimeout(None)
        try:
            while connection.recv(512):
                pass
        finally:
            closed[0] += 1
    return upstream(answer)


def take_address(buffer):
    """Splits a SOCKS5-style address off `buffer`, or returns None while it is incomplete."""
    if not buffer:
        return None
    size = {1: 7, 4: 19}.get(buffer[0])
    if size is None:
        size = 4 + buffer[1] if len(buffer) > 1 else len(buffer) + 1
    return size if len(buffer) >= size else None


@contextmanager
def trojan_server(delayed):
    """A Trojan server over TLS that counts connections and UDP frames, and may answer the first
    frame late. One thread owns each TLS connection, so replies are sent between reads."""
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan", "subjectAltName=DNS:trojan.test\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        listener = socket.create_server((LOOPBACK, 0))
        listener.settimeout(0.1)
        accepted, closed, relayed = [0], [0], [0]
        stop = threading.Event()

        def handle(raw):
            try:
                with context.wrap_socket(raw, server_side=True) as connection:
                    connection.settimeout(0.2)
                    buffer = bytearray()
                    header = True
                    reply_at = None
                    while not stop.is_set():
                        if reply_at is not None and time.monotonic() >= reply_at:
                            reply_at = None
                            connection.sendall(ipv4(TARGET, 9) + (4).to_bytes(2, "big") + b"\r\nlate")
                        try:
                            chunk = connection.recv(65535)
                        except (TimeoutError, ssl.SSLWantReadError):
                            continue
                        if not chunk:
                            return
                        buffer += chunk
                        while True:
                            if header:
                                # 56 hex digits, CRLF, command, address, CRLF.
                                address = take_address(buffer[59:])
                                if address is None or len(buffer) < 59 + address + 2:
                                    break
                                del buffer[:59 + address + 2]
                                header = False
                                continue
                            address = take_address(buffer)
                            if address is None or len(buffer) < address + 4:
                                break
                            length = int.from_bytes(buffer[address:address + 2], "big")
                            if len(buffer) < address + 4 + length:
                                break
                            del buffer[:address + 4 + length]
                            relayed[0] += 1
                            if delayed and relayed[0] == 1:
                                reply_at = time.monotonic() + REPLY_DELAY
            except (OSError, ssl.SSLError):
                pass
            finally:
                closed[0] += 1

        def serve():
            while not stop.is_set():
                try:
                    raw, _ = listener.accept()
                except TimeoutError:
                    continue
                accepted[0] += 1
                threading.Thread(target=handle, args=(raw,), daemon=True).start()

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            yield listener.getsockname()[1], accepted, closed, relayed
        finally:
            stop.set()
            worker.join()
            listener.close()


def run_case(binary, label):
    from run import running_process

    route, schedule, delayed, zero_port = CASES[label]
    with ExitStack() as stack:
        echo = stack.enter_context(stream_origin())
        socks5 = route == "socks5"
        # A SOCKS5 relay prefixes RSV and FRAG; Shadowsocks without a cipher sends the address alone.
        framing = {"socks5": b"\x00\x00\x00", "shadowsocks": b""}.get(route)
        endpoint = stack.enter_context(datagrams(TARGET if route == "direct" else LOOPBACK, delayed, framing))
        mixed, controller = available_ports(2)
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "rules": [f"DST-PORT,{echo},DIRECT", "MATCH,DIRECT"],
        }
        closed = [0]
        accepted = None
        if route == "trojan":
            server, accepted, closed, relayed = stack.enter_context(trojan_server(delayed))
            config["proxies"] = [{"name": "S", "type": "trojan", "server": LOOPBACK, "port": server,
                                  "password": "oxidepath", "sni": "trojan.test", "skip-cert-verify": True,
                                  "udp": True}]
            config["rules"][-1] = "MATCH,S"
        if socks5:
            server, accepted = stack.enter_context(socks5_server(0 if zero_port else endpoint.port, closed))
            config["proxies"] = [{"name": "S", "type": "socks5", "server": LOOPBACK, "port": server, "udp": True}]
            config["rules"][-1] = "MATCH,S"
        elif route == "shadowsocks":
            config["proxies"] = [{"name": "S", "type": "ss", "server": LOOPBACK, "port": endpoint.port,
                                  "cipher": "none", "password": "unused", "udp": True}]
            config["rules"][-1] = "MATCH,S"
        stack.enter_context(running_process(binary, json.dumps(config), controller))
        wait_for_controller(controller)
        wait_for_stream(mixed, echo)
        control, address = associate(mixed)
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        stack.enter_context(control)
        target = endpoint.port if route == "direct" else 20000
        header = b"\x00\x00\x00" + ipv4(TARGET, target)
        start = time.monotonic()
        before = []
        for index, moment in enumerate(schedule):
            time.sleep(max(0, start + moment - time.monotonic()))
            if accepted is not None:
                before.append([accepted[0], closed[0]])
            client.sendto(header + f"packet-{index}".encode(), address)
        time.sleep(3)
        replies = [bytes.fromhex(packet)[10:].decode() for packet in received(client)]
        if socks5:
            return {"before": before, "after": [accepted[0], closed[0]], "relayed": len(endpoint.sources),
                    "replies": replies}
        if route == "trojan":
            return {"before": before, "after": [accepted[0], closed[0]], "relayed": relayed[0], "replies": replies}
        # Source ports are numbered by first appearance.
        order = list(dict.fromkeys(endpoint.sources))
        return {"sockets": [order.index(port) for port in endpoint.sources], "replies": replies}


def exercise(binary):
    with ThreadPoolExecutor(len(CASES)) as pool:
        futures = {label: pool.submit(run_case, binary, label) for label in CASES}
        return {label: future.result() for label, future in futures.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite udp_session_timeout_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"udp-session-timeout: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
