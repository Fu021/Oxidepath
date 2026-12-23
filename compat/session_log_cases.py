"""会话建立阶段的日志，与固定版对比。

覆盖 fake-IP 地址没有对应记录时 TCP、UDP 首包与后续包的处理，以及同一 UDP 会话的后续数据报目标解析失败。
回环 DNS 上游对所有查询应答 NXDOMAIN。每步取新增的相关日志，按集合比较，端口记为 `<port>`。
"""
from contextlib import ExitStack
import json
import re
import socket
import struct
from threading import Thread
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_log_cases import Log, udp_echo

LINE = re.compile(r'level=(\w+) msg="((?:\[UDP\]|\[Metadata|\[TCP\] dial)(?:[^"\\]|\\.)*)"')
MISSING = "198.18.0.77"


def nxdomain():
    server = socket.socket(type=socket.SOCK_DGRAM)
    server.bind((LOOPBACK, 0))

    def serve():
        while True:
            try:
                query, peer = server.recvfrom(4096)
            except OSError:
                return
            end = query.index(b"\0", 12) + 5
            server.sendto(query[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + query[12:end], peer)

    Thread(target=serve, daemon=True).start()
    return server


def exercise_session_logs(binary, running_service, socks_address):
    results = {}
    with ExitStack() as stack:
        upstream, echo = stack.enter_context(nxdomain()), stack.enter_context(udp_echo())
        ready = stack.enter_context(stream_origin())
        proxy, dns = available_ports(2)
        config = {
            "mixed-port": proxy, "log-level": "debug",
            "dns": {
                "enable": True, "listen": f"{LOOPBACK}:{dns}", "ipv6": False, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16", "use-hosts": False, "use-system-hosts": False,
                "nameserver": [f"udp://{LOOPBACK}:{upstream.getsockname()[1]}"],
            },
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), proxy) as service:
            wait_for_stream(proxy, ready)
            log = Log(service, [echo.getsockname()[1]], LINE)
            log.lines()

            def lines(client=None):
                found = log.lines()
                if client:
                    found = [line.replace(f":{client.getsockname()[1]}", ":<client>") for line in found]
                return [re.sub(rf"{re.escape(LOOPBACK)}:\d+", f"{LOOPBACK}:<port>", line) for line in found]

            def send(client, host, payload):
                client.sendto(
                    b"\0\0\0" + socks_address(host, echo.getsockname()[1]) + payload, (LOOPBACK, proxy),
                )
                try:
                    return client.recvfrom(65535)[0].endswith(b"echo:" + payload)
                except TimeoutError:
                    return False

            try:
                forwarded = stream_probe(proxy, MISSING, 80, b"missing", timeout=2)
            except (OSError, EOFError):
                forwarded = False
            results["session-log-fake-ip-missing-tcp"] = {"forwarded": forwarded, "log": lines()}
            with socket.socket(type=socket.SOCK_DGRAM) as client:
                client.settimeout(1)
                client.bind((LOOPBACK, 0))
                for label, host in (
                    ("fake-ip-missing-udp", MISSING), ("udp-session", LOOPBACK),
                    ("fake-ip-missing-udp-later", MISSING), ("unresolved-udp-later", "absent.test"),
                    ("unresolved-udp-again", "absent.test"), ("udp-session-kept", LOOPBACK),
                ):
                    forwarded = send(client, host, label.encode())
                    results[f"session-log-{label}"] = {"forwarded": forwarded, "log": lines(client)}
    return results


def exercise_sudoku_logs(binary, running_service):
    """Sudoku 入站握手日志：正常连接、密钥不符、随机内容、连上即断开和握手超时。"""
    pattern = re.compile(r'level=(\w+) msg="(\[Sudoku\](?:[^"\\]|\\.)*)"')
    results = {}
    with ExitStack() as stack:
        origin, ready = stack.enter_context(stream_origin()), stack.enter_context(stream_origin())
        proxy, inbound, wrong, tables = available_ports(4)
        server = {"type": "sudoku", "listen": LOOPBACK, "key": "sudoku-log", "aead-method": "aes-128-gcm",
                  "handshake-timeout": 1, "disable-http-mask": True}
        node = {"type": "sudoku", "server": LOOPBACK, "aead-method": "aes-128-gcm", "http-mask": False}
        config = {
            "mixed-port": proxy, "log-level": "debug",
            "listeners": [
                {"name": "server", "port": inbound} | server,
                {"name": "tables", "port": tables, "custom-tables": ["xpxvvpvv", "vxpvxvvp"]} | server,
                {"name": "wrong", "type": "mixed", "listen": LOOPBACK, "port": wrong, "proxy": "wrong"},
            ],
            "proxies": [
                {"name": "right", "port": inbound, "key": "sudoku-log"} | node,
                {"name": "wrong", "port": inbound, "key": "sudoku-other"} | node,
            ],
            "rules": [f"DST-PORT,{ready},DIRECT", "IN-NAME,server,DIRECT", "MATCH,right"],
        }
        with running_service(binary, json.dumps(config), proxy) as service:
            wait_for_stream(proxy, ready)
            log = Log(service, (), pattern)
            log.lines()

            def lines():
                time.sleep(0.3)
                return sorted({re.sub(rf"{re.escape(LOOPBACK)}:\d+", f"{LOOPBACK}:<port>", line) for line in log.lines()})

            for name, port in (("accepted", proxy), ("wrong-key", wrong)):
                try:
                    forwarded = stream_probe(port, LOOPBACK, origin, b"sudoku", timeout=3)
                except (OSError, EOFError):
                    forwarded = False
                results[f"session-log-sudoku-{name}"] = {"forwarded": forwarded, "log": lines()}
            for name, port, payload, wait in (
                ("closed", inbound, b"", 0), ("garbage", inbound, bytes(range(256)) * 2, 0),
                ("silent", inbound, b"", 1.5), ("partial", inbound, b"\x11", 1.5),
                ("tables-closed", tables, b"", 0), ("tables-garbage", tables, bytes(range(256)) * 2, 0),
                ("tables-silent", tables, b"", 1.5),
            ):
                with socket.create_connection((LOOPBACK, port), timeout=3) as client:
                    client.sendall(payload)
                    if not wait:
                        client.shutdown(socket.SHUT_WR)
                    time.sleep(wait)
                results[f"session-log-sudoku-{name}"] = {"log": lines()}
    return results
