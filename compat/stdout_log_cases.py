"""标准输出中的连接日志与拨号失败日志，与固定版对比。

被测进程按 `log-level` 把 `[TCP]`、`[UDP]` 连接日志和 `[TCP] dial … error: …` 拨号失败写到标准输出。
用例经直连转发 TCP 和 UDP，并让 HTTP CONNECT 与 SOCKS5 节点遇到 407、403、405、502、带自定义原因短语的 503、提前断开、畸形应答和
拒绝连接，让 SOCKS5、Trojan 与 VMess 节点的 UDP 拨号被拒绝，并经规则匹配的节点拨号失败，比较输出中出现的日志级别与正文（端口与客户端地址归一化，固定版会按退避重试拨号，只比较
出现过的不同行）。另覆盖 `warning`、`silent` 级别、`PATCH /configs` 运行中改级别，以及
`CLICOLOR_FORCE=1` 时的着色格式、非终端输出的 `time="…"` 时间格式，以及全局与直连模式的连接日志。
"""

import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from run import LOOPBACK, binary_env, install_reference, socks_address  # noqa: E402
from self_listener_cases import tcp_echo, tcp_round_trip, udp_echo, udp_round_trip  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "stdout_log_expected.json"
REPLIES = {
    "need-auth": b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
    "forbidden": b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
    "bad-gateway": b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
    "not-allowed": b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
    # Go keeps the reason phrase as sent, including repeated spaces.
    "unavailable": b"HTTP/1.1 503  Upstream  Busy\r\nContent-Length: 0\r\n\r\n",
    "early-close": None,
    "garbage": b"garbage\r\n\r\n",
}
LINE = re.compile(r'^time="(?P<time>[^"]*)" level=(?P<level>\w+) msg=(?P<msg>"(?:[^"\\]|\\.)*"|\S*)$')
COLORED = re.compile(r"^\x1b\[(?P<color>\d+)m(?P<label>[A-Z]{4})\x1b\[0m\[(?P<time>[^\]]*)\] (?P<msg>.*) $")


def http_upstream(reply):
    server = socket.create_server((LOOPBACK, 0))

    def handle(connection):
        with connection:
            connection.settimeout(3)
            try:
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 4096:
                    chunk = connection.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                if reply is not None:
                    connection.sendall(reply)
                time.sleep(0.1)
            except OSError:
                pass

    def accept():
        while True:
            try:
                connection, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return server


def socks_connect(entry, host, port):
    try:
        with socket.create_connection((LOOPBACK, entry), timeout=5) as sock:
            sock.sendall(b"\x05\x01\x00")
            sock.recv(2)
            sock.sendall(b"\x05\x01\x00" + socks_address(host, port))
            # 等代理在拨号失败后关闭连接，避免客户端先断开取消拨号。
            while sock.recv(64):
                pass
    except OSError:
        pass


def udp_send(entry, host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((LOOPBACK, 0))
        client.sendto(b"\0\0\0" + socks_address(host, port) + b"ping", (LOOPBACK, entry))
        # 留出拨号失败与重试的时间，客户端套接字保持打开。
        time.sleep(1.5)


def normalize(text, ports):
    for name, port in ports.items():
        text = text.replace(f"{LOOPBACK}:{port}", f"<{name}>")
    return re.sub(r"127\.0\.0\.1:\d+", "<client>", text)


def parse(output, ports, colored):
    lines, formats = set(), set()
    for raw in output.splitlines():
        if colored:
            match = COLORED.match(raw)
            if not match:
                continue
            message = match["msg"].rstrip()
            form = f"{match['color']}:{match['label']}"
            level = match["label"]
        else:
            match = LINE.match(raw)
            if not match:
                continue
            message = match["msg"]
            if message.startswith('"'):
                message = json.loads(message)
            form = "time-ok" if re.fullmatch(
                r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}(Z|[+-]\d\d:\d\d)", match["time"]) else match["time"]
            level = match["level"]
        # 只比较连接日志，启动阶段的提示行由 startup_log_cases.py 比较。
        if message.startswith(("[TCP]", "[UDP]")):
            lines.add(f"{level} {normalize(message, ports)}")
            formats.add(form)
    return sorted(lines), sorted(formats)


def run_case(binary, level, *, patch=None, environment=None, failures=True, mode="rule"):
    tcp, udp = tcp_echo(), udp_echo()
    upstreams = {name: http_upstream(reply) for name, reply in REPLIES.items()}
    refused = socket.socket()
    refused.bind((LOOPBACK, 0))
    ports = {"tcp-origin": tcp.getsockname()[1], "udp-origin": udp.getsockname()[1],
             "refused": refused.getsockname()[1]}
    ports |= {name: server.getsockname()[1] for name, server in upstreams.items()}
    proxies = [{"name": name, "type": "http", "server": LOOPBACK, "port": server.getsockname()[1]}
               for name, server in upstreams.items()]
    proxies += [{"name": "http-refused", "type": "http", "server": LOOPBACK, "port": ports["refused"]},
                {"name": "socks-refused", "type": "socks5", "server": LOOPBACK, "port": ports["refused"], "udp": True},
                {"name": "trojan-refused", "type": "trojan", "server": LOOPBACK, "port": ports["refused"],
                 "password": "secret", "sni": "example.test", "udp": True},
                {"name": "vmess-refused", "type": "vmess", "server": LOOPBACK, "port": ports["refused"],
                 "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0, "cipher": "auto", "udp": True}]
    mixed, controller, *entries = available_ports(2 + len(proxies), udp=True)
    udp_entries = entries[-3:]
    listeners = [{"name": f"entry-{proxy['name']}", "type": "mixed", "listen": LOOPBACK, "port": entry,
                  "proxy": proxy["name"]} for proxy, entry in zip(proxies, entries)]
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": level, "mode": mode, "proxies": proxies, "listeners": listeners,
        "rules": ["DOMAIN,tcp-refused.test,http-refused", "DOMAIN-SUFFIX,udp-refused.test,trojan-refused",
                  "MATCH,DIRECT"],
    }
    try:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "config.yaml"
            path.write_text(json.dumps(config), encoding="utf-8")
            process = subprocess.Popen(
                [binary, "-d", temporary, "-f", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env=binary_env(Path(temporary)) | (environment or {}),
            )
            try:
                wait_for_controller(controller)
                deadline = time.monotonic() + 10
                while not tcp_round_trip(mixed, ports["tcp-origin"]) and time.monotonic() < deadline:
                    time.sleep(0.2)
                if patch is not None:
                    assert request(controller, "/configs", "PATCH", value={"log-level": patch})["status"] == 204
                    tcp_round_trip(mixed, ports["tcp-origin"])
                udp_round_trip(mixed, ports["udp-origin"])
                if failures:
                    for entry in entries:
                        socks_connect(entry, "example.test", 80)
                    socks_connect(mixed, "tcp-refused.test", 80)
                    for entry in udp_entries:
                        udp_send(entry, LOOPBACK, ports["udp-origin"])
                    udp_send(mixed, "udp-refused.test", 53)
                time.sleep(1)
            finally:
                process.terminate()
                output = process.communicate(timeout=30)[0].decode(errors="replace")
    finally:
        for server in [tcp, udp, refused, *upstreams.values()]:
            server.close()
    colored = bool(environment and environment.get("CLICOLOR_FORCE", "0") != "0")
    lines, formats = parse(output, ports, colored)
    return {"lines": lines, "formats": formats}


def exercise(binary):
    return {
        "info": run_case(binary, "info"),
        "warning": run_case(binary, "warning"),
        "silent": run_case(binary, "silent"),
        "debug-patched-to-warning": run_case(binary, "debug", patch="warning", failures=False),
        "silent-patched-to-info": run_case(binary, "silent", patch="info", failures=False),
        "forced-color": run_case(binary, "info", environment={"CLICOLOR_FORCE": "1"}),
        "color-disabled": run_case(binary, "info", environment={"CLICOLOR": "0"}, failures=False),
        "global-mode": run_case(binary, "info", failures=False, mode="global"),
        "direct-mode": run_case(binary, "info", failures=False, mode="direct"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite stdout_log_expected.json.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {json.dumps(expected.get(key), indent=1)}")
                print(f"{' ' * len(key)}  got {json.dumps(actual.get(key), indent=1)}")
            if failures:
                raise SystemExit(1)
            print(f"stdout-log: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
