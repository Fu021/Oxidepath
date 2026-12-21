"""代理节点拨号失败时的重试，与固定版对比。

固定版的隧道对每个代理节点的拨号都按 10 毫秒起、逐次翻倍、上限 1 秒的随机间隔重试，含首次
最多 10 次，总时长不超过 5 秒。用例让 Shadowsocks、ShadowsocksR、Trojan、VMess、VLESS（明文与
TLS）、Snell、AnyTLS、SOCKS5、HTTP、Mieru、Sudoku、TrustTunnel 和 SSH 节点分别指向已关闭的
回环端口，以及接受连接后立即关闭的回环服务，经 HTTP 正向代理和 HTTP CONNECT 访问，记录应答
和耗时区间。拨号阶段就要握手的协议在对端立即关闭时同样重试，延迟发送请求的协议此时拨号已经
成功，随即失败。
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from direct_dial_retry_cases import http_connect, http_forward  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "proxy_dial_retry_expected.json"
TARGET = "127.0.0.2"
NODES = {
    "ss": {"type": "ss", "cipher": "aes-128-gcm", "password": "p"},
    "ssr": {"type": "ssr", "cipher": "aes-128-cfb", "password": "p", "obfs": "plain", "protocol": "origin"},
    "trojan": {"type": "trojan", "password": "p", "skip-cert-verify": True},
    "vmess": {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto"},
    "vless": {"type": "vless", "uuid": UUID},
    "vless-tls": {"type": "vless", "uuid": UUID, "tls": True, "skip-cert-verify": True},
    "snell": {"type": "snell", "psk": "abc", "version": 3},
    "anytls": {"type": "anytls", "password": "p", "skip-cert-verify": True},
    "socks5": {"type": "socks5"},
    "http": {"type": "http"},
    "mieru": {"type": "mieru", "username": "u", "password": "p", "transport": "TCP"},
    "sudoku": {"type": "sudoku", "key": "k"},
    "trusttunnel": {"type": "trusttunnel", "username": "u", "password": "p", "skip-cert-verify": True},
    "ssh": {"type": "ssh", "username": "u", "password": "p"},
}
# Against a peer that closes at once, Mieru keeps redialing until about the end of the dial budget
# and Snell fails after a varying fraction of a second, so both fall on bucket boundaries.
SKIPPED = {"mieru-closing", "snell-closing"}


@contextmanager
def closing_server():
    """Accepts connections and closes them at once."""
    server = socket.create_server((LOOPBACK, 0))
    server.settimeout(0.1)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            connection.close()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield server.getsockname()[1]
    finally:
        stop.set()
        worker.join()
        server.close()


def exercise(binary):
    from run import running_process

    mixed, controller, refused = available_ports(3)
    results = {}
    with stream_origin() as echo, closing_server() as closing:
        nodes = []
        for upstream, port in (("refused", refused), ("closing", closing)):
            for name, options in NODES.items():
                if f"{name}-{upstream}" not in SKIPPED:
                    nodes.append({"name": f"{name}-{upstream}", "server": LOOPBACK, "port": port, **options})
        rules = [f"DST-PORT,{echo},DIRECT"]
        rules += [f"DST-PORT,{20000 + index},{node['name']}" for index, node in enumerate(nodes)]
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": nodes, "rules": [*rules, "MATCH,DIRECT"],
        }
        with running_process(binary, json.dumps(config), controller):
            wait_for_controller(controller)
            wait_for_stream(mixed, echo)
            for index, node in enumerate(nodes):
                results[f"{node['name']}-http"] = http_forward(mixed, TARGET, 20000 + index)
                results[f"{node['name']}-connect"] = http_connect(mixed, TARGET, 20000 + index)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite proxy_dial_retry_expected.json.")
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
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"proxy-dial-retry: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
