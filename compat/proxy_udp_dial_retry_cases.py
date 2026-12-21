"""代理节点 UDP 拨号失败时的重试，与固定版对比。

固定版的隧道对 UDP 会话的拨号同样按 10 毫秒起、逐次翻倍、上限 1 秒的随机间隔重试，含首次
最多 10 次，总时长不超过 5 秒。用例让以 TCP 承载 UDP 的 Trojan、VLESS、VMess、AnyTLS、SOCKS5
与 Shadowsocks UDP over TCP 节点指向接受连接后立即关闭的回环服务，经 SOCKS5 UDP ASSOCIATE
发出一个数据报，统计上游在 6 秒内收到的连接数。拨号阶段就要握手的协议会重拨，延迟发送请求的
协议此时拨号已经成功，只连接一次。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from proxy_handshake_reply_cases import upstream  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "proxy_udp_dial_retry_expected.json"
TARGET = "127.0.0.2"
SETTLE = 6
NODES = {
    "trojan": {"type": "trojan", "password": "p", "skip-cert-verify": True},
    "vless": {"type": "vless", "uuid": UUID},
    "vless-tls": {"type": "vless", "uuid": UUID, "tls": True, "skip-cert-verify": True},
    "vmess": {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto"},
    "vmess-tls": {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto", "tls": True, "skip-cert-verify": True},
    "anytls": {"type": "anytls", "password": "p", "skip-cert-verify": True},
    "socks5": {"type": "socks5"},
    "ss-uot": {"type": "ss", "cipher": "aes-128-gcm", "password": "p", "udp-over-tcp": True},
}


def associate(port):
    control = socket.create_connection((LOOPBACK, port), timeout=5)
    control.sendall(b"\x05\x01\x00")
    assert control.recv(2) == b"\x05\x00"
    control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    reply = control.recv(10)
    host = socket.inet_ntoa(reply[4:8])
    relay = (LOOPBACK if host == "0.0.0.0" else host, int.from_bytes(reply[8:10], "big"))
    return control, relay


def exercise(binary):
    from run import running_process

    mixed, controller = available_ports(2)
    results = {}
    with stream_origin() as echo, upstream(lambda connection: None) as (closing, accepted):
        nodes = [
            {"name": name, "server": LOOPBACK, "port": closing, "udp": True, **options}
            for name, options in NODES.items()
        ]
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
                before = accepted[0]
                control, relay = associate(mixed)
                with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    header = b"\x00\x00\x00\x01" + socket.inet_aton(TARGET) + (20000 + index).to_bytes(2, "big")
                    client.sendto(header + b"ping", relay)
                    time.sleep(SETTLE)
                results[node["name"]] = accepted[0] - before
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite proxy_udp_dial_retry_expected.json.")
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
            print(f"proxy-udp-dial-retry: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
