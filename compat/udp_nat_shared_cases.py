"""同一客户端地址发往不同 UDP 入站时的会话共用，与固定版对比。

固定版的 UDP NAT 表只按客户端地址区分。另测两个命名混合入站的出站选择。同一个客户端套接字先后发往两个端口转发，或在混合端口
的 SOCKS5 UDP 与端口转发之间交替发送时，后到的数据报沿用首个会话的出站和连接记录，目标仍按
各自的数据报确定，回包从最近一次收包的端口按该入站的格式发出。用例记录每个数据报的回包端口与
内容、首个会话选中拒绝时后续数据报是否丢弃，以及控制器中 UDP 连接的数量和入站端口。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from run import LOOPBACK, install_reference, running_service, socks_address  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "udp_nat_shared_expected.json"
# 固定版的端口转发会沿用同一客户端先前会话的出站，绕过自己的 `proxy`（#3052）。Oxidepath 按转发分别建会话，
# 指向 `REJECT` 的转发始终丢弃数据报，原因见兼容性矩阵。
KEPT = {
    "direct-first": [["tunnel-direct", "X:one"], None, ["tunnel-direct", "X:three"]],
    "socks-then-tunnel": [["mixed", "socks:y:Y:one"], None, ["mixed", "socks:y:Y:three"]],
}
WAIT = 1.5


def tagged_echo(tag):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((LOOPBACK, 0))

    def serve():
        while True:
            try:
                data, peer = server.recvfrom(65535)
            except OSError:
                return
            server.sendto(tag + b":" + data, peer)

    threading.Thread(target=serve, daemon=True).start()
    return server


def exchange(client, port, payload, names, socks_target=None):
    """发送一个数据报，返回回包端口的名称和内容，收不到时返回 None。"""
    data = payload if socks_target is None else b"\0\0\0" + socks_address(LOOPBACK, socks_target) + payload
    client.sendto(data, (LOOPBACK, port))
    client.settimeout(WAIT)
    try:
        reply, source = client.recvfrom(65535)
    except TimeoutError:
        return None
    name = names.get(source[1], "other")
    # SOCKS5 回包带地址头，替换为目标端口的名称。
    if reply[:3] == b"\0\0\0" and reply[3:4] == b"\x01":
        target = int.from_bytes(reply[8:10], "big")
        return [name, f"socks:{names.get(target, 'other')}:{reply[10:].decode(errors='replace')}"]
    return [name, reply.decode(errors="replace")]


def udp_connections(controller, names):
    body = request(controller, "/connections")["body"]
    found = []
    for connection in body.get("connections") or []:
        metadata = connection["metadata"]
        if metadata["network"] != "udp":
            continue
        found.append({
            "inbound-port": names.get(int(metadata.get("inboundPort") or 0), "other"),
            "chains": connection["chains"],
            "destination": names.get(int(metadata.get("destinationPort") or 0), "other"),
        })
    return sorted(found, key=json.dumps)


def mixed_ports(binary, x, y):
    """两条可用的命名混合入站。回包端口能变化，仍需通过控制器确认使用了哪条出站。"""
    one, two, controller = available_ports(3, udp=True)
    names = {x: "x", y: "y", one: "mixed-one", two: "mixed-two"}
    config = {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "proxies": [{"name": name, "type": "direct"} for name in ("first", "second")],
        "listeners": [
            {"name": names[port], "type": "mixed", "listen": LOOPBACK, "port": port, "udp": True, "proxy": node}
            for port, node in ((one, "first"), (two, "second"))
        ],
        "rules": ["MATCH,REJECT"],
    }
    results = {}
    with running_service(binary, json.dumps(config), controller):
        wait_for_controller(controller)
        time.sleep(0.3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as same, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            same.bind((LOOPBACK, 0))
            other.bind((LOOPBACK, 0))
            results["mixed-same-source"] = [
                exchange(same, one, b"one", names, x),
                exchange(same, two, b"two", names, x),
                exchange(same, two, b"three", names, y),
            ]
            results["mixed-same-connections"] = udp_connections(controller, names)
            results["mixed-other-source"] = exchange(other, two, b"four", names, y)
            results["mixed-other-connections"] = udp_connections(controller, names)
    return results


def exercise(binary):
    x, y = tagged_echo(b"X"), tagged_echo(b"Y")
    try:
        mixed, controller, direct, rejected = available_ports(4, udp=True)
        names = {x.getsockname()[1]: "x", y.getsockname()[1]: "y", mixed: "mixed", direct: "tunnel-direct",
                 rejected: "tunnel-reject"}
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "tunnels": [
                {"network": ["udp"], "address": f"{LOOPBACK}:{direct}",
                 "target": f"{LOOPBACK}:{x.getsockname()[1]}", "proxy": "DIRECT"},
                {"network": ["udp"], "address": f"{LOOPBACK}:{rejected}",
                 "target": f"{LOOPBACK}:{y.getsockname()[1]}", "proxy": "REJECT"},
            ],
            "rules": ["MATCH,DIRECT"],
        }
        results = {}
        with running_service(binary, json.dumps(config), controller):
            wait_for_controller(controller)
            time.sleep(0.5)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((LOOPBACK, 0))
                results["direct-first"] = [
                    exchange(client, direct, b"one", names),
                    exchange(client, rejected, b"two", names),
                    exchange(client, direct, b"three", names),
                ]
                results["direct-first-connections"] = udp_connections(controller, names)
            request(controller, "/connections", "DELETE")
            time.sleep(0.3)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((LOOPBACK, 0))
                results["reject-first"] = [
                    exchange(client, rejected, b"one", names),
                    exchange(client, direct, b"two", names),
                ]
            request(controller, "/connections", "DELETE")
            time.sleep(0.3)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((LOOPBACK, 0))
                results["socks-then-tunnel"] = [
                    exchange(client, mixed, b"one", names, socks_target=y.getsockname()[1]),
                    exchange(client, rejected, b"two", names),
                    exchange(client, mixed, b"three", names, socks_target=y.getsockname()[1]),
                ]
                results["socks-then-tunnel-connections"] = udp_connections(controller, names)
            request(controller, "/connections", "DELETE")
            time.sleep(0.3)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                one.bind((LOOPBACK, 0))
                other.bind((LOOPBACK, 0))
                # 不同客户端地址各自建会话。
                results["separate-clients"] = [
                    exchange(one, direct, b"one", names),
                    exchange(other, rejected, b"two", names),
                ]
        results.update(mixed_ports(binary, x.getsockname()[1], y.getsockname()[1]))
        return results
    finally:
        x.close()
        y.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite udp_nat_shared_expected.json.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8")) | KEPT
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {json.dumps(expected.get(key))}")
                print(f"{' ' * len(key)}  got {json.dumps(actual.get(key))}")
            if failures:
                raise SystemExit(1)
            print(f"udp-nat-shared: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
