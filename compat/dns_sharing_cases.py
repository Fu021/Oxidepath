"""并发的相同 DNS 查询合并为一次上游查询，与固定版对比。

经 UDP 与 TCP 监听发送相同、不同类型和不同大小写的查询，比较应答和上游收到的次数。另覆盖等待期间加入、
上游失败后的重试、客户端提前断开后的缓存，以及过期缓存的刷新。
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
from threading import Lock, Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "dns_sharing_expected.json"
A, AAAA = 1, 28
DELAY = .5
RETRIED = 2 * DELAY + .4


class Upstream:
    """延迟应答，地址末段是该域名第几次查询。`fail` 开头的返回 SERVFAIL，`once` 开头的只有首次失败。"""

    def __init__(self):
        self.seen, self.lock = Counter(), Lock()
        self.endpoint = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.endpoint.bind((LOOPBACK, 0))
        self.port = self.endpoint.getsockname()[1]
        Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            packet, peer = self.endpoint.recvfrom(4096)
            Thread(target=self.answer, args=(packet, peer), daemon=True).start()

    def answer(self, packet, peer):
        end = 12
        labels = []
        while packet[end]:
            labels.append(packet[end + 1:end + 1 + packet[end]].decode())
            end += packet[end] + 1
        end += 5
        name, kind = ".".join(labels), struct.unpack(">H", packet[end - 4:end - 2])[0]
        with self.lock:
            self.seen[name, kind] += 1
            count = self.seen[name, kind]
        time.sleep(DELAY)
        failed = name.startswith("fail") or name.startswith("once") and count == 1
        record = b""
        if not failed:
            data = bytes([127, 0, 0, count]) if kind == A else bytes(15) + bytes([count])
            ttl = 1 if name.startswith("ttl1") else 60
            record = b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, ttl, len(data)) + data
        head = packet[:2] + bytes([0x81, 0x82 if failed else 0x80]) + struct.pack(">HHHH", 1, bool(record), 0, 0)
        self.endpoint.sendto(head + packet[12:end] + record, peer)

    def count(self, name):
        with self.lock:
            return {
                f"{found} {'A' if kind == A else 'AAAA'}": count
                for (found, kind), count in sorted(self.seen.items()) if found.lower() == name
            }


def question(name, kind, identifier):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack(">HHHHHH", identifier, 0x100, 1, 0, 0, 0) + labels + struct.pack(">BHH", 0, kind, 1)


def ask(port, name, kind=A, delay=0.0, transport="udp", identifier=0x1234):
    """返回应答码、地址末段和报文编号是否与请求一致。"""
    time.sleep(delay)
    packet = question(name, kind, identifier)
    stream = transport == "tcp"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as client:
        client.settimeout(8)
        client.connect((LOOPBACK, port))
        client.sendall(len(packet).to_bytes(2, "big") + packet if stream else packet)
        if stream:
            with client.makefile("rb") as reader:
                answer = reader.read(int.from_bytes(reader.read(2), "big"))
        else:
            answer = client.recv(4096)
    records = int.from_bytes(answer[6:8], "big")
    return [answer[3] & 15, answer[-1] if records else None, answer[:2] == packet[:2]]


def ready(port, transport):
    try:
        return ask(port, f"ready-{transport}.test", transport=transport)[0] == 0
    except (OSError, IndexError):
        return False


def abandon(port, name):
    packet = question(name, A, 1)
    with socket.create_connection((LOOPBACK, port), 5) as client:
        client.sendall(len(packet).to_bytes(2, "big") + packet)
        time.sleep(DELAY / 5)


def exercise(binary):
    from reload_cases import available_ports
    from run import running_service
    from signal_reload_cases import wait_for

    upstream = Upstream()
    proxy, port = available_ports(2)
    config = {
        "mixed-port": proxy, "rules": ["MATCH,DIRECT"], "ipv6": True,
        "dns": {
            "enable": True, "ipv6": True, "listen": f"{LOOPBACK}:{port}",
            "nameserver": [f"{LOOPBACK}:{upstream.port}"],
        },
    }
    late = DELAY / 2
    plans = {
        "same": ("same.test", [{"identifier": 100 + index} for index in range(6)]),
        "joined-later": ("later.test", [{}, {"delay": late / 2}, {"delay": late}]),
        "mixed-transports": ("mixed.test", [{}, {"transport": "tcp"}]),
        "types": ("types.test", [{}, {}, {"kind": AAAA}, {"kind": AAAA}]),
        "failed-together": ("fail-shared.test", [{}, {}, {}]),
        "failed-alone": ("fail-alone.test", [{}]),
        "recovered-alone": ("once-alone.test", [{}]),
        "recovered-together": ("once-shared.test", [{}, {}]),
    }
    results = {}

    def run(name, requests):
        with ThreadPoolExecutor(len(requests)) as pool:
            replies = [pool.submit(ask, port, **{"name": name} | options) for options in requests]
            return sorted((reply.result() for reply in replies), key=str)

    with running_service(binary, json.dumps(config), proxy):
        for transport in ("udp", "tcp"):
            wait_for(lambda: ready(port, transport), True)
        for label, (name, requests) in plans.items():
            replies = run(name, requests)
            time.sleep(RETRIED if "ed-" in label else .2)
            results[label] = {"replies": replies, "queries": upstream.count(name)}
        for name in ("once-alone.test", "once-shared.test"):
            results[f"{name}-afterwards"] = {"replies": run(name, [{}]), "queries": upstream.count(name)}
        results["letter-case"] = {
            "replies": run("case.test", [{}, {"name": "CASE.test"}]), "queries": upstream.count("case.test"),
        }
        abandon(port, "gone.test")
        time.sleep(DELAY)
        results["abandoned"] = {"replies": run("gone.test", [{}]), "queries": upstream.count("gone.test")}
        run("ttl1.test", [{}])
        time.sleep(1.2)
        stale = run("ttl1.test", [{}] * 4)
        time.sleep(DELAY + .1)
        results["refreshed"] = {
            "replies": stale + run("ttl1.test", [{}]), "queries": upstream.count("ttl1.test"),
        }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite dns_sharing_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
        for name in sorted(failures):
            print(f"{name}: expected {expected.get(name)}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"dns-sharing: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
