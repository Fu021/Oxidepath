"""复用会话池与 QUIC 的出站在 UDP 会话空闲后的重建和连接登记，与固定版对比。

每个用例单独启动被测进程。命名混合入站用 `proxy` 固定一个节点，节点直接连到本进程的同协议入站，
再按 `IN-NAME` 直连到回显源站。底层连接由会话池预热和复用，数量不稳定，因此改由控制器的
`/connections` 记录两个入站先后登记过的 UDP 会话数。客户端按时间表向同一目标发送数据报，每次收到
回包后记录 `[是否收到回包, 入口累计会话, 服务端累计会话]`，末尾等待空闲期限过去，记录仍登记的会话数。
各用例并行运行，每轮约 150 秒。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reload_cases import available_ports  # noqa: E402
from run import LOOPBACK, install_reference, running_process, socks_address  # noqa: E402
from self_listener_cases import tcp_echo, tcp_round_trip, udp_echo  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "udp_session_pool_expected.json"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD = "udp-session-password"
SCHEDULES = {"idle-50": [0, 50], "idle-70": [0, 70]}
TLS_NODE = {"sni": "localhost", "skip-cert-verify": True, "udp": True}
# 出站节点与命名入站的差异字段，入站统一加上证书。
PROTOCOLS = {
    "anytls": ({"users": {"u": PASSWORD}}, {"password": PASSWORD} | TLS_NODE),
    "trojan": ({"users": [{"username": "u", "password": PASSWORD}]}, {"password": PASSWORD} | TLS_NODE),
    "vless": ({"users": [{"username": "u", "uuid": UUID}]},
              {"uuid": UUID, "tls": True, "servername": "localhost", "skip-cert-verify": True, "udp": True}),
    "mieru": ({"transport": "TCP", "users": {"u": PASSWORD}},
              {"transport": "TCP", "username": "u", "password": PASSWORD, "udp": True}),
    "trusttunnel": ({"users": [{"username": "u", "password": PASSWORD}]},
                    {"username": "u", "password": PASSWORD} | TLS_NODE),
    "tuic": ({"users": {UUID: PASSWORD}},
             {"uuid": UUID, "password": PASSWORD, "alpn": ["h3"], "sni": "localhost", "skip-cert-verify": True}),
    "hysteria2": ({"users": {"u": PASSWORD}}, {"password": PASSWORD, "sni": "localhost", "skip-cert-verify": True}),
}


class Sessions(threading.Thread):
    """Polls `/connections` and remembers every UDP connection by inbound name."""

    def __init__(self, port):
        super().__init__(daemon=True)
        self.url, self.stopped = f"http://{LOOPBACK}:{port}/connections", threading.Event()
        self.seen = {"entry": set(), "in": set()}

    def poll(self):
        with urllib.request.urlopen(self.url, timeout=5) as response:
            connections = json.load(response)["connections"] or []
        active = {"entry": 0, "in": 0}
        for connection in connections:
            metadata = connection["metadata"]
            if metadata["network"] == "udp" and metadata["inboundName"] in active:
                self.seen[metadata["inboundName"]].add(connection["id"])
                active[metadata["inboundName"]] += 1
        return [active["entry"], active["in"]]

    def run(self):
        while not self.stopped.wait(0.5):
            try:
                self.poll()
            except OSError:
                pass

    def counts(self):
        self.poll()
        return [len(self.seen["entry"]), len(self.seen["in"])]


def run_case(binary, protocol, schedule, certificate):
    tcp, udp = tcp_echo(), udp_echo()
    try:
        ready, inbound_port, entry, controller = available_ports(4)
        inbound, node = PROTOCOLS[protocol]
        config = {
            "mixed-port": ready, "log-level": "silent", "external-controller": f"{LOOPBACK}:{controller}",
            "listeners": [
                {"name": "in", "type": protocol, "listen": LOOPBACK, "port": inbound_port}
                | ({} if protocol == "mieru" else certificate) | inbound,
                {"name": "entry", "type": "mixed", "listen": LOOPBACK, "port": entry, "udp": True, "proxy": "node"},
            ],
            "proxies": [{"name": "node", "type": protocol, "server": LOOPBACK, "port": inbound_port} | node],
            "rules": ["IN-NAME,in,DIRECT", "MATCH,REJECT"],
        }
        with running_process(binary, json.dumps(config), ready):
            deadline = time.monotonic() + 10
            while not tcp_round_trip(entry, tcp.getsockname()[1]) and time.monotonic() < deadline:
                time.sleep(0.2)
            sessions = Sessions(controller)
            sessions.start()
            header = b"\0\0\0" + socks_address(LOOPBACK, udp.getsockname()[1])
            observed = []
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((LOOPBACK, 0))
                client.settimeout(5)
                started = time.monotonic()
                for index, at in enumerate(schedule):
                    time.sleep(max(0, started + at - time.monotonic()))
                    client.sendto(header + b"datagram-%d" % index, (LOOPBACK, entry))
                    try:
                        reply, _ = client.recvfrom(65535)
                        answered = reply == header + b"echo:datagram-%d" % index
                    except TimeoutError:
                        answered = False
                    observed.append([answered, *sessions.counts()])
                time.sleep(66)
                observed.append(sessions.poll())
            sessions.stopped.set()
            return observed
    finally:
        tcp.close()
        udp.close()


def exercise(binary):
    labels = [(protocol, name) for protocol in PROTOCOLS for name in SCHEDULES]
    with tempfile.TemporaryDirectory() as directory, ThreadPoolExecutor(len(labels)) as pool:
        paths = {"certificate": f"{directory}/cert.pem", "private-key": f"{directory}/key.pem"}
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost", "-keyout", paths["private-key"], "-out", paths["certificate"],
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        certificate = {name: Path(path).read_text(encoding="utf-8") for name, path in paths.items()}
        futures = {
            f"{protocol}-{name}": pool.submit(run_case, binary, protocol, SCHEDULES[name], certificate)
            for protocol, name in labels
        }
        return {label: future.result() for label, future in futures.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite udp_session_pool_expected.json.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        if args.observe or args.update:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
            for key, value in observed.items():
                print(key, value)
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
            print(f"udp-session-pool: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
