"""以 TCP 承载 UDP 的出站在 SOCKS5 入站 UDP 会话空闲后的重建，与固定版对比。

每个用例单独启动被测进程。命名混合入站用 `proxy` 固定一个 VMess、Snell 或 Shadowsocks
UDP over TCP 节点，节点经计数转发器连到本进程的同协议入站，再按 `IN-NAME` 直连到回显源站。
客户端按时间表向同一目标发送数据报，记录每次收到回包时转发器累计接受的 TCP 连接数：会话在 60 秒
空闲期限内复用承载连接，超过期限后下一个数据报重新建立连接。各用例并行运行，每轮约 90 秒。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reload_cases import available_ports  # noqa: E402
from run import LOOPBACK, install_reference, running_process, socks_address  # noqa: E402
from self_listener_cases import tcp_echo, tcp_round_trip, udp_echo  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "udp_session_timeout_tcp_expected.json"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD = "udp-session-password"
SCHEDULES = {"idle-50": [0, 50], "idle-70": [0, 70], "steady": [0, 40, 80]}
# AnyTLS 与 Mieru 复用会话池，承载连接数受预热连接影响；明文 VLESS 自连时两端的 UDP 都不通，均不纳入。
PROTOCOLS = ("vmess", "snell", "shadowsocks-uot")


def protocol_config(protocol):
    """Returns the inbound listener and the outbound node for `protocol`."""
    if protocol == "vmess":
        return ({"type": "vmess", "users": [{"username": "u", "uuid": UUID, "alterId": 0}]},
                {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto", "udp": True})
    if protocol == "snell":
        return ({"type": "snell", "psk": PASSWORD, "version": 3, "udp": True},
                {"type": "snell", "psk": PASSWORD, "version": 3, "udp": True})
    return ({"type": "shadowsocks", "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True},
            {"type": "ss", "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True, "udp-over-tcp": True})


@contextmanager
def counting_forwarder(target):
    """Forwards TCP to `target` and counts accepted connections."""
    listener = socket.create_server((LOOPBACK, 0))
    accepted = [0]

    def pipe(source, destination):
        try:
            while data := source.recv(65535):
                destination.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (source, destination):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def serve():
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            accepted[0] += 1
            try:
                upstream = socket.create_connection((LOOPBACK, target), timeout=5)
            except OSError:
                client.close()
                continue
            upstream.settimeout(None)
            threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
            threading.Thread(target=pipe, args=(upstream, client), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1], accepted
    finally:
        listener.close()


def run_case(binary, protocol, schedule):
    tcp, udp = tcp_echo(), udp_echo()
    try:
        ready, inbound_port, entry = available_ports(3)
        with counting_forwarder(inbound_port) as (forward, accepted):
            inbound, node = protocol_config(protocol)
            config = {
                "mixed-port": ready, "log-level": "silent",
                "listeners": [
                    {"name": "in", "listen": LOOPBACK, "port": inbound_port} | inbound,
                    {"name": "entry", "type": "mixed", "listen": LOOPBACK, "port": entry, "udp": True,
                     "proxy": "node"},
                ],
                "proxies": [{"name": "node", "server": LOOPBACK, "port": forward} | node],
                "rules": ["IN-NAME,in,DIRECT", "MATCH,REJECT"],
            }
            with running_process(binary, json.dumps(config), ready):
                deadline = time.monotonic() + 10
                while not tcp_round_trip(entry, tcp.getsockname()[1]) and time.monotonic() < deadline:
                    time.sleep(0.2)
                baseline = accepted[0]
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
                        observed.append([answered, accepted[0] - baseline])
                return observed
    finally:
        tcp.close()
        udp.close()


def exercise(binary):
    labels = [(protocol, name) for protocol in PROTOCOLS for name in SCHEDULES]
    with ThreadPoolExecutor(len(labels)) as pool:
        futures = {
            f"{protocol}-{name}": pool.submit(run_case, binary, protocol, SCHEDULES[name])
            for protocol, name in labels
        }
        return {label: future.result() for label, future in futures.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite udp_session_timeout_tcp_expected.json.")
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
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"udp-session-timeout-tcp: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
