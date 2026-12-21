"""代理节点以本进程自己的入站为服务器时的 TCP 与 UDP 转发，与固定版对比。

每个命名混合入站用 `proxy` 固定一个节点，节点的服务器是本进程的 Shadowsocks、Hysteria2、TUIC 或 SOCKS5
入站，这些入站再按 `IN-NAME` 直连到回显源站。固定版只对直连出站做回环检测，代理节点照常连到本进程。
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

from reload_cases import available_ports  # noqa: E402
from run import LOOPBACK, install_reference, running_process, socks_address  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "self_listener_expected.json"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD = "self-listener-password"
PAYLOAD = b"self-listener\x00probe"
WAIT = 3.0


def tcp_echo():
    server = socket.create_server((LOOPBACK, 0))

    def serve(connection):
        with connection:
            connection.settimeout(WAIT)
            try:
                while data := connection.recv(65535):
                    connection.sendall(data)
            except OSError:
                pass

    def accept():
        while True:
            try:
                connection, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return server


def udp_echo():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((LOOPBACK, 0))

    def serve():
        while True:
            try:
                data, peer = server.recvfrom(65535)
            except OSError:
                return
            server.sendto(b"echo:" + data, peer)

    threading.Thread(target=serve, daemon=True).start()
    return server


def read_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def tcp_round_trip(entry, port):
    try:
        with socket.create_connection((LOOPBACK, entry), timeout=WAIT) as sock:
            sock.sendall(b"\x05\x01\x00")
            if read_exact(sock, 2) != b"\x05\x00":
                return False
            sock.sendall(b"\x05\x01\x00" + socks_address(LOOPBACK, port))
            header = read_exact(sock, 4)
            if len(header) < 4 or header[1] != 0:
                return False
            read_exact(sock, {1: 4, 4: 16}.get(header[3], 0) + 2)
            sock.sendall(PAYLOAD)
            return read_exact(sock, len(PAYLOAD)) == PAYLOAD
    except OSError:
        return False


def udp_round_trip(entry, port, attempts=3):
    header = b"\0\0\0" + socks_address(LOOPBACK, port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((LOOPBACK, 0))
        client.settimeout(WAIT / attempts)
        for _ in range(attempts):
            client.sendto(header + PAYLOAD, (LOOPBACK, entry))
            try:
                reply, _ = client.recvfrom(65535)
            except TimeoutError:
                continue
            return reply == header + b"echo:" + PAYLOAD
    return False


def exercise(binary):
    tcp, udp = tcp_echo(), udp_echo()
    tcp_port, udp_port = tcp.getsockname()[1], udp.getsockname()[1]
    results = {}
    try:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            authority = certificate_authority(directory)
            certificate, key = issue_certificate(
                directory, authority, "self-listener", "subjectAltName=DNS:self.test\nextendedKeyUsage=serverAuth\n",
            )
            tls = {"certificate": certificate.read_text(), "private-key": key.read_text()}
            ready, ss, hy2, tuic, socks, *entries = available_ports(9, udp=True)
            servers = {
                "ss": ({"type": "shadowsocks", "port": ss, "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True},
                       {"type": "ss", "port": ss, "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True}),
                "hy2": ({"type": "hysteria2", "port": hy2, "users": {"user": PASSWORD}} | tls,
                        {"type": "hysteria2", "port": hy2, "password": PASSWORD, "sni": "self.test",
                         "skip-cert-verify": True}),
                "tuic": ({"type": "tuic", "port": tuic, "users": {UUID: PASSWORD}, "alpn": ["h3"]} | tls,
                         {"type": "tuic", "port": tuic, "uuid": UUID, "password": PASSWORD, "sni": "self.test",
                          "alpn": ["h3"], "skip-cert-verify": True, "udp-relay-mode": "native"}),
                "socks": ({"type": "socks", "port": socks, "udp": True},
                          {"type": "socks5", "port": socks, "udp": True}),
            }
            listeners, proxies, rules = [], [], []
            for (name, (inbound, node)), entry in zip(servers.items(), entries):
                listeners.append({"name": f"{name}-in", "listen": LOOPBACK} | inbound)
                listeners.append({"name": f"{name}-entry", "type": "mixed", "listen": LOOPBACK, "port": entry,
                                  "udp": True, "proxy": f"{name}-node"})
                proxies.append({"name": f"{name}-node", "server": LOOPBACK} | node)
                rules.append(f"IN-NAME,{name}-in,DIRECT")
            config = {
                "mixed-port": ready, "log-level": "silent", "listeners": listeners, "proxies": proxies,
                "rules": [*rules, "MATCH,REJECT"],
            }
            with running_process(binary, json.dumps(config), ready):
                for name, entry in zip(servers, entries):
                    deadline = time.monotonic() + 10
                    while not tcp_round_trip(entry, tcp_port) and time.monotonic() < deadline:
                        time.sleep(0.2)
                    results[f"{name}-tcp"] = tcp_round_trip(entry, tcp_port)
                    results[f"{name}-udp"] = udp_round_trip(entry, udp_port)
    finally:
        tcp.close()
        udp.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite self_listener_expected.json.")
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
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"self-listener: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
