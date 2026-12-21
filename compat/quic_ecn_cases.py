"""QUIC 报文的 ECN 标记：`experimental.quic-go-disable-ecn` 与 `QUIC_GO_DISABLE_ECN`。

脚本在 `unshare -rn` 中运行，以 AF_PACKET 套接字抓取回环网卡上 Hysteria2 外层 UDP
报文的 IP ECN 位。被测程序分别作为客户端和服务端，另一端为固定版。quic-go 与
quinn 开始标记的时机不同，用例只比较各方向是否出现 ECT(0)。
"""

import argparse
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

EXPECTED = Path(__file__).resolve().parent / "quic_ecn_expected.json"
LOOPBACK = "127.0.0.1"
MODES = {
    "default": None,
    "disabled": {"quic-go-disable-ecn": True},
    "enabled": {"quic-go-disable-ecn": False},
}


class Capture:
    """记录与指定 UDP 端口往来报文的 ECN 位。"""

    def __init__(self, port):
        self.port = port
        self.marks = {"to-server": set(), "to-client": set()}
        self.stopped = threading.Event()
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        self.socket.bind(("lo", 0))
        self.socket.settimeout(0.1)
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stopped.is_set():
            try:
                frame = self.socket.recv(65535)
            except TimeoutError:
                continue
            packet = frame[14:]
            if len(packet) < 28 or packet[9] != 17:
                continue
            source, destination = struct.unpack_from("!HH", packet, (packet[0] & 15) * 4)
            if self.port == destination:
                self.marks["to-server"].add(packet[1] & 3)
            elif self.port == source:
                self.marks["to-client"].add(packet[1] & 3)

    def reset(self):
        for marks in self.marks.values():
            marks.clear()

    def result(self):
        return {direction: 2 in marks for direction, marks in self.marks.items()}

    def close(self):
        self.stopped.set()
        self.thread.join()
        self.socket.close()


def exchange(proxy, origin):
    for _ in range(3):
        with socket.create_connection((LOOPBACK, proxy), 5) as client:
            target = f"{LOOPBACK}:{origin}"
            client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode() + b"x" * 4000)
            with client.makefile("rb") as stream:
                assert stream.readline().split()[1:2] == [b"200"]
                while stream.readline() not in (b"", b"\r\n"):
                    pass
                assert stream.read(4000) == b"x" * 4000
        time.sleep(0.2)


def observe(binary, reference):
    from controller_cases import SECRET, request
    from hysteria2_cases import PASSWORD
    from reload_cases import available_ports, wait_for_controller
    from run import running_service
    from shadowsocks_cases import stream_origin, wait_for_stream
    from tls_fixtures import certificate_authority, issue_certificate

    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "ecn", "subjectAltName=DNS:ecn.test\nextendedKeyUsage=serverAuth\n",
        )
        environment = {"SSL_CERT_FILE": str(authority[0])}

        def configs(experimental, extra_environment=None):
            upstream, proxy, server_ready, controller = available_ports(4)
            server = {
                "mixed-port": server_ready,
                "listeners": [{
                    "name": "in", "type": "hysteria2", "listen": LOOPBACK, "port": upstream,
                    "users": {"user": PASSWORD}, "certificate": certificate.read_text(),
                    "private-key": key.read_text(),
                }],
                "rules": ["MATCH,DIRECT"],
            }
            client = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [{
                    "name": "Relay", "type": "hysteria2", "server": LOOPBACK, "port": upstream,
                    "password": PASSWORD, "sni": "ecn.test",
                }],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
            }
            if experimental is not None:
                server["experimental"] = experimental
                client["experimental"] = experimental
            return upstream, proxy, server_ready, controller, server, client

        for mode, experimental in MODES.items():
            for role in ("client", "server"):
                upstream, proxy, server_ready, _, server, client = configs(experimental)
                server_binary, client_binary = (reference, binary) if role == "client" else (binary, reference)
                capture = Capture(upstream)
                try:
                    with (
                        running_service(server_binary, json.dumps(server), server_ready),
                        running_service(client_binary, json.dumps(client), proxy, environment=environment),
                    ):
                        wait_for_stream(proxy, ready)
                        exchange(proxy, origin)
                finally:
                    capture.close()
                side = capture.result()
                results[f"{mode}-{role}"] = side["to-server" if role == "client" else "to-client"]

        # 环境变量为真时，配置无法重新启用 ECN。
        upstream, proxy, server_ready, _, server, client = configs(MODES["enabled"])
        capture = Capture(upstream)
        try:
            with (
                running_service(reference, json.dumps(server), server_ready),
                running_service(
                    binary, json.dumps(client), proxy,
                    environment=environment | {"QUIC_GO_DISABLE_ECN": "true"},
                ),
            ):
                wait_for_stream(proxy, ready)
                exchange(proxy, origin)
        finally:
            capture.close()
        results["environment-client"] = capture.result()["to-server"]

        # 默认配置禁用 ECN 后，重载为启用也不再标记。
        upstream, proxy, server_ready, controller, server, client = configs(MODES["enabled"])
        capture = Capture(upstream)
        try:
            with (
                running_service(reference, json.dumps(server), server_ready),
                running_service(binary, json.dumps(client), proxy, environment=environment),
            ):
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                stages = {}
                for label, experimental in (("enabled", MODES["enabled"]), ("default", None),
                                            ("enabled-again", MODES["enabled"])):
                    if label != "enabled":
                        updated = dict(client)
                        updated.pop("experimental", None)
                        if experimental is not None:
                            updated["experimental"] = experimental
                        status = request(controller, "/configs?force=true", "PUT",
                                         value={"payload": json.dumps(updated)})["status"]
                        assert status == 204, status
                        wait_for_stream(proxy, ready)
                    capture.reset()
                    exchange(proxy, origin)
                    stages[label] = capture.result()["to-server"]
                results["reload-client"] = stages
        finally:
            capture.close()
    return results


def exercise(binary, reference_archive):
    completed = subprocess.run(
        ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), "--inside",
         str(Path(binary).resolve()), *(["--reference-archive", str(reference_archive)] if reference_archive else [])],
        capture_output=True, text=True, timeout=600,
    )
    if completed.returncode:
        raise RuntimeError(f"QUIC ECN cases failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite quic_ecn_expected.json.")
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    from run import install_reference

    if args.inside:
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        with tempfile.TemporaryDirectory() as directory:
            reference = install_reference(args.reference_archive, Path(directory))
            binary = reference if args.inside.name == "reference" else args.inside
            print(json.dumps(observe(binary, reference)))
        return
    reference_archive = args.reference_archive.resolve() if args.reference_archive else None
    if args.observe or args.update:
        observed = exercise(Path("reference"), reference_archive)
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate, reference_archive)
        failures = [name for name, value in expected.items() if actual.get(name) != value]
        for name in failures:
            print(f"{name}: expected {expected[name]}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"quic-ecn: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
