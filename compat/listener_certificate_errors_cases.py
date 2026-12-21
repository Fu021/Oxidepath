"""命名监听器证书配置错误时与固定版对比。

固定版只在证书和私钥都非空时为 TCP 类监听器启用 TLS，并在启动监听器时才读取：只给其中一项
时 HTTP、SOCKS、mixed 和 VMess 以明文监听，AnyTLS、Trojan、VLESS 因缺少安全层不启动；
文件不存在或内容无法解析时 `-t` 仍通过，但监听器不启动。Hysteria2、TUIC 和 TrustTunnel
要求配置中出现这两个字段，值为空、文件缺失或内容错误同样留到启动时失败。用例记录 `-t` 的
退出码，以及同一配置运行后各端口是明文代理、已监听还是未启动。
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
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "listener_certificate_errors_expected.json"
GARBAGE = {
    "certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
    "private-key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
}
TCP_KINDS = {
    "http": {}, "socks": {}, "mixed": {},
    "anytls": {"users": {"u": "p"}},
    "trojan": {"users": [{"username": "u", "password": "p"}]},
    "vless": {"users": [{"username": "u", "uuid": UUID}]},
    "vmess": {"users": [{"username": "u", "uuid": UUID, "alterId": 0}]},
}
QUIC_KINDS = {
    "hysteria2": {"users": {"u": "p"}},
    "tuic": {"users": {UUID: "p"}},
    "trusttunnel": {"users": [{"username": "u", "password": "p"}]},
}
TCP_CASES = {
    "missing-files": {"certificate": "missing.crt", "private-key": "missing.key"},
    "certificate-only": {"certificate": "missing.crt"},
    "private-key-only": {"private-key": "missing.key"},
    "garbage-inline": GARBAGE,
}
QUIC_CASES = {
    "absent": {},
    "certificate-only": {"certificate": "missing.crt"},
    "empty": {"certificate": "", "private-key": ""},
    "empty-private-key": {"certificate": "missing.crt", "private-key": ""},
    "missing-files": {"certificate": "missing.crt", "private-key": "missing.key"},
    "garbage-inline": GARBAGE,
}


def tcp_state(kind, port):
    try:
        with socket.create_connection((LOOPBACK, port), timeout=1) as client:
            client.settimeout(1)
            if kind in ("http", "mixed"):
                client.sendall(f"CONNECT {LOOPBACK}:9 HTTP/1.1\r\n\r\n".encode())
            elif kind == "socks":
                client.sendall(b"\x05\x01\x00")
            else:
                return "listening"
            try:
                reply = client.recv(12)
            except (TimeoutError, ConnectionResetError):
                return "listening"
            if reply.startswith(b"HTTP/1.1 ") or reply == b"\x05\x00":
                return "plaintext"
            return "listening"
    except ConnectionRefusedError:
        return "stopped"


def udp_state(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((LOOPBACK, port))
        except OSError:
            return "listening"
    return "stopped"


def exercise(binary):
    from run import check_config, running_process

    results = {}
    runnable = []
    for kinds, cases in ((TCP_KINDS, TCP_CASES), (QUIC_KINDS, QUIC_CASES)):
        for kind, extra in kinds.items():
            for label, tls in cases.items():
                listener = {"name": f"{kind}-{label}", "type": kind, "listen": LOOPBACK, "port": 1, **extra, **tls}
                status = check_config(binary, json.dumps({"listeners": [listener]}))["exit"]
                results[f"{kind}-{label}-config"] = status
                if status == 0:
                    runnable.append((kind, label, listener))
    controller, *ports = available_ports(len(runnable) + 1)
    listeners = [listener | {"port": port} for (_, _, listener), port in zip(runnable, ports)]
    config = {"external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "listeners": listeners}
    with running_process(binary, json.dumps(config), controller):
        wait_for_controller(controller)
        time.sleep(1)
        for (kind, label, _), port in zip(runnable, ports):
            state = udp_state(port) if kind in QUIC_KINDS else tcp_state(kind, port)
            results[f"{kind}-{label}-started"] = state
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite listener_certificate_errors_expected.json.")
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
            print(f"listener-certificate-errors: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
