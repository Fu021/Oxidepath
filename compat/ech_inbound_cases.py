"""带 `ech-key` 的入站与固定版对比。

被测程序与固定版分别作入站，客户端始终是带 `ech-opts` 的固定版出站。ECH 配置的公开名称
与服务端证书名称不同：服务端接受 ECH 时客户端按内层名称验证证书并连通，服务端拒绝时客户端
按公开名称验证并失败。比较 Trojan、VLESS、VMess、AnyTLS、TrustTunnel、Hysteria2 和 TUIC
的正确密钥、错误密钥、无 ECH 客户端和服务端未配置密钥，以及密钥文件路径、无效密钥和
无证书时的配置检查与监听器是否启动，以及密钥文件更新和写入无效内容后的结果。固定版的 HTTP 和 SOCKS 出站没有 ECH，未比较这两类入站。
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

from anytls_ech_cases import COVER_NAME, ech_keypair  # noqa: E402
from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from shadowsocks_cases import stream_origin, stream_probe  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "ech_inbound_expected.json"
PRIVATE_NAME = "ech-inbound.test"
TARGET = "ech-inbound-origin.invalid"
PASSWORD = "oxidepath-ech-inbound"
USERNAME = "fixture"

PROTOCOLS = {
    "trojan": (
        {"users": [{"username": USERNAME, "password": PASSWORD}]},
        {"type": "trojan", "password": PASSWORD, "sni": PRIVATE_NAME},
    ),
    "vless": (
        {"users": [{"username": USERNAME, "uuid": UUID}]},
        {"type": "vless", "uuid": UUID, "tls": True, "servername": PRIVATE_NAME},
    ),
    "vmess": (
        {"users": [{"username": USERNAME, "uuid": UUID}]},
        {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto", "tls": True,
         "servername": PRIVATE_NAME},
    ),
    "anytls": (
        {"users": {USERNAME: PASSWORD}},
        {"type": "anytls", "password": PASSWORD, "sni": PRIVATE_NAME},
    ),
    "trusttunnel": (
        {"users": [{"username": USERNAME, "password": PASSWORD}]},
        {"type": "trusttunnel", "username": USERNAME, "password": PASSWORD, "sni": PRIVATE_NAME},
    ),
    "hysteria2": (
        {"users": {USERNAME: PASSWORD}},
        {"type": "hysteria2", "password": PASSWORD, "sni": PRIVATE_NAME},
    ),
    "tuic": (
        {"users": {UUID: PASSWORD}},
        {"type": "tuic", "uuid": UUID, "password": PASSWORD, "sni": PRIVATE_NAME},
    ),
}


def listening(port):
    try:
        with socket.create_connection((LOOPBACK, port), timeout=1):
            return True
    except OSError:
        return False


def probe(proxy, origin, attempts):
    """成功用例重试到截止时间，等待入站完成启动；失败用例只试一次。"""
    deadline = time.monotonic() + (TIMEOUT if attempts else 0)
    while True:
        try:
            if stream_probe(proxy, TARGET, origin, bytes(range(256)) * 16, timeout=2):
                return True
        except (ConnectionError, TimeoutError, OSError):
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


def exercise(server_binary, reference):
    from run import check_config, running_process, running_service

    config, ech_key = ech_keypair(reference)
    foreign, _ = ech_keypair(reference)
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "ech-inbound",
            f"subjectAltName=DNS:{PRIVATE_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        tls = {"certificate": certificate.read_text(), "private-key": key.read_text()}
        environment = {"SSL_CERT_FILE": str(authority[0])}

        def client_results(listener, prefix, cases):
            upstream = listener["port"]
            control, = available_ports(1)
            server = {
                "mixed-port": control, "listeners": [listener],
                "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
            }
            with running_service(server_binary, json.dumps(server), control):
                for label, node, success in cases:
                    proxy, = available_ports(1)
                    client = {
                        "mixed-port": proxy,
                        "proxies": [node | {"name": "Relay", "server": LOOPBACK, "port": upstream}],
                        "rules": ["MATCH,Relay"],
                    }
                    with running_service(reference, json.dumps(client), proxy, environment=environment):
                        results[f"{prefix}-{label}"] = probe(proxy, origin, success)

        for protocol, (listener_options, node) in PROTOCOLS.items():
            port, = available_ports(1, udp=True)
            base = {"name": "Server", "type": protocol, "listen": LOOPBACK, "port": port} | listener_options
            ech = {"enable": True, "config": config}
            client_results(base | tls | {"ech-key": ech_key}, f"{protocol}-ech", [
                ("accepted", node | {"ech-opts": ech}, True),
                ("plain-client", node, True),
                ("wrong-key", node | {"ech-opts": {"enable": True, "config": foreign}}, False),
            ])
            client_results(base | tls, f"{protocol}-no-ech-key", [
                ("ech-client", node | {"ech-opts": ech}, False),
            ])

        files = {
            "ech.pem": ech_key.encode(),
            "empty.pem": b"-----BEGIN ECH KEYS-----\n-----END ECH KEYS-----\n",
        }
        for protocol in ("trojan", "vmess", "hysteria2"):
            listener_options, node = PROTOCOLS[protocol]
            for label, options in (
                ("file", tls | {"ech-key": "ech.pem"}),
                ("missing-file", tls | {"ech-key": "missing.pem"}),
                ("garbage", tls | {"ech-key": "invalid!"}),
                ("empty-block", tls | {"ech-key": "empty.pem"}),
                ("certificate-block", tls | {"ech-key": tls["certificate"]}),
                ("without-certificate", {"ech-key": ech_key}),
            ):
                port, = available_ports(1, udp=True)
                listener = {
                    "name": "Server", "type": protocol, "listen": LOOPBACK, "port": port,
                } | listener_options | options
                prefix = f"{protocol}-ech-key-{label}"
                results[f"{prefix}-config"] = check_config(
                    server_binary, json.dumps({"listeners": [listener]}), files=files,
                )["exit"]
                if results[f"{prefix}-config"] != 0:
                    continue
                if protocol == "hysteria2":
                    if label != "file":
                        continue
                else:
                    controller, = available_ports(1)
                    contents = {"external-controller": f"{LOOPBACK}:{controller}", "listeners": [listener]}
                    with running_process(server_binary, json.dumps(contents), controller, files):
                        time.sleep(0.5)
                        results[f"{prefix}-started"] = listening(port)
                    if not results[f"{prefix}-started"] or label != "file":
                        continue
                control, proxy = available_ports(2)
                server = {
                    "mixed-port": control, "listeners": [listener],
                    "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                client = {
                    "mixed-port": proxy,
                    "proxies": [node | {"name": "Relay", "server": LOOPBACK, "port": port,
                                        "ech-opts": {"enable": True, "config": config}}],
                    "rules": ["MATCH,Relay"],
                }
                with (
                    running_service(server_binary, json.dumps(server), control, files=files),
                    running_service(reference, json.dumps(client), proxy, environment=environment),
                ):
                    results[f"{prefix}-accepted"] = probe(proxy, origin, True)
        # 密钥文件更新后，固定版按新密钥接受 ECH；写入无效内容时保留上一组密钥。
        listener_options, node = PROTOCOLS["trojan"]
        port, control = available_ports(2)
        listener = {
            "name": "Server", "type": "trojan", "listen": LOOPBACK, "port": port,
            "ech-key": "ech.pem",
        } | listener_options | tls
        server = {
            "mixed-port": control, "listeners": [listener],
            "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
        }
        foreign_config, foreign_key = ech_keypair(reference)

        def attempt(ech_config, success):
            proxy, = available_ports(1)
            client = {
                "mixed-port": proxy,
                "proxies": [node | {"name": "Relay", "server": LOOPBACK, "port": port,
                                    "ech-opts": {"enable": True, "config": ech_config}}],
                "rules": ["MATCH,Relay"],
            }
            with running_service(reference, json.dumps(client), proxy, environment=environment):
                return probe(proxy, origin, success)

        with running_service(server_binary, json.dumps(server), control, files=files) as service:
            sequence = [attempt(config, True)]
            for contents in (foreign_key.encode(), b"not ech keys\n"):
                (service / "ech.pem").write_bytes(contents)
                time.sleep(1.5)
                attempt(foreign_config, False)
                time.sleep(1.5)
                sequence.append([attempt(config, False), attempt(foreign_config, True)])
            results["trojan-ech-key-reload"] = sequence
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite ech_inbound_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference, reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = exercise(args.candidate.resolve(), reference)
            failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
            for name in sorted(failures):
                print(f"{name}: expected {expected.get(name)}, got {actual.get(name)}")
            if failures:
                raise SystemExit(1)
            print(f"ech-inbound: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
