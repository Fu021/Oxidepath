"""VMess 入站的客户端证书认证与固定版对比。

被测程序与固定版分别作 VMess TLS 入站，客户端始终是固定版 VMess 出站，分别不带证书、带受信
CA 签发的证书和带其他 CA 签发的证书。比较禁用、`request`、`require-any`、`verify-if-given`、
`require-and-verify` 及只填 `client-auth-cert` 时 TCP 与 WebSocket 传输的连通结果。
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "vmess_mtls_inbound_expected.json"
SERVER_NAME = "vmess-mtls.test"
TARGET = "vmess-mtls-origin.invalid"
TRANSPORTS = (
    ("tcp", {}, {}),
    ("ws", {"ws-path": "/vmess-mtls"}, {"network": "ws", "ws-opts": {"path": "/vmess-mtls"}}),
)


def probe(proxy, origin, success):
    """成功用例重试到截止时间，等待入站完成启动；失败用例只试一次。"""
    deadline = time.monotonic() + (TIMEOUT if success else 0)
    while True:
        try:
            if stream_probe(proxy, TARGET, origin, b"vmess mutual tls", timeout=2):
                return True
        except (ConnectionError, TimeoutError, OSError):
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


def exercise(server_binary, reference):
    from run import running_service

    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin() as ready,
    ):
        directory = Path(temporary)
        other_directory = directory / "other"
        other_directory.mkdir()
        authority = certificate_authority(directory)
        other_authority = certificate_authority(other_directory)
        certificate, key = issue_certificate(
            directory, authority, "vmess-mtls-server",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        clients = {
            "absent": {},
            "trusted": issue_certificate(
                directory, authority, "vmess-mtls-trusted", "extendedKeyUsage=clientAuth\n",
            ),
            "untrusted": issue_certificate(
                other_directory, other_authority, "vmess-mtls-untrusted",
                "extendedKeyUsage=clientAuth\n",
            ),
        }
        clients = {
            name: pair if isinstance(pair, dict) else {
                "certificate": pair[0].read_text(), "private-key": pair[1].read_text(),
            }
            for name, pair in clients.items()
        }
        environment = {"SSL_CERT_FILE": str(authority[0])}
        files = {"client-authority.pem": authority[0].read_bytes()}
        modes = (
            ("disabled", {}),
            ("request", {"client-auth-type": "request"}),
            ("require-any", {"client-auth-type": "require-any"}),
            ("verify-if-given", {
                "client-auth-type": "verify-if-given", "client-auth-cert": "client-authority.pem",
            }),
            ("require-and-verify", {
                "client-auth-type": "require-and-verify", "client-auth-cert": "client-authority.pem",
            }),
            ("implicit-require", {"client-auth-cert": authority[0].read_text()}),
        )
        for transport, listener_options, node_options in TRANSPORTS:
            for mode, auth in modes:
                port, control = available_ports(2)
                listener = {
                    "name": "Server", "type": "vmess", "listen": LOOPBACK, "port": port,
                    "users": [{"username": "fixture", "uuid": UUID}],
                    "certificate": certificate.read_text(), "private-key": key.read_text(),
                } | listener_options | auth
                server = {
                    "mixed-port": control, "listeners": [listener],
                    "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                with running_service(server_binary, json.dumps(server), control, files=files):
                    # 受信证书在所有模式下都应连通，先用它等待入站就绪。
                    order = ("trusted", "absent", "untrusted")
                    for name in order:
                        proxy, = available_ports(1)
                        node = {
                            "name": "Relay", "type": "vmess", "server": LOOPBACK, "port": port,
                            "uuid": UUID, "alterId": 0, "cipher": "auto", "tls": True,
                            "servername": SERVER_NAME,
                        } | node_options | clients[name]
                        client = {
                            "mixed-port": proxy, "proxies": [node],
                            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                        }
                        with running_service(
                            reference, json.dumps(client), proxy, environment=environment,
                        ):
                            # 先经直连规则确认客户端已就绪，失败用例只探测一次。
                            wait_for_stream(proxy, ready)
                            results[f"vmess-mtls-{transport}-{mode}-{name}"] = probe(
                                proxy, origin, name == "trusted",
                            )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite vmess_mtls_inbound_expected.json.")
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
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"vmess-mtls-inbound: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
