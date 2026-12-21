"""出站 TLS 的根证书来源，与固定版对比。

Trojan 节点以本进程自己的 Trojan 入站为服务器，入站证书由临时 CA 签发，节点不跳过校验。用例改变
`SSL_CERT_FILE`、`SSL_CERT_DIR`、`DISABLE_SYSTEM_CA`、`DISABLE_EMBED_CA` 和 `tls.custom-certifactes`，
比较经该节点能否到达回显源站。固定版的信任池是系统根证书（受 `SSL_CERT_FILE`/`SSL_CERT_DIR` 影响）、
内嵌 Mozilla 根证书与自定义证书的并集，两个开关按 Go `strconv.ParseBool` 解析，无法解析时视为未设置。
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reload_cases import available_ports  # noqa: E402
from run import LOOPBACK, install_reference, running_process  # noqa: E402
from self_listener_cases import tcp_echo, tcp_round_trip  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "ca_pool_expected.json"
PASSWORD = "ca-pool-password"

# 名称 -> (环境变量, 是否把 CA 写入 tls.custom-certifactes)
CASES = {
    "untrusted": ({}, False),
    "cert-file": ({"SSL_CERT_FILE": "{file}"}, False),
    "cert-dir": ({"SSL_CERT_DIR": "{dir}"}, False),
    "cert-file-no-system": ({"SSL_CERT_FILE": "{file}", "DISABLE_SYSTEM_CA": "true"}, False),
    "cert-file-no-system-1": ({"SSL_CERT_FILE": "{file}", "DISABLE_SYSTEM_CA": "1"}, False),
    "cert-file-no-system-T": ({"SSL_CERT_FILE": "{file}", "DISABLE_SYSTEM_CA": "T"}, False),
    "cert-file-no-system-yes": ({"SSL_CERT_FILE": "{file}", "DISABLE_SYSTEM_CA": "yes"}, False),
    "cert-file-no-system-false": ({"SSL_CERT_FILE": "{file}", "DISABLE_SYSTEM_CA": "false"}, False),
    "cert-file-no-embed": ({"SSL_CERT_FILE": "{file}", "DISABLE_EMBED_CA": "true"}, False),
    "custom": ({}, True),
    "custom-no-system-no-embed": ({"DISABLE_SYSTEM_CA": "true", "DISABLE_EMBED_CA": "true"}, True),
}


def exercise(binary):
    echo = tcp_echo()
    port = echo.getsockname()[1]
    results = {}
    try:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            authority = certificate_authority(directory)
            certificate, key = issue_certificate(
                directory, authority, "ca-pool", "subjectAltName=DNS:ca-pool.test\nextendedKeyUsage=serverAuth\n",
            )
            cert_dir = directory / "certs"
            cert_dir.mkdir()
            shutil.copy(authority[0], cert_dir / "authority.pem")
            for name, (environment, custom) in CASES.items():
                ready, server, entry = available_ports(3)
                config = {
                    "mixed-port": ready, "log-level": "silent",
                    "hosts": {"ca-pool.test": LOOPBACK},
                    "listeners": [
                        {"name": "trojan-in", "type": "trojan", "listen": LOOPBACK, "port": server,
                         "users": [{"username": "u", "password": PASSWORD}],
                         "certificate": certificate.read_text(), "private-key": key.read_text()},
                        {"name": "entry", "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": "node"},
                    ],
                    "proxies": [{"name": "node", "type": "trojan", "server": "ca-pool.test", "port": server,
                                 "password": PASSWORD, "udp": False}],
                    "rules": ["IN-NAME,trojan-in,DIRECT", "MATCH,REJECT"],
                }
                if custom:
                    config["tls"] = {"custom-certifactes": [authority[0].read_text()]}
                env = {key: value.format(file=authority[0], dir=cert_dir) for key, value in environment.items()}
                with running_process(binary, json.dumps(config), ready, environment=env):
                    deadline = time.monotonic() + 3
                    while not (reached := tcp_round_trip(entry, port)) and time.monotonic() < deadline:
                        time.sleep(0.2)
                    results[name] = reached
    finally:
        echo.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite ca_pool_expected.json.")
    args = parser.parse_args()
    for variable in ("SSL_CERT_FILE", "SSL_CERT_DIR", "DISABLE_SYSTEM_CA", "DISABLE_EMBED_CA"):
        os.environ.pop(variable, None)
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
            print(f"ca-pool: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
