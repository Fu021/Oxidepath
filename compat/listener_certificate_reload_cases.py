"""命名监听器证书文件更新与固定版对比。

HTTP、Trojan、VMess、AnyTLS、VLESS 和 TrustTunnel 监听器以配置目录内的文件提供证书和私钥。服务启动后依次替换文件，检查之后的握手收到哪张
证书：完整替换为新证书对、证书写成无效内容、只替换证书而私钥不匹配、随后补上匹配的私钥。
另比较内联 PEM 的监听器在文件变化后保持原证书。
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "listener_certificate_reload_expected.json"
PASSWORD = "oxidepath-certificate-reload"
SETTLE = 1.5

LISTENERS = {
    "http": {},
    "trojan": {"users": [{"username": "fixture", "password": PASSWORD}]},
    "vmess": {"users": [{"username": "fixture", "uuid": UUID}]},
    "anytls": {"users": {"fixture": PASSWORD}},
    "vless": {"users": [{"username": "fixture", "uuid": UUID}]},
    "trusttunnel": {"users": [{"username": "fixture", "password": PASSWORD}]},
}


def fingerprint(port):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    deadline = time.monotonic() + TIMEOUT
    while True:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=2) as raw:
                with context.wrap_socket(raw, server_hostname="reload.test") as secured:
                    return hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()
        except (OSError, ssl.SSLError):
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.1)


def exercise(binary):
    from run import running_service

    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        pairs = {
            label: issue_certificate(
                directory, authority, f"reload-{label}",
                "subjectAltName=DNS:reload.test\nextendedKeyUsage=serverAuth\n",
            )
            for label in ("a", "b", "c")
        }

        def name(digest):
            for label, (certificate, _) in pairs.items():
                der = ssl.PEM_cert_to_DER_cert(certificate.read_text())
                if hashlib.sha256(der).hexdigest() == digest:
                    return label
            return digest

        for protocol, options in LISTENERS.items():
            port, control = available_ports(2)
            listener = {
                "name": "Server", "type": protocol, "listen": LOOPBACK, "port": port,
                "certificate": "cert.pem", "private-key": "key.pem",
            } | options
            inline_port, = available_ports(1)
            inline = listener | {
                "name": "Inline", "port": inline_port,
                "certificate": pairs["a"][0].read_text(), "private-key": pairs["a"][1].read_text(),
            }
            config = {"mixed-port": control, "listeners": [listener, inline], "rules": ["MATCH,DIRECT"]}
            files = {"cert.pem": pairs["a"][0].read_bytes(), "key.pem": pairs["a"][1].read_bytes()}
            prefix = f"{protocol}-certificate-reload"
            with running_service(binary, json.dumps(config), control, files=files) as service:
                observed = [name(fingerprint(port))]

                def write(certificate=None, key=None):
                    if certificate is not None:
                        (service / "cert.pem").write_bytes(certificate)
                    if key is not None:
                        (service / "key.pem").write_bytes(key)
                    time.sleep(SETTLE)
                    # The first handshake after the change may still see the old pair.
                    fingerprint(port)
                    time.sleep(SETTLE)
                    observed.append(name(fingerprint(port)))

                write(pairs["b"][0].read_bytes(), pairs["b"][1].read_bytes())
                write(b"not a certificate\n")
                write(pairs["c"][0].read_bytes())
                write(key=pairs["c"][1].read_bytes())
                results[f"{prefix}-sequence"] = observed
                results[f"{prefix}-inline"] = name(fingerprint(inline_port))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite listener_certificate_reload_expected.json.")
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
            print(f"listener-certificate-reload: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
