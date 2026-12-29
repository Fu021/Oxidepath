"""配置检查、启动和重载都只接受官方拼写指定的 CA，另一种拼写只提示。"""

import argparse
import json
from pathlib import Path
import tempfile

from controller_cases import LOOPBACK, SECRET, request
from dns_cases import dns_query
from dot_cases import tls_upstream
from reload_cases import available_ports, wait_for_controller
from run import check_config, install_reference, running_service
from tls_fixtures import certificate_authority, issue_certificate


OFFICIAL = "custom-certifactes"
IGNORED = "custom-certificates"
WARNING = "Ignoring tls.custom-certificates. Use tls.custom-certifactes"
MARKER = "unused-certificate-marker"


def check_log(root, warnings):
    logs = (root / "proxy.log").read_text(encoding="utf-8")
    assert logs.count(WARNING) == warnings, (logs.count(WARNING), warnings)
    assert MARKER not in logs and "BEGIN CERTIFICATE" not in logs


def check_trust(port, name, trusted):
    answer = dns_query(port, "forward.test.", "A", "tcp")
    assert answer["flags"] == ("8580" if trusted else "8102"), (name, answer["flags"])
    assert bool(answer["answers"]) == trusted, name


def exercise(binary, reference):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        authority = certificate_authority(root)
        cert, key = issue_certificate(
            root, authority, "oxidepath", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        ca = [authority[0].read_text(encoding="utf-8")]
        # 顺序包含生效后撤销，以及两种键顺序。不能把新键的证书合并进旧键。
        cases = {
            "none": ({}, False),
            "ignored": ({IGNORED: ca}, False),
            "official": ({OFFICIAL: ca}, True),
            "revoked": ({}, False),
            "official-first": ({OFFICIAL: [], IGNORED: ca}, False),
            "official-last": ({IGNORED: ca, OFFICIAL: []}, False),
            "official-null": ({OFFICIAL: None, IGNORED: ca}, False),
            "official-invalid": ({OFFICIAL: ["invalid"], IGNORED: ca}, False),
            "ignored-empty": ({OFFICIAL: ca, IGNORED: []}, True),
            "ignored-null": ({IGNORED: None}, False),
            "ignored-value": ({IGNORED: [MARKER]}, False),
            "ignored-type": ({IGNORED: MARKER}, False),
            "both-ignored-type": ({IGNORED: MARKER, OFFICIAL: []}, False),
            "official-type": ({OFFICIAL: "not a list"}, False),
        }
        with tls_upstream(cert, key) as upstream:
            ctrl, port = available_ports(2)
            base = {
                "external-controller": f"{LOOPBACK}:{ctrl}", "secret": SECRET,
                "dns": {"enable": True, "listen": f"{LOOPBACK}:{port}",
                        "nameserver": [f"tls://{LOOPBACK}:{upstream.server_address[1]}"]},
                "rules": ["MATCH,DIRECT"],
            }
            for name in ("ignored", "official"):
                tls, trusted = cases[name]
                with running_service(binary, json.dumps(dict(base, tls=tls)), port) as service:
                    wait_for_controller(ctrl)
                    check_trust(port, name, trusted)
                    check_log(service, int(not reference and IGNORED in tls))
            with running_service(binary, json.dumps(base), port) as service:
                wait_for_controller(ctrl)
                warnings = 0
                for name, (tls, trusted) in cases.items():
                    config = json.dumps(dict(base, tls=tls))
                    warn = not reference and IGNORED in tls
                    invalid = name == "official-type"
                    checked = check_config(binary, config, diagnostic=WARNING)
                    assert checked == {"exit": int(invalid), "diagnostic": warn}, (name, checked)
                    result = request(ctrl, "/configs", method="PUT", value={"payload": config})
                    assert result["status"] == (400 if invalid else 204), (name, result["status"])
                    check_trust(port, name, trusted)
                    warnings += int(warn)
                    check_log(service, warnings)
    print(json.dumps({"reference": reference, "cases": len(cases), "warnings": warnings}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not (args.candidate or args.reference_archive):
        parser.error("请提供 --candidate 或 --reference-archive")
    if args.reference_archive:
        with tempfile.TemporaryDirectory() as directory:
            exercise(install_reference(args.reference_archive, Path(directory)), True)
    if args.candidate:
        exercise(args.candidate.resolve(strict=True), False)


if __name__ == "__main__":
    main()
