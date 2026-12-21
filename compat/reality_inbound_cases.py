"""REALITY 包装的 Trojan、VMess、HTTP、SOCKS 和混合入站与固定版对比。

被测程序与固定版分别作入站，客户端始终是固定版出站。Trojan 和 VMess 比较 TCP 与 gRPC
的认证连接、TCP 回显、UDP 往返和错误 short-id 的拒绝。HTTP、SOCKS 和混合入站的固定版
出站没有 REALITY，比较未认证 TLS 客户端被转交给伪装站点的结果。另比较 REALITY 与证书、
客户端证书认证同时配置，以及私钥无效时的配置检查和监听器是否启动；不带 REALITY 时，
比较只配置客户端证书认证、没有服务端证书的监听器。
"""

import argparse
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
from reality_cases import COVER_NAME, SHORT_ID, TARGET, cover_site, keypair  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream  # noqa: E402
from trojan_transport_cases import rejected  # noqa: E402
from udp_cases import round_trip, udp_socket  # noqa: E402
from vless_reality_inbound_cases import transparent_cover  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "reality_inbound_expected.json"
PASSWORD = "oxidepath-reality-inbound"


def listening(port):
    try:
        with socket.create_connection((LOOPBACK, port), timeout=1):
            return True
    except OSError:
        return False


def started(binary, listener, files):
    """固定版对互斥的安全选项只在启动监听器时报错，从控制器就绪后看端口是否打开。"""
    from run import running_process

    controller, = available_ports(1)
    config = {"external-controller": f"{LOOPBACK}:{controller}", "listeners": [listener]}
    with running_process(binary, json.dumps(config), controller, files):
        time.sleep(0.5)
        return listening(listener["port"])


def exercise(server_binary, reference):
    from run import check_config, running_service, socks_address

    results = {}
    private, public = keypair()
    with (
        cover_site() as (cover, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as receiver,
    ):
        trust = {"SSL_CERT_FILE": str(authority)}
        files = {"cert.pem": Path(certificate).read_bytes(), "key.pem": Path(key).read_bytes()}
        address = socks_address(*receiver.getsockname())
        server_reality = {
            "dest": f"{LOOPBACK}:{cover.server_address[1]}", "private-key": private,
            "short-id": [SHORT_ID], "server-names": [COVER_NAME],
        }
        reality = {"public-key": public, "short-id": SHORT_ID}
        for protocol, credentials, settings in (
            ("vmess", {"uuid": UUID}, {
                "tls": True, "servername": COVER_NAME, "alterId": 0, "cipher": "aes-128-gcm",
            }),
            ("trojan", {"password": PASSWORD}, {"sni": COVER_NAME}),
        ):
            for network in ("tcp", "grpc"):
                upstream, proxy = available_ports(2)
                listener = {
                    "name": "Server", "type": protocol, "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": "fixture"} | credentials], "reality-config": server_reality,
                }
                node = {
                    "name": "Relay", "type": protocol, "server": LOOPBACK, "port": upstream, "udp": True,
                    "client-fingerprint": "chrome", "reality-opts": reality, "network": network,
                } | credentials | settings
                if network == "grpc":
                    listener["grpc-service-name"] = "Tunnel"
                    node["grpc-opts"] = {"grpc-service-name": "Tunnel"}
                server = {
                    "listeners": [listener], "hosts": {TARGET: LOOPBACK},
                    "rules": [f"DST-PORT,{cover.server_address[1]},DIRECT", "MATCH,DIRECT"],
                }
                client = {"mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
                with running_service(server_binary, json.dumps(server), upstream):
                    if network == "tcp":
                        results[f"{protocol}-fallback"] = [
                            *transparent_cover(upstream, authority, COVER_NAME),
                            cover.requests.get(timeout=TIMEOUT),
                        ]
                    for label, options in (
                        ("standard", {}),
                        ("wrong-short-id", {"reality-opts": reality | {"short-id": "bad0"}}),
                    ):
                        prefix = f"{protocol}-{network}-{label}"
                        config = client | {"proxies": [node | options]}
                        with (
                            running_service(reference, json.dumps(config), proxy, environment=trust),
                            udp_socket(timeout=TIMEOUT) as sender,
                        ):
                            wait_for_stream(proxy, ready)
                            if label.startswith("wrong-"):
                                results[f"{prefix}-rejected"] = rejected(proxy, TARGET, origin)
                                continue
                            results[f"{prefix}-tcp"] = stream_probe(
                                proxy, TARGET, origin, b"reality-inbound" * 2048,
                            )
                            try:
                                results[f"{prefix}-udp"] = bool(round_trip(sender, proxy, receiver, address, address))
                            except (OSError, AssertionError):
                                results[f"{prefix}-udp"] = False
        for protocol in ("http", "socks", "mixed"):
            upstream, = available_ports(1)
            listener = {
                "name": "Server", "type": protocol, "listen": LOOPBACK, "port": upstream,
                "reality-config": server_reality,
            }
            server = {"listeners": [listener], "rules": ["MATCH,DIRECT"]}
            with running_service(server_binary, json.dumps(server), upstream):
                results[f"{protocol}-fallback"] = [
                    *transparent_cover(upstream, authority, COVER_NAME),
                    cover.requests.get(timeout=TIMEOUT),
                ]
        for protocol, credentials in (
            ("trojan", {"users": [{"username": "fixture", "password": PASSWORD}]}),
            ("vmess", {"users": [{"username": "fixture", "uuid": UUID}]}),
            ("http", {}), ("socks", {}), ("mixed", {}),
        ):
            upstream, = available_ports(1)
            base = {
                "name": "Server", "type": protocol, "listen": LOOPBACK, "port": upstream,
                "reality-config": server_reality,
            } | credentials
            for label, options in (
                ("valid", {}),
                ("certificate", {"certificate": "cert.pem", "private-key": "key.pem"}),
                ("client-auth", {"client-auth-type": "require-and-verify", "client-auth-cert": "cert.pem"}),
                ("invalid-key", {"reality-config": server_reality | {"private-key": "invalid!"}}),
            ):
                listener = base | options
                prefix = f"{protocol}-conflict-{label}"
                results[f"{prefix}-config"] = check_config(
                    server_binary, json.dumps({"listeners": [listener]}), files=files,
                )["exit"]
                if results[f"{prefix}-config"] == 0:
                    results[f"{prefix}-started"] = started(server_binary, listener, files)
        for protocol, credentials in (
            ("trojan", {"users": [{"username": "fixture", "password": PASSWORD}]}),
            ("vmess", {"users": [{"username": "fixture", "uuid": UUID}]}),
            ("vless", {"users": [{"username": "fixture", "uuid": UUID}]}),
            ("http", {}), ("socks", {}), ("mixed", {}),
        ):
            upstream, = available_ports(1)
            base = {"name": "Server", "type": protocol, "listen": LOOPBACK, "port": upstream} | credentials
            for label, options in (
                ("plain", {}),
                ("request", {"client-auth-type": "request"}),
                ("verify", {"client-auth-cert": "cert.pem"}),
                ("unknown-type", {"client-auth-type": "unknown"}),
            ):
                listener = base | options
                prefix = f"{protocol}-client-auth-without-certificate-{label}"
                results[f"{prefix}-config"] = check_config(
                    server_binary, json.dumps({"listeners": [listener]}), files=files,
                )["exit"]
                if results[f"{prefix}-config"] == 0:
                    results[f"{prefix}-started"] = started(server_binary, listener, files)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite reality_inbound_expected.json.")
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
            print(f"reality-inbound: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
