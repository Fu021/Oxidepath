"""顶层旧式入站的多地址监听与固定版对比。

`ss-config`、`vmess-config` 和 `tuic-server.listen` 写成逗号分隔、IP 各不相同的 `host:port`
列表。被测程序与固定版分别作服务端，固定版出站经列表中的每个地址转发 TCP，比较各地址能否
连通、未列出的地址与端口组合是否关闭，以及控制器 `/configs` 回显的 `Listen`。另让列表中的后一个
地址已被占用，比较前一个地址在启动后、`PATCH /configs` 换到新地址后和换回原地址后能否转发，以及
控制器回显。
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

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request  # noqa: E402
from reload_cases import applied_configs, available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "legacy_addresses_expected.json"
SS_PASSWORD = "legacy-addresses-password"
TUIC_UUID = "b9552a42-e1e7-4b7a-b749-37920f430ee8"
TUIC_PASSWORD = "legacy-addresses-tuic"
SNI = "legacy-addresses.test"
TARGET = "legacy-addresses-origin.invalid"
SECOND = "127.0.0.2"


def bracket(host):
    return f"[{host}]" if ":" in host else host


def tcp_open(host, port):
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False


def exercise(server_binary, reference):
    from run import running_service

    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin() as ready,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "legacy-addresses",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        ss_ports = available_ports(3)
        vmess_ports = available_ports(2)
        tuic_ports = available_ports(2, udp=True)
        controller, = available_ports(1)
        ss_hosts = list(zip((LOOPBACK, SECOND, "::1"), ss_ports))
        vmess_hosts = list(zip((LOOPBACK, "::1"), vmess_ports))
        tuic_hosts = list(zip((SECOND, "::1"), tuic_ports))
        listen = lambda hosts: ",".join(f"{bracket(host)}:{port}" for host, port in hosts)
        server = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "ss-config": f"ss://aes-128-gcm:{SS_PASSWORD}@{listen(ss_hosts)}",
            "vmess-config": f"vmess://legacy:{UUID}@{listen(vmess_hosts)}",
            "tuic-server": {
                "enable": True, "listen": listen(tuic_hosts),
                "users": {TUIC_UUID: TUIC_PASSWORD},
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            },
            "hosts": {TARGET: LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        nodes = {
            "ss": ({"type": "ss", "cipher": "aes-128-gcm", "password": SS_PASSWORD}, ss_hosts),
            "vmess": ({"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto"}, vmess_hosts),
            "tuic": ({"type": "tuic", "uuid": TUIC_UUID, "password": TUIC_PASSWORD, "sni": SNI},
                     tuic_hosts),
        }
        environment = {"SSL_CERT_FILE": str(authority[0])}
        with running_service(server_binary, json.dumps(server), controller):
            wait_for_controller(controller)
            body = applied_configs(controller)
            ports = {str(port): f"port{index}" for index, port in enumerate((*ss_ports, *vmess_ports, *tuic_ports))}

            def placeholders(text):
                # 端口每次运行都不同，替换为占位名后比较。
                for port, name in ports.items():
                    text = text.replace(f":{port}", f":{name}")
                return text

            results["controller-ss-config-listen"] = placeholders(json.loads(body["ss-config"])["Listen"])
            results["controller-vmess-config-listen"] = placeholders(
                json.loads(body["vmess-config"])["Listen"],
            )
            results["controller-tuic-server-listen"] = placeholders(body["tuic-server"]["listen"])
            results["closed-ss-port-on-other-address"] = tcp_open(LOOPBACK, ss_ports[1])
            results["closed-vmess-port-on-other-address"] = tcp_open(SECOND, vmess_ports[0])
            for protocol, (node, hosts) in nodes.items():
                for host, port in hosts:
                    results[f"{protocol}-{host}"] = relayed(reference, node, host, port, environment, ready, origin)
        results |= exercise_partial(server_binary, reference, certificate, key, environment, ready, origin)
    return results


def relayed(reference, node, host, port, environment, ready, origin, timeout=TIMEOUT):
    from run import running_service

    proxy, = available_ports(1)
    client = {
        "mixed-port": proxy,
        "proxies": [node | {"name": "Relay", "server": host, "port": port}],
        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
    }
    with running_service(reference, json.dumps(client), proxy, environment=environment):
        wait_for_stream(proxy, ready)
        deadline = time.monotonic() + timeout
        while True:
            try:
                passed = stream_probe(proxy, TARGET, origin, b"legacy", timeout=2)
            except (ConnectionError, TimeoutError, OSError):
                passed = False
            if passed or time.monotonic() >= deadline:
                return passed
            time.sleep(0.1)


def exercise_partial(server_binary, reference, certificate, key, environment, ready, origin):
    """列表中后一个地址已被占用时，前一个地址的监听在启动和 PATCH 换地址后是否仍在转发。"""
    from run import running_service

    results = {}
    tuic_base = {"enable": True, "users": {TUIC_UUID: TUIC_PASSWORD},
                 "certificate": certificate.read_text(), "private-key": key.read_text()}
    protocols = {
        "ss": ("ss-config", lambda listen: f"ss://aes-128-gcm:{SS_PASSWORD}@{listen}",
               {"type": "ss", "cipher": "aes-128-gcm", "password": SS_PASSWORD}, socket.SOCK_STREAM),
        "vmess": ("vmess-config", lambda listen: f"vmess://legacy:{UUID}@{listen}",
                  {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto"}, socket.SOCK_STREAM),
        "tuic": ("tuic-server", lambda listen: tuic_base | {"listen": listen},
                 {"type": "tuic", "uuid": TUIC_UUID, "password": TUIC_PASSWORD, "sni": SNI}, socket.SOCK_DGRAM),
    }
    for protocol, (field, value, node, kind) in protocols.items():
        first, busy, moved, controller = available_ports(4, udp=True)
        with socket.socket(socket.AF_INET, kind) as holder:
            holder.bind((LOOPBACK, busy))
            if kind == socket.SOCK_STREAM:
                holder.listen()
            server = {
                "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                field: value(f"{LOOPBACK}:{first},{LOOPBACK}:{busy}"),
                "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
            }

            def echoed():
                body = request(controller, "/configs")["body"][field]
                listen = body.get("listen", "") if protocol == "tuic" else json.loads(body)["Listen"] if body else ""
                return listen.replace(str(first), "first").replace(str(moved), "moved")

            with running_service(server_binary, json.dumps(server), controller):
                wait_for_controller(controller)
                applied_configs(controller)
                prefix = f"partial-{protocol}"
                results[f"{prefix}-controller"] = echoed()
                # 固定版 VMess 留下的前序地址收到连接时进程崩溃，不连这个地址。
                if protocol != "vmess":
                    results[f"{prefix}-first"] = relayed(reference, node, LOOPBACK, first, environment, ready,
                                                         origin, 3)
                patch = request(controller, "/configs", "PATCH", value={field: value(f"{LOOPBACK}:{moved}")})
                results[f"{prefix}-patch-status"] = patch["status"]
                time.sleep(0.5)
                results[f"{prefix}-patched-controller"] = echoed()
                results[f"{prefix}-patched-moved"] = relayed(reference, node, LOOPBACK, moved, environment, ready,
                                                             origin, 3)
                if protocol != "vmess":
                    results[f"{prefix}-patched-first"] = relayed(reference, node, LOOPBACK, first, environment,
                                                                 ready, origin, 3)
                patch = request(controller, "/configs", "PATCH", value={field: value(f"{LOOPBACK}:{first}")})
                time.sleep(0.5)
                results[f"{prefix}-restored-controller"] = echoed()
                results[f"{prefix}-restored-moved"] = relayed(reference, node, LOOPBACK, moved, environment, ready,
                                                              origin, 3)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite legacy_addresses_expected.json.")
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
            print(f"legacy-addresses: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
