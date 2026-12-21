"""监听地址写成主机名时与固定版对比。

固定版在监听前只把 `localhost` 换成 127.0.0.1，其他主机名在启动监听器时报错，而命名监听器的
`listen` 在配置检查时就要求 IP。用例覆盖 `bind-address`、`external-controller`、命名监听器、
`ss-config`、`vmess-config` 与顶层 `tunnels`，比较 `-t` 结果、启动后各地址是否监听，以及
控制器回显的旧式入站。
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

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "listen_hostname_expected.json"


def tcp_open(host, port):
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False


def udp_bound(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((host, port))
        except OSError:
            return True
    return False


def exercise(binary):
    from run import check_config, running_process

    results = {}

    def started(name, config, ready, probes):
        """`ready` 为控制器端口；`probes` 列出 (标签, 检查函数, 主机, 端口)。"""
        results[f"{name}-config"] = check_config(binary, json.dumps(config))["exit"]
        if results[f"{name}-config"] != 0:
            return None
        with running_process(binary, json.dumps(config), ready) as (_, _process):
            wait_for_controller(ready)
            time.sleep(0.5)
            for label, check, host, port in probes:
                results[f"{name}-{label}"] = check(host, port)
            return request(ready, "/configs")["body"]

    for label, bind in (("localhost", "localhost"), ("unresolved", "oxidepath-unresolved.invalid")):
        port, controller = available_ports(2)
        started(f"bind-address-{label}", {
            "mixed-port": port, "allow-lan": True, "bind-address": bind,
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        }, controller, [
            ("ipv4", tcp_open, LOOPBACK, port), ("ipv6", tcp_open, "::1", port),
        ])

    controller, = available_ports(1)
    config = {"external-controller": f"localhost:{controller}", "secret": SECRET}
    results["external-controller-localhost-config"] = check_config(binary, json.dumps(config))["exit"]
    with running_process(binary, json.dumps(config), controller):
        wait_for_controller(controller)
        results["external-controller-localhost-ipv6"] = tcp_open("::1", controller)

    for label, listen in (("localhost", "localhost"), ("ip6-localhost", "ip6-localhost")):
        port, = available_ports(1)
        listener = {"name": "Named", "type": "http", "listen": listen, "port": port}
        results[f"named-listen-{label}-config"] = check_config(
            binary, json.dumps({"listeners": [listener]}),
        )["exit"]

    for label, host in (("localhost", "localhost"), ("ip6-localhost", "ip6-localhost")):
        ss_port, vmess_port, controller = available_ports(3)
        body = started(f"legacy-{label}", {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "ss-config": f"ss://aes-128-gcm:legacy-hostname@{host}:{ss_port}",
            "vmess-config": f"vmess://legacy:{UUID}@{host}:{vmess_port}",
        }, controller, [
            ("ss-ipv4", tcp_open, LOOPBACK, ss_port), ("ss-ipv6", tcp_open, "::1", ss_port),
            ("vmess-ipv4", tcp_open, LOOPBACK, vmess_port),
            ("vmess-ipv6", tcp_open, "::1", vmess_port),
        ])
        results[f"legacy-{label}-controller-running"] = {
            name: body[name] != "" for name in ("ss-config", "vmess-config")
        }

    tcp_local, tcp_v6, tcp_unresolved, udp_local, tcp_empty, controller = available_ports(6, udp=True)
    started("tunnels", {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "tunnels": [
            f"tcp,localhost:{tcp_local},{LOOPBACK}:9,DIRECT",
            f"tcp,ip6-localhost:{tcp_v6},{LOOPBACK}:9,DIRECT",
            f"tcp,oxidepath-unresolved.invalid:{tcp_unresolved},{LOOPBACK}:9,DIRECT",
            f"udp,localhost:{udp_local},{LOOPBACK}:9,DIRECT",
            f"tcp,:{tcp_empty},{LOOPBACK}:9,DIRECT",
        ],
    }, controller, [
        ("tcp-localhost-ipv4", tcp_open, LOOPBACK, tcp_local),
        ("tcp-localhost-ipv6", tcp_open, "::1", tcp_local),
        ("tcp-ip6-localhost", tcp_open, "::1", tcp_v6),
        ("tcp-unresolved", tcp_open, LOOPBACK, tcp_unresolved),
        ("udp-localhost-ipv4", udp_bound, LOOPBACK, udp_local),
        ("tcp-empty-ipv4", tcp_open, LOOPBACK, tcp_empty),
        ("tcp-empty-ipv6", tcp_open, "::1", tcp_empty),
    ])
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite listen_hostname_expected.json.")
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
            print(f"listen-hostname: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
