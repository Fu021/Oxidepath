"""`GET /configs` 的完整回显与固定版对比。

覆盖默认值、fake-IP 地址池派生的 TUN IPv4 地址（顶层 `tun.inet4-address` 不被读取）、`ipv6: false`
清空 IPv6 地址、TUN 的回显型选项（GSO、端口排除、Android 与 MAC 过滤、超时、拥塞控制、文件描述符、
`recvmsgx` 等）、列表排序、`inet4-route-address` 等单独回显，`geodata-mode`、`geodata-loader` 与
`geosite-matcher` 的取值换算，命令行 `-m` 对 `geodata-mode` 的影响，`PATCH /configs` 对上述字段的整体替换，字段类型错误时的配置检查，
以及各类节点和代理组在 `GET /proxies` 中的完整视图（去掉随机 `id`）。
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import applied_configs, available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "configs_echo_expected.json"

RAW_TUN = {
    "inet4-address": ["172.19.0.1/30"], "inet6-address": ["fd00::2/126", "fd00::1/126"],
    "dns-mode": "fake-ip", "gso": True, "gso-max-size": 65536, "file-descriptor": 7, "recvmsgx": False,
    "sendmsgx": True, "processors-per-channel": 0, "loopback-address": ["10.7.0.1", "::1"],
    "exclude-src-port": [5, 3], "exclude-src-port-range": ["20:30", "10:20"], "exclude-dst-port": [9],
    "exclude-dst-port-range": ["1:2"], "endpoint-independent-nat": True, "udp-timeout": 30,
    "icmp-timeout": 20, "disable-icmp-forwarding": True, "congestion-controller": "bbr",
    "include-android-user": [10, 0], "include-package": ["b", "a"], "exclude-package": ["d", "c"],
    "include-mac-address": ["bb", "aa"], "exclude-mac-address": ["y", "x"],
    "dns-hijack": ["tcp://any:53", "0.0.0.0:53"],
    "route-address": ["10.2.0.0/16", "10.1.0.0/16", "fd01::/64"], "route-exclude-address": ["10.9.0.0/16", "10.3.0.0/16"],
    "inet4-route-address": ["10.5.0.0/16", "10.4.0.0/16"], "inet6-route-address": ["fd03::/64", "fd02::/64"],
    "inet4-route-exclude-address": ["10.7.0.0/16", "10.6.0.0/16"], "inet6-route-exclude-address": ["fd04::/64"],
    "route-address-set": ["s2", "s1"], "route-exclude-address-set": ["s4", "s3"],
}

STARTS = {
    "default": {},
    "fake-ip": {"dns": {
        "enable": True, "enhanced-mode": "fake-ip", "fake-ip-range": "10.10.0.5/8",
        "nameserver": [f"{LOOPBACK}:1"],
    }},
    "fake-ip-disabled-dns": {"dns": {"enable": False, "fake-ip-range": "10.10.0.5/8"}},
    "no-ipv6": {"ipv6": False},
    "tun-options": {"tun": RAW_TUN},
    "geodata-memc": {"geodata-mode": True, "geodata-loader": "memc", "geosite-matcher": "hybrid"},
    "geodata-standard": {"geodata-loader": "standard", "geosite-matcher": "mph"},
    "geodata-unknown": {"geodata-loader": "weird", "geosite-matcher": "weird"},
    "geodata-empty": {"geodata-loader": "", "geosite-matcher": ""},
    "geodata-integer": {"geodata-loader": 5, "geosite-matcher": 7},
}

PATCHES = [
    {"enable": False, "inet4-route-address": ["10.1.0.0/16"], "route-address": ["10.8.0.0/16"]},
    {
        "enable": False, "inet4-route-address": ["10.2.0.0/16"], "gso": True, "exclude-src-port": [2, 1],
        "include-package": ["z", "y"], "disable-icmp-forwarding": True, "file-descriptor": 3,
        "recvmsgx": False, "processors-per-channel": 4, "loopback-address": ["10.0.0.9"],
    },
]

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
SERVER = {"server": LOOPBACK, "port": 1}
PROXIES = [
    {"name": "h", "type": "http"} | SERVER,
    {"name": "hs", "type": "http", "tls": True, "username": "a", "password": "b"} | SERVER,
    {"name": "s5", "type": "socks5", "udp": True} | SERVER,
    {"name": "ss", "type": "ss", "cipher": "aes-128-gcm", "password": "x", "udp": True, "udp-over-tcp": True} | SERVER,
    {"name": "ss-obfs", "type": "ss", "cipher": "aes-128-gcm", "password": "x", "plugin": "obfs",
     "plugin-opts": {"mode": "tls"}} | SERVER,
    {"name": "ss-smux", "type": "ss", "cipher": "aes-128-gcm", "password": "x", "smux": {"enabled": True}} | SERVER,
    {"name": "ssr", "type": "ssr", "cipher": "aes-128-cfb", "password": "x", "obfs": "plain",
     "protocol": "origin"} | SERVER,
    {"name": "vm", "type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto", "udp": True} | SERVER,
    {"name": "vm-ws", "type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto", "udp": True, "xudp": True,
     "network": "ws"} | SERVER,
    {"name": "vl", "type": "vless", "uuid": UUID, "udp": True} | SERVER,
    {"name": "vl-packet", "type": "vless", "uuid": UUID, "udp": True, "packet-encoding": "packetaddr"} | SERVER,
    {"name": "tj", "type": "trojan", "password": "x", "udp": True} | SERVER,
    {"name": "hy", "type": "hysteria", "auth-str": "x", "up": 10, "down": 10} | SERVER,
    {"name": "hy2", "type": "hysteria2", "password": "x"} | SERVER,
    {"name": "tu", "type": "tuic", "uuid": UUID, "password": "x"} | SERVER,
    {"name": "wg", "type": "wireguard", "ip": "10.0.0.2", "udp": True,
     "private-key": "eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=",
     "public-key": "Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo="} | SERVER,
    {"name": "sn", "type": "snell", "psk": "x", "version": 3, "udp": True} | SERVER,
    {"name": "at", "type": "anytls", "password": "x", "udp": True} | SERVER,
    {"name": "mi", "type": "mieru", "transport": "TCP", "username": "a", "password": "b"} | SERVER,
    {"name": "sh", "type": "ssh", "username": "a", "password": "b"} | SERVER,
    {"name": "named-direct", "type": "direct"},
    {"name": "named-dns", "type": "dns"},
    {"name": "named-reject", "type": "reject"},
    {"name": "options", "type": "socks5", "tfo": True, "mptcp": True, "interface-name": "lo", "routing-mark": 5,
     "ip-version": "ipv4", "dialer-proxy": "h"} | SERVER,
]
GROUPS = [
    {"name": "sel", "type": "select", "proxies": ["h", "DIRECT"]},
    {"name": "hidden", "type": "select", "proxies": ["s5"], "hidden": True, "icon": "x.png"},
    {"name": "ut", "type": "url-test", "proxies": ["h"], "url": f"http://{LOOPBACK}:1/", "interval": 300,
     "lazy": True, "tolerance": 20},
    {"name": "fb", "type": "fallback", "proxies": ["h", "s5"], "url": f"http://{LOOPBACK}:1/", "interval": 300,
     "expected-status": "204"},
    {"name": "lb", "type": "load-balance", "proxies": ["h"], "url": f"http://{LOOPBACK}:1/", "interval": 300,
     "strategy": "round-robin"},
]

CHECKS = {
    "bad-src-port": {"tun": {"exclude-src-port": ["x"]}},
    "large-src-port": {"tun": {"exclude-src-port": [70000]}},
    "bad-loopback": {"tun": {"loopback-address": ["not-an-ip"]}},
    "bad-gso": {"tun": {"gso": "yes"}},
    "scalar-package": {"tun": {"include-package": "a"}},
    "ignored-bad-inet4": {"tun": {"inet4-address": ["not-a-cidr"]}},
    "geodata-loader-list": {"geodata-loader": ["a"]},
    "geodata-mode-string": {"geodata-mode": "true"},
}


def normalize(body, port):
    body = dict(body)
    for key in ("port", "socks-port", "redir-port", "tproxy-port", "mixed-port"):
        if body.get(key) == port:
            body[key] = "listening"
    return body


def proxy_views(proxies):
    """Drops the random `id` and reduces history entries to whether the delay was positive."""
    def history(entries):
        return [entry["delay"] > 0 for entry in entries]

    views = {}
    for name, view in sorted(proxies.items()):
        view.pop("id", None)
        view["history"] = history(view.get("history") or [])
        view["extra"] = {
            url: {"alive": record["alive"], "history": history(record.get("history") or [])}
            for url, record in (view.get("extra") or {}).items()
        }
        views[f"proxy-{name}"] = view
    return views


def start(binary, extra, arguments=()):
    from run import running_process

    controller, mixed = available_ports(2)
    config = {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "log-level": "silent",
        "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
    } | extra
    return controller, mixed, running_process(binary, json.dumps(config), mixed, extra_args=arguments)


def exercise(binary):
    from run import check_config

    results = {}
    for name, extra in STARTS.items():
        controller, mixed, process = start(binary, extra)
        with process:
            wait_for_controller(controller)
            results[name] = normalize(applied_configs(controller), mixed)
    for name, extra in {"flag-m": {}, "flag-m-config-false": {"geodata-mode": False}}.items():
        controller, mixed, process = start(binary, extra, ["-m"])
        with process:
            wait_for_controller(controller)
            results[name] = applied_configs(controller)["geodata-mode"]
    controller, mixed, process = start(binary, {"proxies": PROXIES, "proxy-groups": GROUPS})
    with process:
        wait_for_controller(controller)
        previous = None
        for _ in range(50):
            time.sleep(0.2)
            current = proxy_views(request(controller, "/proxies")["body"]["proxies"])
            if current == previous:
                break
            previous = current
        results.update(current)
    controller, mixed, process = start(binary, {})
    with process:
        wait_for_controller(controller)
        applied_configs(controller)
        for index, tun in enumerate(PATCHES):
            status = request(controller, "/configs", "PATCH", value={"tun": tun})["status"]
            results[f"patch-{index}"] = [status, request(controller, "/configs")["body"]["tun"]]
    for name, extra in CHECKS.items():
        results[f"check-{name}"] = check_config(binary, json.dumps({"rules": ["MATCH,DIRECT"]} | extra))["exit"]
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite configs_echo_expected.json.")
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
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {json.dumps(expected.get(key), sort_keys=True)}")
                print(f"{' ' * len(key)}  got      {json.dumps(actual.get(key), sort_keys=True)}")
            if failures:
                raise SystemExit(1)
            print(f"configs-echo: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
