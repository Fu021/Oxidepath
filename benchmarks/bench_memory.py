#!/usr/bin/env python3
"""用同一份配置比较固定版 mihomo、meow-rs 与各 Oxidepath 构建的常驻内存。

规则场景使用固定随机种子生成的规则集与节点，记录空闲、1,000 条连接、下载、断开以及连续重载后的 RSS 和匿名内存。
连接场景经每种协议保持 500 条空闲连接，各方都跳过证书校验，按匿名内存的增量计算每条连接的开销。只在 Linux 上运行，读取 `smaps_rollup`。
"""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import random
import re
import resource
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))

from anytls_cases import server_credentials  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from run import install_reference, running_process  # noqa: E402

LOOPBACK = "127.0.0.1"
UUID = "6b0c2b7e-0f7a-4a5d-9a53-3a1f1d0c0001"
CONNECTIONS = 1000
TUNNELS = 500
DOWNLOAD = 2_000_000
# meow-rs 的入站默认只接受 256 条并发连接；Oxidepath alpha.3 会拒绝未知字段，因此只传给 meow-rs。
EXTRA = {"meow": {"max-connections": 0}}


def memory(pid):
    rollup = dict(re.findall(r"(\w+):\s+(\d+) kB", Path(f"/proc/{pid}/smaps_rollup").read_text()))
    status = Path(f"/proc/{pid}/status").read_text()
    return {
        "rss_mib": round(int(rollup["Rss"]) / 1024, 1),
        "anonymous_mib": round(int(rollup["Anonymous"]) / 1024, 1),
        "peak_rss_mib": round(int(re.search(r"VmHWM:\s+(\d+)", status)[1]) / 1024, 1),
    }


def rule_files():
    generator = random.Random(1)

    def domain():
        label = "".join(generator.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(generator.randint(5, 14)))
        return f"{label}.{generator.choice(['com', 'net', 'org', 'cn', 'io'])}"

    def network():
        return f"{generator.randint(1, 126)}.{generator.randint(0, 255)}.{generator.randint(0, 255)}.0/24"

    lists = {
        "domain": [f"'+.{domain()}'" for _ in range(100_000)],
        "ipcidr": [f"'{network()}'" for _ in range(20_000)],
        "classical": [f"DOMAIN-SUFFIX,{domain()}" for _ in range(20_000)],
    }
    return {f"{name}.yaml": "payload:\n" + "".join(f"  - {entry}\n" for entry in entries) for name, entries in lists.items()}


def nodes(count):
    result = []
    for index in range(count):
        kind = ("anytls", "trojan", "vmess", "vless", "ss", "hysteria2")[index % 6]
        node = {"name": f"n{index}", "type": kind, "server": f"203.0.113.{index % 250 + 1}", "port": 443}
        if kind in ("anytls", "trojan", "hysteria2"):
            node |= {"password": f"p{index}", "sni": "node.example"}
        if kind in ("vmess", "vless"):
            node |= {"uuid": UUID, "tls": True, "servername": "node.example"}
        if kind == "vmess":
            node |= {"alterId": 0, "cipher": "auto"}
        if kind == "ss":
            node |= {"cipher": "aes-128-gcm", "password": "x"}
        elif kind != "hysteria2":
            node["client-fingerprint"] = "chrome"
        result.append(node)
    return result


def scenarios(geosite):
    files = rule_files()
    providers = {name: {"type": "file", "behavior": name, "path": f"./{name}.yaml"} for name in ("domain", "ipcidr", "classical")}
    rules = ["RULE-SET,domain,DIRECT", "RULE-SET,ipcidr,DIRECT,no-resolve", "RULE-SET,classical,DIRECT"]
    group = {"proxies": nodes(300), "proxy-groups": [{"name": "g", "type": "select", "proxies": [f"n{index}" for index in range(300)]}]}
    result = {
        "minimal": ({}, {}),
        "nodes": (group | {"rules": ["MATCH,g"]}, {}),
        "providers": ({"rule-providers": providers, "rules": rules + ["MATCH,DIRECT"]}, files),
    }
    sites, data = [], {}
    if geosite is not None:
        sites = [f"GEOSITE,{name}" for name in ("cn,DIRECT", "geolocation-!cn,DIRECT", "category-ads-all,REJECT", "google,DIRECT")]
        data = {"geosite.dat": geosite.read_bytes()}
        result["geosite"] = ({"geodata-mode": True, "rules": sites + ["MATCH,DIRECT"]}, data)
    result["all"] = (
        group
        | {
            "geodata-mode": True,
            "dns": {"enable": True, "enhanced-mode": "fake-ip", "nameserver": [f"{LOOPBACK}:9"]},
            "rule-providers": providers,
            "rules": ["IP-CIDR,127.0.0.0/8,DIRECT"] + sites + rules + ["MATCH,g"],
        },
        files | data,
    )
    return result


def serve(connection):
    """按四字节长度前缀返回数据，连接保持到客户端关闭。"""
    block = b"x" * 65536
    with connection:
        try:
            while header := connection.recv(4, socket.MSG_WAITALL):
                remaining = struct.unpack("!I", header)[0]
                while remaining:
                    count = min(remaining, len(block))
                    connection.sendall(block[:count])
                    remaining -= count
        except (OSError, struct.error):
            pass


def origin():
    listener = socket.create_server((LOOPBACK, 0), backlog=2048)

    def accept():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            Thread(target=serve, args=(connection,), daemon=True).start()

    Thread(target=accept, daemon=True).start()
    return listener


def connect(proxy, port):
    client = socket.create_connection((LOOPBACK, proxy), timeout=30)
    client.sendall(b"\x05\x01\x00")
    assert client.recv(2) == b"\x05\x00"
    client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + port.to_bytes(2, "big"))
    assert client.recv(10)[:2] == b"\x05\x00"
    return client


def download(client, size):
    client.sendall(struct.pack("!I", size))
    while size:
        chunk = client.recv(min(65536, size))
        assert chunk
        size -= len(chunk)


def warm_up(proxy, port):
    """端口开始监听后配置可能仍在应用，早到的连接会被关闭，因此重试到连续成功为止。"""
    deadline = time.monotonic() + 15
    passed = 0
    while passed < 5:
        time.sleep(0.5)
        try:
            with connect(proxy, port) as client:
                download(client, 1000)
            passed += 1
        except (AssertionError, OSError):
            passed = 0
            if time.monotonic() > deadline:
                raise


def measure_scenario(binary, config, files, load, extra):
    proxy, controller = available_ports(2)
    config = extra | {"mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}"} | config
    samples = {}
    with origin() as server, running_process(binary, json.dumps(config), proxy, files) as (directory, process):
        time.sleep(8)
        samples["idle"] = memory(process.pid)
        if load:
            port = server.getsockname()[1]
            clients = [connect(proxy, port) for _ in range(CONNECTIONS)]
            time.sleep(2)
            samples["connected"] = memory(process.pid)
            for start in range(0, CONNECTIONS, 100):
                threads = [Thread(target=download, args=(client, DOWNLOAD)) for client in clients[start:start + 100]]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
            samples["downloaded"] = memory(process.pid)
            for client in clients:
                client.close()
            time.sleep(28)
            samples["disconnected"] = memory(process.pid)
            for count in range(1, 11):
                request = urllib.request.Request(
                    f"http://{LOOPBACK}:{controller}/configs?force=true", data=json.dumps({"path": str(directory / "config.yaml")}).encode(),
                    headers={"Content-Type": "application/json"}, method="PUT",
                )
                urllib.request.urlopen(request, timeout=60).read()
                time.sleep(3)
                if count in (1, 10):
                    samples[f"reloaded-{count}"] = memory(process.pid)
    return samples


def measure_tunnels(binary, reference, protocol, credentials, extra):
    _, certificate, private_key = credentials
    server, server_mixed, proxy = available_ports(3)
    listener = {
        "name": "server", "type": protocol, "listen": LOOPBACK, "port": server,
        "certificate": certificate.read_text(), "private-key": private_key.read_text(),
    } | {
        "direct": {},
        "anytls": {"users": {"u": "p"}},
        "trojan": {"users": [{"username": "u", "password": "p"}]},
        "vless": {"users": [{"username": "u", "uuid": UUID}]},
        "hysteria2": {"users": {"u": "p"}},
    }[protocol]
    node = {
        "name": "node", "type": protocol, "server": LOOPBACK, "port": server, "password": "p", "uuid": UUID,
        "tls": True, "sni": "anytls.test", "servername": "anytls.test", "skip-cert-verify": True,
    }
    if protocol == "direct":
        node = {"name": "node", "type": "direct"}
    service = {"mixed-port": server_mixed, "listeners": [] if protocol == "direct" else [listener], "rules": ["MATCH,DIRECT"]}
    config = extra | {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,node"]}
    with origin() as target, running_process(reference, json.dumps(service), server_mixed), running_process(
        binary, json.dumps(config), proxy
    ) as (_, process):
        port = target.getsockname()[1]
        warm_up(proxy, port)
        time.sleep(1)
        before = memory(process.pid)
        clients = []
        for _ in range(TUNNELS):
            client = connect(proxy, port)
            download(client, 1000)
            clients.append(client)
        time.sleep(3)
        during = memory(process.pid)
        for client in clients:
            client.close()
        time.sleep(28)
        after = memory(process.pid)
    growth = during["anonymous_mib"] - before["anonymous_mib"]
    return {"before": before, "connected": during, "disconnected": after, "kib_per_connection": round(growth * 1024 / TUNNELS, 1)}


def describe(binary):
    version = subprocess.run([binary, "-v"], capture_output=True, text=True, timeout=10).stdout.splitlines()
    return {"version": version[0] if version else "", "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", metavar="NAME=PATH", help="release builds to compare")
    parser.add_argument("--meow", type=Path, required=True, help="meow-rs release pinned by meow-lock.json")
    parser.add_argument("--geosite", type=Path, help="GeoSite.dat for the GeoSite scenarios")
    parser.add_argument("--suite", choices=("scenarios", "connections"), help="run one half only")
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    _, limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(limit, 20_000), limit))
    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        binaries = {"mihomo": reference, "meow": args.meow.resolve(strict=True)} | {
            name: Path(path).resolve() for name, path in (binary.split("=", 1) for binary in args.binaries)
        }
        credentials = server_credentials(Path(directory))
        report = {
            "machine": platform.machine(),
            "binaries": {name: describe(path) for name, path in binaries.items()},
            "scenarios": {},
            "connections": {},
            "retried": [],
            "failures": [],
        }
        failures = report["failures"]

        def attempt(measure, *arguments):
            """偶发断连时重测一次。两次的错误都写入报告。"""
            for record in (report["retried"], failures):
                try:
                    return measure(*arguments)
                except (AssertionError, OSError, RuntimeError) as error:
                    record.append({"scenario": scenario_name, "binary": name, "error": repr(error)})
            return None

        for scenario, (config, files) in scenarios(args.geosite).items() if args.suite != "connections" else ():
            scenario_name = scenario
            for name, binary in binaries.items():
                samples = attempt(measure_scenario, binary, config, files, scenario in ("minimal", "all"), EXTRA.get(name, {}))
                if samples is None:
                    continue
                report["scenarios"].setdefault(scenario, {})[name] = samples
                print(scenario, name, {stage: sample["rss_mib"] for stage, sample in samples.items()}, file=sys.stderr, flush=True)
        for protocol in ("direct", "anytls", "trojan", "vless", "hysteria2") if args.suite != "scenarios" else ():
            scenario_name = protocol
            for name, binary in binaries.items():
                result = attempt(measure_tunnels, binary, reference, protocol, credentials, EXTRA.get(name, {}))
                if result is None:
                    continue
                report["connections"].setdefault(protocol, {})[name] = result
                print(protocol, name, result["kib_per_connection"], "KiB per connection", file=sys.stderr, flush=True)
        print(json.dumps(report, indent=1, ensure_ascii=False))
        if failures:
            raise SystemExit(f"{len(failures)} measurements failed: {failures}")


if __name__ == "__main__":
    main()
