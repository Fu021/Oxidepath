#!/usr/bin/env python3
"""比较固定版 mihomo、meow-rs 与各 Oxidepath 构建作服务端时每条客户端连接占用的内存。

中转场景由固定版 mihomo 作客户端，经各协议保持 500 条空闲连接。沉默场景直接建立 1,000 条 TCP 连接，
只发出 ClientHello 的开头或不发数据。两者都按被测进程匿名内存的增量计算每条连接的开销，
并记录全部断开 28 秒后的内存。只在 Linux 上运行。
"""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import platform
import resource
import socket
import sys
import tempfile
import time

from bench_memory import (
    EXTRA, LOOPBACK, UUID, available_ports, describe, install_reference, measure_connections, memory, origin,
    memory_client_options, running_process, server_credentials, unsupported_transport,
)
from transport_fixtures import shadowquic_pair, sudoku_v2_pairs

TUNNELS = 500
SILENT = 1000
# 声明 512 字节的 ClientHello 记录，只发出开头。
TRUNCATED = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + bytes(20)
KEY = "AAAAAAAAAAAAAAAAAAAAAA=="


def protocols():
    shadow_in, shadow_out = shadowquic_pair()
    users, ids = [{"username": "u", "password": "p"}], [{"username": "u", "uuid": UUID}]
    websocket = {"network": "ws", "ws-opts": {"path": "/ws"}}
    grpc = {"network": "grpc", "grpc-opts": {"grpc-service-name": "Tunnel"}}
    vmess = {"uuid": UUID, "alterId": 0, "cipher": "auto", "tls": True}
    return {
        **{key: ("sudoku", False, *pair) for key, pair in sudoku_v2_pairs().items()},
        "socks": ("socks5", False, {}, {}),
        "http": ("http", False, {}, {}),
        "shadowsocks": ("ss", False, {"cipher": "aes-128-gcm", "password": "p"}, {"cipher": "aes-128-gcm", "password": "p"}),
        "shadowsocks-2022": (
            "ss", False, *({"cipher": "2022-blake3-aes-128-gcm", "password": KEY},) * 2,
        ),
        "trojan": ("trojan", True, {"users": users}, {"password": "p"}),
        "trojan-ws": ("trojan", True, {"users": users, "ws-path": "/ws"}, {"password": "p"} | websocket),
        "trojan-grpc": ("trojan", True, {"users": users, "grpc-service-name": "Tunnel"}, {"password": "p"} | grpc),
        "vless": ("vless", True, {"users": ids}, {"uuid": UUID, "tls": True}),
        "vless-vision": (
            "vless", True, {"users": [ids[0] | {"flow": "xtls-rprx-vision"}]},
            {"uuid": UUID, "tls": True, "flow": "xtls-rprx-vision"},
        ),
        "vmess": ("vmess", True, {"users": ids}, vmess),
        "vmess-ws": ("vmess", True, {"users": ids, "ws-path": "/ws"}, vmess | websocket),
        "anytls": ("anytls", True, {"users": {"u": "p"}}, {"password": "p"}),
        "naive-http": ("naive", False, {"users": users}, {"protocol": "http", **users[0]}),
        "naive-https": ("naive", True, {"users": users}, {"protocol": "https", **users[0]}),
        "naive-quic": ("naive", True, {"users": users, "network": ["udp"]}, {"protocol": "quic", **users[0]}),
        "trusttunnel": ("trusttunnel", True, {"users": users}, {"username": "u", "password": "p"}),
        "hysteria2": ("hysteria2", True, {"users": {"u": "p"}}, {"password": "p"}),
        "tuic": ("tuic", True, {"users": {UUID: "p"}, "alpn": ["h3"]}, {"uuid": UUID, "password": "p", "alpn": ["h3"]}),
        "shadowquic": ("shadowquic", False, shadow_in, shadow_out),
    }


def listener(kind, port, tls, options, credentials, host=LOOPBACK):
    _, certificate, private_key = credentials
    names = {"ss": "shadowsocks", "socks5": "socks"}
    result = {"name": "server", "type": names.get(kind, kind), "listen": host, "port": port} | options
    if tls:
        result |= {"certificate": certificate.read_text(), "private-key": private_key.read_text()}
    return result


def growth(before, during, after, count):
    kib = (during["anonymous_mib"] - before["anonymous_mib"]) * 1024 / count
    return {"before": before, "connected": during, "disconnected": after, "kib_per_connection": round(kib, 1)}


def relay_config(protocol, credentials, extra, relay_host):
    kind, tls, options, client_options = protocols()[protocol]
    server, ready, proxy = available_ports(3, dualstack=relay_host == "::1")
    service = extra | {
        "mixed-port": ready, "listeners": [listener(kind, server, tls, options, credentials, relay_host)], "rules": ["MATCH,DIRECT"],
    }
    node = {
        "name": "node", "type": kind, "server": relay_host, "port": server,
        "sni": "anytls.test", "servername": "anytls.test", "skip-cert-verify": True,
    } | client_options | memory_client_options(protocol)
    if kind == "naive":
        node["ca"] = credentials[0][0].read_text()
        node.pop("skip-cert-verify")
    config = {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,node"]}
    return service, config, ready, proxy


def measure_relays(binary, reference, protocol, credentials, extra, burst_bytes=0, relay_host=LOOPBACK):
    service, config, ready, proxy = relay_config(protocol, credentials, extra, relay_host)
    with origin() as target, running_process(binary, json.dumps(service), ready) as (_, process), running_process(
        reference, json.dumps(config), proxy
    ):
        return measure_connections(proxy, target.getsockname()[1], process.pid, TUNNELS, burst_bytes, attempts=5)


def measure_silent(binary, protocol, credentials, extra):
    kind, tls, options, _ = protocols()[protocol]
    server, ready = available_ports(2)
    config = extra | {
        "mixed-port": ready, "listeners": [listener(kind, server, tls, options, credentials)], "rules": ["MATCH,DIRECT"],
    }
    with running_process(binary, json.dumps(config), ready) as (_, process):
        time.sleep(3)
        before = memory(process.pid)
        with ExitStack() as clients:
            for _ in range(SILENT):
                client = clients.enter_context(socket.create_connection((LOOPBACK, server), timeout=30))
                if tls:
                    client.sendall(TRUNCATED)
            # Oxidepath alpha.6 及以前在第 10 秒断开沉默连接，须在此之前取样。
            time.sleep(3)
            during = memory(process.pid)
        time.sleep(28)
        return growth(before, during, memory(process.pid), SILENT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", metavar="NAME=PATH", help="release builds to compare")
    parser.add_argument("--meow", type=Path, required=True, help="meow-rs release pinned by meow-lock.json")
    parser.add_argument("--protocol", nargs="+", choices=protocols(), help="run these protocols only")
    parser.add_argument("--burst-bytes", type=int, default=0,
                        help="Download then upload this many bytes on each established tunnel.")
    parser.add_argument("--relay-host", choices=(LOOPBACK, "::1"), default=LOOPBACK,
                        help="Loopback address between the two proxies. SOCKS, silent and origin connections stay on IPv4.")
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not 0 <= args.burst_bytes <= 0xffffffff:
        parser.error("--burst-bytes must fit an unsigned 32-bit length")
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
            "relay_host": args.relay_host,
            "relays": {},
            "silent": {},
            "failures": [],
        }
        for protocol in args.protocol or protocols():
            if options := memory_client_options(protocol):
                report.setdefault("relay_client_overrides", {})[protocol] = options
            for name, binary in binaries.items():
                extra = EXTRA.get(name, {})
                measurements = {
                    "relays": lambda: measure_relays(binary, reference, protocol, credentials, extra,
                                                     args.burst_bytes, args.relay_host),
                }
                # Sudoku v2 的首字节期限为 1 秒，在第 3 秒无法取得同一批沉默连接。
                if not protocol.startswith("sudoku-v2") and protocol not in ("hysteria2", "tuic", "shadowquic", "naive-quic"):
                    measurements["silent"] = lambda: measure_silent(binary, protocol, credentials, extra)
                for suite, measure in measurements.items():
                    try:
                        result = measure()
                    except (AssertionError, OSError, RuntimeError) as error:
                        if skipped := unsupported_transport(name, protocol, error, inbound=True):
                            report.setdefault("skipped", []).append(skipped)
                            print(suite, protocol, name, skipped["reason"], file=sys.stderr, flush=True)
                            continue
                        report["failures"].append({"suite": suite, "protocol": protocol, "binary": name, "error": repr(error)[:300]})
                        print(suite, protocol, name, "failed", file=sys.stderr, flush=True)
                        continue
                    report[suite].setdefault(protocol, {})[name] = result
                    print(
                        suite, protocol, name, result["kib_per_connection"], "KiB per connection,",
                        result["disconnected"]["anonymous_mib"], "MiB left", file=sys.stderr, flush=True,
                    )
        print(json.dumps(report, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
