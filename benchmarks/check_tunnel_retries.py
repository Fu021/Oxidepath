#!/usr/bin/env python3
"""检查连接基准首次下载失败时服务端是否把客户端识别为本机的直连出站。

起点和源站都用 IPv4 回环，只改变两个代理之间的地址族。每条连接只尝试一次，
保留成功的连接，最后再下载一次。只输出日志中的判定结果，不保存地址、端口或日志原文。
"""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import platform
import re
import tempfile
from threading import Lock
import time

import bench_memory as bench
from bench_memory_inbound import relay_config


class Contacts:
    def __init__(self):
        self.lock = Lock()
        self.active = set()
        self.total = 0

    def serve(self, connection):
        peer = connection.getpeername()
        with self.lock:
            self.active.add(peer)
            self.total += 1
        try:
            bench.serve(connection)
        finally:
            with self.lock:
                self.active.remove(peer)

    def snapshot(self):
        with self.lock:
            return self.total, self.active.copy()


def rejection(lines, peers):
    """只认同一行拒绝日志里箭头左边的来源。目的地址和其他连接不能作为证据。"""
    rejected = False
    for line in lines.splitlines():
        if "reject loopback connection" in line:
            rejected = True
            match = re.search(r"(?<![\w.:])(127\.0\.0\.1):(\d+)\s+-->", line)
            if match and (match[1], int(match[2])) in peers:
                return {"rejected": True, "active_source": True}
    return {"rejected": rejected, "active_source": False}


def exercise(proxy, port, log, contacts, count, max_errors):
    bench.warm_up(proxy, port)
    time.sleep(1)
    held = []
    events = []
    repeated = 0
    with ExitStack() as clients:
        for index in range(1, count + 1):
            stage = "handshake"
            offset = log.stat().st_size
            accepted, peers = contacts.snapshot()
            try:
                client = clients.enter_context(bench.connect(proxy, port))
                stage = "first"
                bench.download(client, 1000)
                held.append((index, client))
            except (OSError, AssertionError) as error:
                # 服务端的告警可能略晚于客户端读到 EOF。
                time.sleep(0.04)
                with log.open("rb") as stream:
                    stream.seek(offset)
                    lines = stream.read().decode("utf-8", "replace")
                events.append({
                    "index": index, "stage": stage, "error": type(error).__name__,
                    "new_contacts": contacts.snapshot()[0] - accepted, **rejection(lines, peers),
                })
                if len(events) >= max_errors:
                    break
        attempted = len(held) + len(events)
        for index, client in held:
            try:
                bench.download(client, 32)
                repeated += 1
            except (OSError, AssertionError) as error:
                events.append({"index": index, "stage": "repeat", "error": type(error).__name__})
        return {"attempted": attempted, "held": len(held), "repeated": repeated,
                "active": len(contacts.snapshot()[1]), "events": events}


def check(reference, name, binary, credentials, role, protocol, host, count, max_errors):
    if role == "client":
        setup, client, server = bench.tunnel_config, binary, reference
    else:
        setup, client, server = relay_config, reference, binary
    service, config, ready, proxy = setup(protocol, credentials, bench.EXTRA.get(name, {}), host)
    service["log-level"] = config["log-level"] = "info"
    contacts = Contacts()
    with (
        bench.origin(contacts.serve) as origin,
        bench.running_process(server, json.dumps(service), ready) as (directory, _),
        bench.running_process(client, json.dumps(config), proxy),
    ):
        return exercise(proxy, origin.getsockname()[1], directory / "proxy.log", contacts, count, max_errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", metavar="NAME=PATH", nargs="+")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--role", nargs="+", choices=("client", "server"), default=["client", "server"])
    parser.add_argument("--protocol", nargs="+", choices=("vmess", "vmess-ws"), default=["vmess"])
    parser.add_argument("--relay-host", nargs="+", choices=(bench.LOOPBACK, "::1"), default=[bench.LOOPBACK, "::1"])
    parser.add_argument("--count", type=int, default=500)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--max-errors", type=int, default=26, help="Stop opening new connections after this many failures.")
    args = parser.parse_args()
    if min(args.count, args.rounds, args.max_errors) < 1:
        parser.error("--count, --rounds and --max-errors must be positive")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        reference = bench.install_reference(args.reference_archive, root)
        credentials = bench.server_credentials(root)
        binaries = {"mihomo": reference}
        for spec in args.binaries:
            name, sep, path = spec.partition("=")
            if not sep or not name or not path or name in binaries:
                parser.error("each binary requires a unique NAME=PATH")
            binaries[name] = Path(path).resolve(strict=True)
        print(json.dumps({
            "machine": platform.machine(), "binaries": {k: bench.describe(v) for k, v in binaries.items()},
            "count": args.count, "rounds": args.rounds, "max_errors": args.max_errors,
        }), flush=True)
        order = list(binaries)
        for number in range(1, args.rounds + 1):
            for protocol in args.protocol:
                for role in args.role:
                    for host in args.relay_host:
                        for name in order:
                            row = check(reference, name, binaries[name], credentials, role, protocol, host,
                                        args.count, args.max_errors)
                            print(json.dumps({
                                "round": number, "protocol": protocol, "role": role, "relay_host": host, "name": name, **row,
                            }), flush=True)
            order = order[1:] + order[:1]


if __name__ == "__main__":
    main()
