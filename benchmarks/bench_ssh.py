#!/usr/bin/env python3
"""对比 SSH 节点与共享会话的 RSS。在 Linux 回环地址上用一次性密钥验证全部回显字节。"""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import platform
import resource
import tempfile
import time

from bench_memory import TUNNELS, connect, describe, install_reference, memory, running_process, transfer_all
from reload_cases import available_ports
from run import check_config
from ssh_cases import ssh_echo_fixture, ssh_node


def echo(client, size):
    # 各通道使用不同的内容，避免错投到另一条通道仍算成功。
    pattern = client.getsockname()[1].to_bytes(2, "big")
    expected = (pattern * ((size + 1) // 2))[:size]
    client.sendall(expected)
    received = bytearray()
    while len(received) < size:
        chunk = client.recv(size - len(received))
        if not chunk:
            raise ConnectionError(f"SSH channel closed after {len(received)} of {size} bytes")
        received.extend(chunk)
    if received != expected:
        raise ValueError("SSH channel returned different data")


def measure(pid, proxy, target, count):
    time.sleep(1)
    samples = {"idle": memory(pid)}
    with connect(proxy, target) as client:
        echo(client, 1024)
    time.sleep(1)
    samples["session"] = memory(pid)
    with ExitStack() as stack:
        clients = []
        for _ in range(count):
            client = stack.enter_context(connect(proxy, target))
            echo(client, 1024)
            clients.append(client)
        time.sleep(3)
        samples["connected"] = memory(pid)
        samples["peak"] = transfer_all(clients, 65536, pid, echo)
        time.sleep(3)
        samples["settled"] = memory(pid)
    time.sleep(28)
    samples["disconnected"] = memory(pid)
    return samples


def scenario(args, binaries, algorithm, report):
    with ssh_echo_fixture(args.fixture, ed25519=algorithm == "ssh-ed25519") as (info, key):
        if info["host"].split()[0] != algorithm:
            raise ValueError("SSH fixture used a different host key algorithm")
        files = {"user.key": key}
        proxy, target = available_ports(2)
        fields = {"username": "fixture", "private-key": "user.key", "host-key": [info["host"]]}
        nodes = [ssh_node(f"node-{i}", info["port"], **fields) for i in range(args.nodes)]
        config = json.dumps({"mixed-port": proxy, "proxies": nodes, "rules": ["MATCH,node-0"]})
        order = []
        for name, binary in binaries.items():
            check = check_config(binary, config, files=files, diagnostic="unsupported proxy type: ssh", timeout=60)
            if check["exit"] == 0:
                order.append(name)
            elif name == "meow" and check["diagnostic"]:
                report["skipped"].append([algorithm, name, "unsupported proxy type: ssh"])
            elif name == "before" and algorithm == "ssh-mldsa44-ed25519" and check["exit"] == 1:
                report["skipped"].append([algorithm, name, "composite key configuration rejected"])
            else:
                raise RuntimeError(f"{name} failed SSH configuration check for {algorithm} with {check['exit']}")
        for turn in range(args.rounds):
            for name in order:
                with running_process(binaries[name], config, proxy, files=files) as (_, process):
                    samples = measure(process.pid, proxy, target, args.channels)
                report["results"].append({
                    "algorithm": algorithm, "round": turn + 1, "binary": name, "samples": samples,
                })
            order = order[1:] + order[:1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--fixture", type=Path, default=Path("target/debug/examples/ssh_fixture"))
    parser.add_argument("--meow", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--channels", type=int, default=TUNNELS)
    parser.add_argument("--nodes", type=int, default=1)
    parser.add_argument("--rounds", type=int, default=1)
    args = parser.parse_args()
    if min(args.nodes, args.channels, args.rounds) < 1:
        parser.error("--nodes, --channels and --rounds must be positive")
    _, limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(limit, 20_000), limit))
    with tempfile.TemporaryDirectory() as temporary:
        reference = install_reference(args.reference_archive, Path(temporary))
        binaries = {"mihomo": reference, "meow": args.meow.resolve(strict=True)}
        if args.before:
            binaries["before"] = args.before.resolve(strict=True)
        binaries["candidate"] = args.candidate.resolve(strict=True)
        report = {
            "machine": platform.machine(), "channels": args.channels, "nodes": args.nodes,
            "bytes_per_channel": 65536, "close_wait_seconds": 28,
            "binaries": {name: describe(binary) for name, binary in binaries.items()},
            "results": [], "skipped": [],
        }
        for algorithm in ("ssh-ed25519", "ssh-mldsa44-ed25519"):
            scenario(args, binaries, algorithm, report)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
