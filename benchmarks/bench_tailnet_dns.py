#!/usr/bin/env python3
"""在隔离的 Linux 网络中实测 Tailscale 的 HTTP/1.1 和 HTTP/2 DNS 连接复用、空闲清理与 RSS。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from bench_memory import describe, install_reference, memory
from easytier_cases import dns_query
from tailscale_doh_cases import BUSY_NAMES, BUSY_TIMEOUT, available_session, base, resolver_lab


DOMAINS = {"h1": "public.test", "h2": "h2.test"}
# /proc/net/tcp 的地址以主机字节序表示，测试地址各字节相同。
HOSTS = {"h1": "dns.google", "h2": "cloudflare-dns.com"}
REMOTES = {"08080808:01BB": "h1", "01010101:01BB": "h2"}


def sessions(rows, owned):
    counts = dict.fromkeys(DOMAINS, 0)
    for row in rows:
        fields = row.split()
        if fields[3] == "01" and fields[9] in owned:
            protocol = REMOTES.get(fields[2].removeprefix("0000000000000000FFFF0000"))
            if protocol:
                counts[protocol] += 1
    return counts


def snapshot(pid):
    proc = Path("/proc") / str(pid)
    owners = set()
    fds = list((proc / "fd").iterdir())
    for fd in fds:
        try:
            target = os.readlink(fd)
        except FileNotFoundError:  # 子进程会在采样期间关闭文件
            continue
        if target.startswith("socket:["):
            owners.add(target[8:-1])
    rows = []
    for family in ("tcp", "tcp6"):
        rows.extend((proc / "net" / family).read_text().splitlines()[1:])
    return memory(pid) | {"fds": len(fds), "established": sessions(rows, owners)}


def check_answer(name, reply):
    expected = {"rcode": 0, "aa": True, "ra": True, "answers": [[name + ".", 1, 1, 60, "192.0.2.45"]]}
    if reply != expected:
        raise ValueError(f"{name}: {reply!r}")


def query(dns, name):
    check_answer(name, dns_query(dns, name, 1))


def busy_session(lab):
    probe = available_session(lab)
    for name, answer in zip(BUSY_NAMES, probe.answers, strict=True):
        check_answer(name, answer)
    return {"timeout_ms": BUSY_TIMEOUT * 1000, "elapsed_ms": probe.elapsed_ms,
            "delivered": probe.delivered, "reused": probe.reused}


def counts(endpoints, names):
    observed = {name: key for server in endpoints for name, key in server.sessions.items()}
    ports = {protocol: set() for protocol in DOMAINS}
    for name in names:
        host, client = observed[name + "."]
        if not client:
            raise ValueError(f"missing client port for {name}")
        protocol = next(key for key, domain in DOMAINS.items() if name.endswith("." + domain))
        if host != HOSTS[protocol]:
            raise ValueError(f"unexpected host {host!r} for {name}")
        ports[protocol].add(client)
    return {name: len(seen) for name, seen in ports.items()}


def measure(binary, fixture, queries, concurrency):
    names = [f"q{i}.{domain}" for i in range(queries) for domain in DOMAINS.values()]
    with resolver_lab(binary, fixture) as lab:
        samples = {"idle": snapshot(lab.pid)}
        with ThreadPoolExecutor(concurrency) as pool:
            for _ in pool.map(lambda name: query(lab.dns, name), names):
                pass
        end = time.monotonic()
        samples["loaded"] = snapshot(lab.pid)
        clients = counts(lab.endpoints, names)
        for seconds in (5, 15):
            time.sleep(max(0, end + seconds - time.monotonic()))
            samples[f"idle_{seconds}s"] = snapshot(lab.pid)
        for domain in DOMAINS.values():
            query(lab.dns, f"resume.{domain}")
        samples["resumed"] = snapshot(lab.pid)
        # Delay a handshake only after the final RSS and port samples.
        return {"unique_client_ports": clients, "samples": samples, "busy_h1": busy_session(lab)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path, help="Oxidepath release 可执行文件")
    parser.add_argument("--h2-fixture", required=True, type=Path, help="doh_h2_fixture 可执行文件")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--queries", type=int, default=512, help="每种 HTTP 版本的域名数")
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if min(args.rounds, args.queries, args.concurrency) < 1:
        parser.error("rounds, queries and concurrency must be positive")
    if args.worker:
        print(json.dumps(measure(args.candidate, args.h2_fixture, args.queries, args.concurrency)))
        return
    base.packages()
    with TemporaryDirectory() as temporary:
        binaries = {"mihomo": install_reference(args.reference_archive, Path(temporary)),
                    "candidate": args.candidate.resolve()}
        report = {"machine": platform.machine(), "queries_per_version": args.queries,
                  "concurrency": args.concurrency, "rounds": args.rounds,
                  "binaries": {k: describe(v) for k, v in binaries.items()}, "runs": []}
        for i in range(args.rounds):
            for label in (binaries if i % 2 == 0 else reversed(binaries)):
                cmd = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()),
                       "--worker", str(binaries[label]), "--h2-fixture", str(args.h2_fixture.resolve()),
                       "--queries", str(args.queries), "--concurrency", str(args.concurrency)]
                child = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, check=True, timeout=300)
                run = {"round": i + 1, "name": label} | json.loads(child.stdout)
                print(i + 1, label, run["unique_client_ports"], file=sys.stderr, flush=True)
                report["runs"].append(run)
        print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
