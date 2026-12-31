#!/usr/bin/env python3
"""在隔离的 Linux 网络中实测 Tailscale 的 HTTP/1.1 和 HTTP/2 DNS 连接复用、空闲清理与 RSS。"""

import argparse
from concurrent.futures import ThreadPoolExecutor, wait
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Lock
import time

from bench_memory import describe, install_reference, memory
from bench import cpu_seconds
from easytier_cases import dns_query
from tailscale_doh_cases import BUSY_NAMES, BUSY_TIMEOUT, Handler, available_session, base, resolver_lab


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


def busy_burst(lab, size=6, prefix="burst"):
    """阻止第二批请求新建连接，也不允许它们串行共用一条连接。"""
    server, = (s for s in lab.endpoints if s.server_address == ("8.8.8.8", 443))
    groups = [[f"{prefix}-{group}-{i}.public.test" for i in range(size)] for group in range(2)]
    index = {name + ".": i for i, group in enumerate(groups) for name in group}
    seen, arrived, release = [set(), set()], [Event(), Event()], [Event(), Event()]
    lock, start = Lock(), Barrier(size + 1, timeout=5)
    dialing, accept = Event(), Event()
    original = server.get_request
    finished = [[], []]
    second_arrivals = []

    def hold_response(name):
        if name in index:
            group = index[name]
            with lock:
                if group == 1 and name not in seen[group]:
                    second_arrivals.append(time.perf_counter())
                seen[group].add(name)
                if len(seen[group]) == size:
                    arrived[group].set()
            if not release[group].wait(12):
                raise TimeoutError("DNS response was not released")

    def hold_handshake():
        dialing.set()
        if not accept.wait(12):
            raise TimeoutError("TLS handshake was not released")
        return original()

    def ask(group, name):
        if group == 1:
            start.wait()
        query(lab.dns, name)
        with lock:
            finished[group].append(time.perf_counter())

    with ThreadPoolExecutor(2 * size) as pool:
        server.before_reply = hold_response
        try:
            active = [pool.submit(ask, 0, name) for name in groups[0]]
            if not arrived[0].wait(5):
                raise TimeoutError("first burst did not reach the resolver")
            server.get_request = hold_handshake
            pending = [pool.submit(ask, 1, name) for name in groups[1]]
            start.wait()
            if not dialing.wait(5):
                raise TimeoutError("second burst did not start a new handshake")
            # 给已同时起跑的本地客户端留出入队时间，不计入交接耗时。
            time.sleep(0.08)
            begin = time.perf_counter()
            release[0].set()
            arrived[1].wait(BUSY_TIMEOUT)
            with lock:
                concurrent = len(seen[1])
            second_begin = time.perf_counter()
            release[1].set()
            done, late = wait(active + pending, timeout=max(0, BUSY_TIMEOUT - (time.perf_counter() - begin)))
            elapsed = None if late else round((time.perf_counter() - begin) * 1000, 3)
        finally:
            for event in release:
                event.set()
            accept.set()
            server.get_request = original
            del server.before_reply
        for future in active + pending:
            future.result()
    first, second = ({server.sessions[name + "."] for name in group} for group in groups)

    def relative(samples, zero):
        return sorted(round((stamp - zero) * 1000, 3) for stamp in samples)

    return {"size": size, "timeout_ms": BUSY_TIMEOUT * 1000, "elapsed_ms": elapsed,
            "concurrent_waiters": concurrent, "delivered": len(done), "reused": len(first & second),
            "finish_first_ms": relative(finished[0], begin),
            "arrive_second_ms": relative(second_arrivals, begin),
            "finish_second_ms": relative(finished[1], second_begin)}


def handoffs(binary, fixture, mode, bursts):
    """在单独的工作进程中只改变回环 HTTP/1.1 源站的写入方式或会话票据。"""
    if mode == "nodelay":
        Handler.disable_nagle_algorithm = True
    elif mode == "buffer":
        Handler.wbufsize = 65536
    with resolver_lab(binary, fixture) as lab:
        if mode == "no-tickets":
            server, = (s for s in lab.endpoints if s.server_address == ("8.8.8.8", 443))
            server.socket.context.num_tickets = 0
        return {"bursts": [busy_burst(lab, prefix=f"p{i}") for i in range(bursts)]}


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
        cpu_start = sum(cpu_seconds(lab.pid))
        begin = time.monotonic()
        with ThreadPoolExecutor(concurrency) as pool:
            for _ in pool.map(lambda name: query(lab.dns, name), names):
                pass
        end = time.monotonic()
        load = {"elapsed_ms": round((end - begin) * 1000, 3),
                "cpu_seconds": round(sum(cpu_seconds(lab.pid)) - cpu_start, 6)}
        samples["loaded"] = snapshot(lab.pid)
        clients = counts(lab.endpoints, names)
        for seconds in (5, 15):
            time.sleep(max(0, end + seconds - time.monotonic()))
            samples[f"idle_{seconds}s"] = snapshot(lab.pid)
        for domain in DOMAINS.values():
            query(lab.dns, f"resume.{domain}")
        samples["resumed"] = snapshot(lab.pid)
        # Delay a handshake only after the final RSS and port samples.
        return {"unique_client_ports": clients, "samples": samples, "load": load, "busy_h1": busy_session(lab),
                "burst_h1": busy_burst(lab)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path, help="Oxidepath release 可执行文件")
    parser.add_argument("--h2-fixture", required=True, type=Path, help="doh_h2_fixture 可执行文件")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--queries", type=int, default=512, help="每种 HTTP 版本的域名数")
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--baseline", type=Path, help="同时测量另一份优化构建")
    parser.add_argument("--handoffs", type=int, help="仅重复 HTTP/1.1 的并行交接实验，指定每轮次数")
    parser.add_argument("--h1-mode", choices=("default", "nodelay", "buffer", "no-tickets"), default="default")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if min(args.rounds, args.queries, args.concurrency) < 1:
        parser.error("rounds, queries and concurrency must be positive")
    if args.handoffs is not None and args.handoffs < 1:
        parser.error("handoffs must be positive")
    if not args.handoffs and args.h1_mode != "default":
        parser.error("--h1-mode requires --handoffs")
    if args.worker:
        if args.handoffs:
            result = handoffs(args.candidate, args.h2_fixture, args.h1_mode, args.handoffs)
        else:
            result = measure(args.candidate, args.h2_fixture, args.queries, args.concurrency)
        print(json.dumps(result))
        return
    base.packages()
    with TemporaryDirectory() as temporary:
        binaries = {"mihomo": install_reference(args.reference_archive, Path(temporary)),
                    "candidate": args.candidate.resolve()}
        if args.baseline:
            binaries["baseline"] = args.baseline.resolve()
        report = {"machine": platform.machine(), "queries_per_version": args.queries,
                  "concurrency": args.concurrency, "rounds": args.rounds,
                  "binaries": {k: describe(v) for k, v in binaries.items()}, "runs": []}
        if args.handoffs:
            report.update(handoffs=args.handoffs, h1_mode=args.h1_mode)
            del report["queries_per_version"], report["concurrency"]
        order = list(binaries)
        for i in range(args.rounds):
            for label in order:
                cmd = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()),
                       "--worker", str(binaries[label]), "--h2-fixture", str(args.h2_fixture.resolve()),
                       "--queries", str(args.queries), "--concurrency", str(args.concurrency)]
                if args.handoffs:
                    cmd.extend(["--handoffs", str(args.handoffs), "--h1-mode", args.h1_mode])
                child = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, check=True, timeout=300)
                run = {"round": i + 1, "name": label} | json.loads(child.stdout)
                progress = [b["elapsed_ms"] for b in run["bursts"]] if args.handoffs else run["unique_client_ports"]
                print(i + 1, label, progress, file=sys.stderr, flush=True)
                report["runs"].append(run)
            order.append(order.pop(0))
        print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
