#!/usr/bin/env python3
"""Linux 回环四方对比。每次新建 SOCKS5 连接，校验两次回显，计时到第一次回显。"""

import argparse
import ctypes
import json
import math
import os
from pathlib import Path
import platform
from statistics import median
import sys
import tempfile
import time

from bench import LOOPBACK, TcpOrigin, TcpServer, available_ports, balanced_orders, measure, origin, percentiles, running_process
from bench_memory import describe, install_reference, memory
from bench_tcp_first import PROGRAMS, echoes
from run import open_local, socks_request

MODES = ("direct", "process")


def configurations(proxy, name):
    base = {"mixed-port": proxy, "allow-lan": False, "mode": "rule", "log-level": "silent"}
    return {
        "direct": base | {"find-process-mode": "off", "rules": ["MATCH,DIRECT"]},
        "process": base | {"find-process-mode": "strict", "rules": [f"PROCESS-NAME,{name},DIRECT", "MATCH,REJECT"]},
        "miss": base | {"find-process-mode": "strict", "rules": [f"PROCESS-NAME,{name}.missing,DIRECT", "MATCH,REJECT"]},
    }


def check_miss(proxy, target):
    # 防止忽略 PROCESS-NAME 甚至整个规则表的程序直接转发，造成假阳性。
    with open_local(proxy) as client, client.makefile("rb") as stream:
        reply = socks_request(client, stream, 1, LOOPBACK, target)
        if reply["method"] != "0500":
            raise ValueError(f"SOCKS5 negotiation failed: {reply}")
        if reply["header"].startswith("0500"):
            try:
                client.sendall(b"E?")
                if stream.read(1):
                    raise ValueError("wrong process name reached the origin")
            except (ConnectionResetError, BrokenPipeError):
                pass
        return reply["header"]


def trial(binary, proxy, target, configs, row, args):
    mode = row["mode"]
    samples = row["first_echo_us"]
    if mode == "process":
        row["stage"] = "negative control"
        with running_process(binary, json.dumps(configs["miss"]), proxy) as (_, process):
            row["miss_header"] = check_miss(proxy, target)
            if process.poll() is not None:
                raise RuntimeError("proxy exited during negative control")
    row["stage"] = "start"
    with running_process(binary, json.dumps(configs[mode]), proxy) as (_, process):
        pid = process.pid
        time.sleep(0.1)
        row["idle"] = memory(pid)
        row["stage"] = "warmup"
        for _ in range(args.warmup):
            echoes(proxy, target)
        # 80 条短连接的开销可能小于 /proc/pid/stat 的一个时钟滴答。
        clock = ctypes.c_int()
        if error := ctypes.CDLL(None).clock_getcpuclockid(pid, ctypes.byref(clock)):
            raise OSError(error, os.strerror(error))

        def work():
            start = time.clock_gettime_ns(clock.value)
            for _ in range(args.samples):
                first, _, received, _, _ = echoes(proxy, target)
                samples.append((received - first) / 1000)
            return {"completed": len(samples), "cpu_ns": time.clock_gettime_ns(clock.value) - start}

        row["stage"] = "echo"
        row["load"] = measure(process, work)
        row["after"] = memory(pid)
        time.sleep(0.25)
        row["cooled"] = memory(pid)
        row.pop("stage")


def summarize(report):
    if min(report["rounds"], report["samples"]) < 1 or any(
        r["program"] not in PROGRAMS or r["mode"] not in MODES for r in report["runs"]
    ):
        raise ValueError("invalid comparison groups or sample counts")
    result = {}
    for program in PROGRAMS:
        for mode in MODES:
            rows = [r for r in report["runs"] if (r["program"], r["mode"]) == (program, mode)]
            if sorted(r["round"] for r in rows) != list(range(1, report["rounds"] + 1)):
                raise ValueError(f"incomplete or duplicate rounds for {program} {mode}")
            ok = [r for r in rows if "error" not in r]
            summary = result[f"{program}/{mode}"] = {"ok": len(ok), "errors": len(rows) - len(ok)}
            if not ok:
                continue
            for r in ok:
                if (len(r["first_echo_us"]) != report["samples"] or r["load"]["completed"] != report["samples"]
                        or r["load"]["cpu_ns"] <= 0 or (mode == "process" and "miss_header" not in r)
                        or any(not math.isfinite(t) or t <= 0 for t in r["first_echo_us"])):
                    raise ValueError(f"invalid sample for {program} {mode} round {r['round']}")
            timings = [t for r in ok for t in r["first_echo_us"]]
            summary.update(connections=len(timings), median_us=median(timings), p95_us=percentiles(timings)["p95"],
                           cpu_us_per_connection=median(r["load"]["cpu_ns"] / 1000 / report["samples"] for r in ok),
                           idle_rss_mib=median(r["idle"]["rss_mib"] for r in ok),
                           sampled_peak_rss_mib=median(r["load"]["memory_kib"]["rss_kib"]["peak"] / 1024 for r in ok),
                           cooled_rss_mib=median(r["cooled"]["rss_mib"] for r in ok))
    return result


def run(args):
    with tempfile.TemporaryDirectory() as tmp, origin(TcpServer, TcpOrigin) as server:
        binaries = {"mihomo": install_reference(args.reference_archive, Path(tmp))}
        binaries.update({name: getattr(args, name).resolve(strict=True) for name in PROGRAMS[1:]})
        proxy, = available_ports(1)
        name = Path(os.readlink("/proc/self/exe")).name
        configs = configurations(proxy, name)
        report = {"machine": platform.machine(), "kernel": platform.release(), "python": name, "configs": configs,
                  "binaries": {k: describe(v) for k, v in binaries.items()}, "runs": [],
                  "rounds": args.rounds, "samples": args.samples, "warmup": args.warmup}
        orders = balanced_orders(PROGRAMS)
        for i in range(args.rounds):
            for mode in (MODES if i % 2 == 0 else MODES[::-1]):
                for program in orders[i % len(orders)]:
                    row = {"program": program, "mode": mode, "round": i + 1, "first_echo_us": []}
                    try:
                        trial(binaries[program], proxy, server.server_address[1], configs, row, args)
                    except (OSError, RuntimeError, EOFError, ValueError) as error:
                        row["error"] = f"{type(error).__name__}: {error}"[:600]
                        print(program, mode, i + 1, row.get("stage"), row["error"], file=sys.stderr, flush=True)
                    report["runs"].append(row)
    report["summary"] = summarize(report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("meow", "baseline", "candidate", "reference-archive", "summarize"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--samples", type=int, default=80)
    args = parser.parse_args()
    if args.summarize:
        report = summarize(json.loads(args.summarize.read_text()))
    else:
        if not all((args.meow, args.baseline, args.candidate)) or min(args.rounds, args.warmup, args.samples) < 1:
            parser.error("--meow, --baseline, --candidate and positive counts are required")
        report = run(args)
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
