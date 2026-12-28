#!/usr/bin/env python3
"""对照同一份配置从启动程序到 -t 校验结束的耗时与 CPU 时间。"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import resource
import select
import statistics
import subprocess
import sys
import tempfile
import time

from bench_memory import describe, install_reference, nodes
from run import binary_env

PROGRAMS = ("mihomo", "meow", "baseline", "candidate")


def configuration(count):
    """与连接内存基准复用六种节点，不触发订阅、探测或真实拨号。"""
    config = {"log-level": "silent", "rules": ["MATCH,DIRECT"]}
    if count:
        proxies = nodes(count)
        group = {"name": "g", "type": "select", "proxies": [p["name"] for p in proxies]}
        config.update({"proxies": proxies, "proxy-groups": [group], "rules": ["MATCH,g"]})
    return json.dumps(config, separators=(",", ":")).encode()


def cpu_time():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def measure(binary, contents, *, valid=True):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        config = directory / "config.yaml"
        config.write_bytes(contents)
        command = [binary, "-d", directory, "-t", "-f", config]
        env = binary_env(directory)
        before = cpu_time()
        start = time.monotonic_ns()
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, env=env) as child:
            # wait(timeout) 会退避轮询，短命令可能多算数十毫秒。
            try:
                handle = os.pidfd_open(child.pid)
                try:
                    if not select.select([handle], [], [], 60)[0]:
                        raise TimeoutError("configuration check took over 60 s")
                    status = child.wait()
                finally:
                    os.close(handle)
            finally:
                if child.returncode is None:
                    child.kill()
        elapsed = (time.monotonic_ns() - start) / 1e6
        cpu = (cpu_time() - before) * 1000
        if status < 0 or (status == 0) != valid:
            raise ValueError(f"{binary.name} unexpected -t exit code {status} (valid={valid})")
        return {"wall_ms": round(elapsed, 3), "cpu_ms": round(cpu, 3)}


def rotation(index):
    i = index % len(PROGRAMS)
    return PROGRAMS[i:] + PROGRAMS[:i]


def summarize(report):
    rounds = report["rounds"]
    if type(rounds) is not int or rounds < 1 or not report["cases"]:
        raise ValueError("expected nonempty rounds")
    binaries = report["binaries"]
    if set(binaries) != set(PROGRAMS) or not all(
        re.fullmatch(r"[a-f0-9]{64}", item["sha256"]) for item in binaries.values()
    ):
        raise ValueError("invalid programs or hashes")
    counts = set()
    lines = ["nodes program rounds wall_ms cpu_ms paired_wall_% paired_cpu_%"]
    for case in report["cases"]:
        count, rows = case["nodes"], case["runs"]
        if type(count) is not int or count < 0 or count in counts:
            raise ValueError("unexpected node count")
        counts.add(count)
        if case["config_sha256"] != hashlib.sha256(configuration(count)).hexdigest():
            raise ValueError("different configuration")
        if len(rows) != rounds:
            raise ValueError("incomplete rounds")
        for index, row in enumerate(rows):
            if tuple(row) != rotation(index):
                raise ValueError("missing program or incorrect rotation")
            for item in row.values():
                if set(item) != {"wall_ms", "cpu_ms"} or any(
                    type(x) not in (int, float) or not math.isfinite(x) or x <= 0 for x in item.values()
                ):
                    raise ValueError("invalid time")
        for program in PROGRAMS:
            cells = [str(count), program, str(rounds)]
            for metric in ("wall_ms", "cpu_ms"):
                cells.append(f"{statistics.median(row[program][metric] for row in rows):.3f}")
            for metric in ("wall_ms", "cpu_ms"):
                ratios = [row[program][metric] / row["baseline"][metric] for row in rows]
                cells.append(f"{100 * statistics.median(ratios):.2f}")
            lines.append(" ".join(cells))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--meow", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--nodes", nargs="+", type=int, default=[0, 300, 3000])
    parser.add_argument("--summarize", type=Path)
    args = parser.parse_args()
    if args.summarize:
        print(summarize(json.loads(args.summarize.read_text())))
        return
    if not args.meow or not args.baseline or not args.candidate:
        parser.error("expected --meow, --baseline and --candidate")
    if args.rounds < 1 or min(args.nodes) < 0 or len(set(args.nodes)) != len(args.nodes):
        parser.error("expected positive rounds and distinct non-negative node counts")
    with tempfile.TemporaryDirectory() as tmp:
        programs = {"mihomo": install_reference(args.reference_archive, Path(tmp))}
        programs.update((name, getattr(args, name).resolve(strict=True)) for name in PROGRAMS[1:])
        report = {
            "machine": platform.machine(), "rounds": args.rounds, "cases": [],
            "binaries": {name: describe(path) for name, path in programs.items()},
        }
        # 每个程序都应拒绝语法错误的配置，防止没读入文件也被测作成功。
        for path in programs.values():
            measure(path, b"proxies: [\n", valid=False)
        for count in args.nodes:
            data = configuration(count)
            for path in programs.values():
                measure(path, data)
            runs = []
            for i in range(args.rounds):
                runs.append({name: measure(programs[name], data) for name in rotation(i)})
                print(count, i + 1, *(runs[-1][name]["wall_ms"] for name in PROGRAMS), file=sys.stderr, flush=True)
            report["cases"].append({"nodes": count, "config_sha256": hashlib.sha256(data).hexdigest(), "runs": runs})
        summarize(report)
        print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
