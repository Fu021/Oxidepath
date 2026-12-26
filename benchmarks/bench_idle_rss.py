#!/usr/bin/env python3
"""轮换启动最简配置或含 300 个节点的配置，分别记录可执行文件驻留页和匿名内存。"""

import argparse
import json
import math
from pathlib import Path
import platform
import re
import tempfile
import time

from bench_memory import EXTRA, LOOPBACK, available_ports, describe, install_reference, memory, node_group, running_process


def executable_pages(lines, binary):
    """只记录主程序可执行段的合计页量和对齐情况，不输出映射地址或路径。"""
    totals = {"Rss": 0, "FilePmdMapped": 0, "Anonymous": 0, "Private_Clean": 0}
    aligned = None
    selected = False
    for line in lines:
        if re.match(r"^[0-9a-f]+-", line):
            fields = line.rstrip().split(maxsplit=5)
            selected = len(fields) == 6 and "x" in fields[1] and fields[5] == str(binary)
            if selected and aligned is None:
                start = int(fields[0].split("-")[0], 16)
                aligned = (start - int(fields[2], 16)) % (2 << 20) == 0
        elif selected:
            name, _, value = line.partition(":")
            if name in totals:
                totals[name] += int(value.split()[0])
    if aligned is None:
        raise ValueError("no executable mapping of the child binary")
    return {"aligned_2m": aligned, "code_kib": totals}


def configuration(scenario):
    if scenario == "nodes":
        return node_group() | {"rules": ["MATCH,g"]}
    return {}


def measure(binary, extra, delays, settings):
    proxy, controller = available_ports(2)
    config = extra | {"mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}"} | settings
    samples = []
    with running_process(binary, json.dumps(config), proxy) as (_, process):
        started = time.monotonic()
        for delay in delays:
            time.sleep(max(0, started + delay - time.monotonic()))
            point = memory(process.pid)
            with Path(f"/proc/{process.pid}/smaps").open(errors="replace") as smaps:
                mapping = executable_pages(smaps, binary)
            samples.append({"after": delay} | point | mapping)
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", metavar="NAME=PATH", nargs="+")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--meow", type=Path, help="include locked meow-rs and mihomo in the comparison")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--scenario", choices=("minimal", "nodes"), default="minimal")
    parser.add_argument("--wait", type=float, nargs="+", default=[0.2, 2, 8], help="seconds from listener readiness")
    args = parser.parse_args()
    if args.rounds < 1 or args.wait != sorted(set(args.wait)) or not all(math.isfinite(t) and t >= 0 for t in args.wait):
        parser.error("positive rounds and increasing non-negative delays required")
    if args.reference_archive and not args.meow:
        parser.error("provide --meow to compare with the reference")
    with tempfile.TemporaryDirectory() as directory:
        programs = {}
        if args.meow:
            programs["mihomo"] = install_reference(args.reference_archive, Path(directory))
            programs["meow"] = args.meow.resolve(strict=True)
        for spec in args.binaries:
            name, _, path = spec.partition("=")
            if not name or not path or name in programs or name in {"mihomo", "meow"}:
                parser.error(f"expected a distinct NAME=PATH, got {spec}")
            programs[name] = Path(path).resolve(strict=True)
        settings = configuration(args.scenario)
        print(json.dumps({
            "machine": platform.machine(), "kernel": platform.release(),
            "scenario": args.scenario,
            "binaries": {name: describe(path) for name, path in programs.items()},
        }), flush=True)
        order = list(programs)
        for index in range(args.rounds):
            for name in order:
                observations = measure(programs[name], EXTRA.get(name, {}), args.wait, settings)
                print(json.dumps({"name": name, "round": index + 1, "observations": observations}), flush=True)
            order = order[1:] + order[:1]


if __name__ == "__main__":
    main()
