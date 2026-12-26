#!/usr/bin/env python3
"""各加密协议的单流吞吐、CPU 与内存。

被测程序依次担任服务端和客户端，另一端总是固定版 mihomo，各传 1 GiB。每行输出一条 JSON：
`gbit` 为吞吐，`cpu` 为被测进程用掉的 CPU 秒数，`idle` 与 `peak` 为传输前和传输中的 RSS（MiB）。
`started_at` 是传输开始时的 Unix 时间，`seconds` 是实际传输时间，不含回落等待。
指定 --settle-seconds 后另测传输结束后的 RSS。
程序不支持某个角色时输出带 `error` 的一行。
"""

import argparse
import itertools
import json
import math
import os
from pathlib import Path
import random
import shutil
import statistics
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "compat"))
import backpressure_cases as cases  # noqa: E402
from run import install_reference  # noqa: E402

TOTAL = 1 << 30
BLOCK = random.Random(5).randbytes(1 << 20)
TICKS = os.sysconf("SC_CLK_TCK")
DEFAULT = (
    "vless-vision,vless-grpc,vless-xhttp,vmess,vmess-ws,trojan,trojan-ws,"
    "anytls,trusttunnel,hysteria2,tuic,ss2022-aes-128"
)


def send(connection):
    for _ in range(TOTAL // len(BLOCK)):
        connection.sendall(BLOCK)


def receive(connection):
    received, buffer = 0, bytearray(1 << 18)
    while received < TOTAL:
        count = connection.recv_into(buffer)
        if not count:
            return f"closed at {received}"
        received += count
    return "ok"


class Usage:
    """只统计本次启动的子进程，忽略使用同一个文件的常驻服务。"""

    def __init__(self, binary):
        for entry in Path("/proc").iterdir():
            try:
                if not entry.name.isdigit() or os.readlink(entry / "exe") != str(binary):
                    continue
                if int((entry / "stat").read_text().rsplit(")", 1)[1].split()[1]) == os.getpid():
                    self.process = entry
                    return
            except OSError:
                continue
        raise RuntimeError(f"{binary} is not running")

    def rss(self):
        for line in (self.process / "status").read_text().splitlines():
            if line.startswith("VmRSS"):
                return int(line.split()[1]) / 1024
        return 0

    def cpu(self):
        fields = (self.process / "stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / TICKS


def measure(transfer, binary, row, settle_seconds):
    def measured(proxy, origin, direction):
        if direction == "echo":
            return cases.SENT
        usage, stop = Usage(binary), threading.Event()
        idle = peak = usage.rss()

        def sample():
            nonlocal peak
            while not stop.wait(0.05):
                try:
                    peak = max(peak, usage.rss())
                except OSError:
                    return  # 进程中途退出，主线程取 CPU 时间时会报告失败。

        sampler = threading.Thread(target=sample)
        cpu = usage.cpu()
        sampler.start()
        wall_time = time.time()
        started = time.monotonic()
        try:
            outcome = transfer(proxy, origin, direction)
        except OSError as error:
            outcome = repr(error)
        finally:
            elapsed = time.monotonic() - started
            stop.set()
            sampler.join()
        cpu = usage.cpu() - cpu
        result = {
            "ok": outcome, "gbit": round(TOTAL * 8 / 1e9 / elapsed, 2), "cpu": round(cpu, 2),
            "idle": round(idle, 1), "peak": round(peak, 1),
            "started_at": round(wall_time, 3), "seconds": round(elapsed, 6),
        }
        if settle_seconds:
            time.sleep(settle_seconds)
            result.update(settle_seconds=settle_seconds, settled=round(usage.rss(), 1))
        print(json.dumps(row | {"dir": direction} | result), flush=True)
        return outcome

    return measured


def settling_time(rows):
    waits = {r.get("settle_seconds") if "settled" in r else None for r in rows}
    return waits.pop() if len(waits) == 1 else None


def check_coverage(groups, names, protocols, rounds, delay):
    """两边漏测相同的方向或轮次时，单独比较成功记录仍会给出满覆盖。"""
    fields = ("gbit", "cpu", "idle", "peak")
    if delay:
        fields += ("settled",)
    rounds = list(rounds)
    expected = set(itertools.product(protocols, ("client", "server"), ("upload", "download")))
    outside = groups.keys() - expected
    if outside:
        raise SystemExit(f"unexpected measurements: {sorted(outside)}")
    for key in sorted(expected):
        for name in names:
            rows = groups.get(key, {}).get(name, [])
            actual = sorted(row.get("round", 0) for row in rows)
            label = f"{name} {' '.join(key)}"
            if actual != rounds:
                raise SystemExit(f"{label}: expected rounds {rounds}, got {actual}")
            if delay and settling_time(rows) != delay:
                raise SystemExit(f"{label}: expected settled RSS after {delay:g}s")
            for row in rows:
                for field in fields:
                    value = row.get(field)
                    if type(value) not in (float, int) or not math.isfinite(value) or value <= 0:
                        raise SystemExit(f"{label} round {row['round']}: invalid {field}={value}")
                if row["idle"] > row["peak"]:
                    raise SystemExit(f"{label} round {row['round']}: peak RSS below idle RSS")


def compare(groups, baseline):
    """只对两方成功轮次相同的组合求比值，每个协议、角色、方向权重相等。"""
    names = dict.fromkeys(name for programs in groups.values() for name in programs)
    if baseline not in names:
        raise SystemExit(f"no measurements for {baseline}")
    total = sum(baseline in programs for programs in groups.values())
    for name in names:
        if name == baseline:
            continue
        speeds, peaks, cpus, settled = [], [], [], []
        waits = set()
        for programs in groups.values():
            if name not in programs or baseline not in programs:
                continue
            left, right = programs[name], programs[baseline]
            if sorted(row.get("round", 0) for row in left) != sorted(row.get("round", 0) for row in right):
                continue
            delay = settling_time(left + right)
            waits.add(delay)
            for field, values in (("gbit", speeds), ("peak", peaks), ("cpu", cpus), ("settled", settled)):
                if field == "settled" and not delay:
                    continue
                num, den = (statistics.median(r[field] for r in rows) for rows in (left, right))
                if field != "cpu" or (num > 0 and den > 0):
                    values.append(num / den)
        text = f"{name}/{baseline} pairs={len(speeds)}/{total}"
        if speeds:
            text += (f" speed={statistics.geometric_mean(speeds):.2%} peak={statistics.geometric_mean(peaks):.2%}"
                     f" speed>=90%={sum(value >= 0.9 for value in speeds)}")
            if len(cpus) == len(speeds):
                text += f" cpu={statistics.geometric_mean(cpus):.2%}"
            if len(waits) == 1 and len(settled) == len(speeds):
                text += f" settled@{waits.pop():g}s={statistics.geometric_mean(settled):.2%}"
        print(text)


def summarize(paths, baseline=None, *, require=(), protocols=(), rounds=(), delay=0):
    """按协议、方向和角色输出各程序的中位数。"""
    groups = {}
    seen = set()
    for path in paths:
        for number, line in enumerate(Path(path).read_text().splitlines(), 1):
            row = json.loads(line) if line.startswith("{") else {}
            if row.get("ok") == "ok":
                key = row["proto"], row["role"], row["dir"]
                if "round" in row:
                    sample = (*key, row["prog"], row["round"])
                    if sample in seen:
                        raise SystemExit(f"{path}:{number}: duplicate sample {sample}")
                    seen.add(sample)
                groups.setdefault(key, {}).setdefault(row["prog"], []).append(row)
    if require:
        names = dict.fromkeys(require)
        if baseline:
            names[baseline] = None
        check_coverage(groups, names, protocols, rounds, delay)
    for key, programs in groups.items():
        fields = [("gbit", 2), ("cpu", 2), ("peak", 0)]
        if settling_time(row for rows in programs.values() for row in rows):
            fields.append(("settled", 1))
        cells = [
            f"{name} " + "/".join(
                f"{statistics.median(row[field] for row in rows):.{digits}f}"
                for field, digits in fields
            ) + f" (n={len(rows)})"
            for name, rows in programs.items()
        ]
        print(f"{' '.join(key):34}", " | ".join(cells))
    if baseline:
        compare(groups, baseline)


def schedule(programs, start, rounds):
    """续测时也沿用完整运行中该轮的测量顺序。"""
    for number in range(start, start + rounds):
        offset = (number - 1) % len(programs)
        yield number, programs[offset:] + programs[:offset]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("programs", nargs="*", metavar="NAME=PATH")
    parser.add_argument("--protocols", default=DEFAULT)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--start-round", type=int, default=1, help="Resume rotation at this round number.")
    parser.add_argument("--settle-seconds", type=float, default=0, help="Wait before sampling post-transfer RSS.")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--summarize", nargs="+", metavar="FILE", help="Print medians of earlier outputs.")
    parser.add_argument("--relative-to", metavar="NAME", help="Compare medians with this program in --summarize.")
    parser.add_argument("--require-complete", metavar="NAMES",
                        help="In --summarize, require all rounds and directions for these comma-separated programs.")
    args = parser.parse_args()
    if args.summarize and args.require_complete is None:
        return summarize(args.summarize, args.relative_to)
    if not args.summarize and (args.relative_to or args.require_complete is not None):
        parser.error("--relative-to and --require-complete require --summarize")
    if args.rounds < 1 or args.start_round < 1 or not 0 <= args.settle_seconds < float("inf"):
        parser.error("expected positive rounds and a non-negative, finite settling time")
    protocols = args.protocols.split(",")
    unsupported = set(protocols).difference(cases.transfer_protocols("", ""))
    if unsupported:
        parser.error(f"unknown protocols: {sorted(unsupported)}")
    if len(protocols) != len(set(protocols)):
        parser.error("each protocol must appear only once")
    if args.summarize:
        names = args.require_complete.split(",")
        if not all(names):
            parser.error("--require-complete expects comma-separated names")
        return summarize(args.summarize, args.relative_to, require=names, protocols=protocols,
                         rounds=range(args.start_round, args.start_round + args.rounds), delay=args.settle_seconds)
    extra = {}
    for program in args.programs:
        name, _, path = program.partition("=")
        if not name or not path:
            parser.error(f"expected NAME=PATH, got {program!r}")
        if name == "mihomo" or name in extra:
            parser.error(f"duplicate program name: {name}")
        extra[name] = Path(path).resolve()

    transfer = cases.transfer
    cases.send_in_pieces, cases.receive_slowly = send, receive
    cases.DEADLINE = 120
    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        # 换一个路径，便于把被测的 mihomo 与对端区分开。
        tested = shutil.copy(reference, Path(directory) / "tested")
        programs = [("mihomo", Path(tested)), *extra.items()]
        for number, order in schedule(programs, args.start_round, args.rounds):
            for protocol in protocols:
                for name, binary in order:
                    for role, server, client in (
                        ("server", binary, reference), ("client", reference, binary),
                    ):
                        row = {"prog": name, "role": role, "proto": protocol, "round": number}
                        cases.transfer = measure(transfer, binary, row, args.settle_seconds)
                        try:
                            cases.observe(server, client, [protocol])
                        except Exception as error:  # noqa: BLE001 - 记下后继续测其余组合
                            print(json.dumps(row | {"error": str(error)[:200]}), flush=True)


if __name__ == "__main__":
    main()
