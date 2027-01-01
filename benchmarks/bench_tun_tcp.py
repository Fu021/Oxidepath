#!/usr/bin/env python3
"""在隔离的 Linux 网络命名空间中，比较不同数量的空闲连接对 TUN TCP 新流量的影响。"""

import argparse
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time

from bench import cpu_seconds
from bench_memory_tun import EXTRA, checked_download, memory, proxy, start_origin, upload


def connect(index):
    return socket.create_connection((f"203.0.113.{index % 250 + 1}", 80), timeout=30)


def hold(index):
    client = connect(index)
    try:
        upload(client, 262144)
        checked_download(client, 262144)
        return client
    except BaseException:
        client.close()
        raise


def transfer_once(index, transfer, size):
    with connect(index) as client:
        transfer(client, size)


def measure_batch(pid, count, transfer, size):
    # 计时包括新连接的建立，上传必须收到服务端对完整数据的确认。
    with ThreadPoolExecutor(max_workers=count) as workers:
        before = sum(cpu_seconds(pid))
        start = time.perf_counter()
        tasks = [workers.submit(transfer_once, index, transfer, size) for index in range(count)]
        for task in tasks:
            task.result()
        elapsed = time.perf_counter() - start
        used = sum(cpu_seconds(pid)) - before
    return {
        "seconds": round(elapsed, 6), "bytes": count * size,
        "cpu_seconds": round(used, 6), "mbps": round(8e-6 * count * size / elapsed, 3),
        "memory": memory(pid),
    }


def record(data):
    print(json.dumps(data), flush=True)


def exercise(port, binary, key, args):
    count = key["held"]
    with proxy(binary, key["stack"], port, EXTRA.get(key["name"], {})) as pid:
        time.sleep(2)
        samples = {"idle": memory(pid)}
        with ExitStack() as cleanup:
            clients = []
            if count:
                with ThreadPoolExecutor(max_workers=2) as workers:
                    for client in workers.map(hold, range(count)):
                        clients.append(cleanup.enter_context(client))
                time.sleep(3)
            else:
                transfer_once(0, checked_download, 262144)
                transfer_once(1, upload, 262144)
            samples["ready"] = memory(pid)
            for flows in args.flows:
                size = args.mib * (1 << 20) // flows
                for trial in range(1, args.rounds + 1):
                    for direction, transfer in (("down", checked_download), ("up", upload)):
                        stats = measure_batch(pid, flows, transfer, size)
                        record(key | {"flows": flows, "trial": trial, "direction": direction} | stats)
            samples["after"] = memory(pid)
            # 最后向每条保持的连接发送新请求，验证旧连接都还能收发。
            for client in clients:
                checked_download(client, 8)
        if args.settle:
            time.sleep(args.settle)
            samples["settled"] = memory(pid)
        record(key | {"resumed": len(clients), "samples": samples})


def positive(value):
    return math.isfinite(value) and value > 0


def summarize(lines):
    """拒绝缺轮、重复、对端未确认、连接未恢复或长度与速率不符的记录。"""
    header, *rows = map(json.loads, lines)
    validate(Namespace(**header))
    keys = [(stack, name, held) for stack in header["stacks"]
            for held in header["held"] for name in header["programs"]]
    cases = [(flows, direction, trial) for flows in header["flows"]
             for trial in range(1, header["rounds"] + 1) for direction in ("down", "up")]
    if not keys:
        raise ValueError("missing programs")
    expected_bytes = header["mib"] * (1 << 20)
    stages = {"idle", "ready", "after"}
    if header["settle"]:
        stages.add("settled")
    samples, measurements = {}, {key: {} for key in keys}
    for row in rows:
        key = row["stack"], row["name"], row["held"]
        if key not in measurements or "error" in row:
            raise ValueError(f"unexpected or failed run: {key}")
        if "samples" in row:
            if key in samples or row.get("resumed") != key[2] or set(row["samples"]) != stages:
                raise ValueError(f"unexpected or incomplete connection summary: {key}")
            samples[key] = row["samples"]
            continue
        case = row["flows"], row["direction"], row["trial"]
        if case in measurements[key]:
            raise ValueError(f"duplicate measurement: {key} {case}")
        # Rates use three decimals and seconds use six. Check both rounding errors.
        if (row["bytes"] != expected_bytes or not positive(row["seconds"]) or not positive(row["mbps"])
                or not math.isfinite(row["cpu_seconds"]) or row["cpu_seconds"] < 0
                or not math.isclose(row["mbps"] * row["seconds"], 8e-6 * expected_bytes,
                                    abs_tol=0.0005 * row["seconds"] + 0.0000005 * row["mbps"])):
            raise ValueError(f"invalid transfer: {key} {case}")
        measurements[key][case] = row
    results = []
    for key in keys:
        runs = measurements[key]
        if key not in samples or runs.keys() != set(cases):
            raise ValueError(f"incomplete run: {key}")
        rss = samples[key]
        peaks = [item["memory"]["peak_rss_mib"] for item in runs.values()]
        if not all(map(positive, peaks)) or not all(positive(s["rss_mib"]) for s in rss.values()):
            raise ValueError(f"invalid RSS: {key}")
        peak = max(peaks)
        values = [rss["idle"]["rss_mib"], rss["ready"]["rss_mib"], peak]
        if "settled" in rss:
            values.append(rss["settled"]["rss_mib"])
        rates, costs = [], []
        for count in header["flows"]:
            for mode in ("down", "up"):
                group = [v for (flows, direction, _), v in runs.items() if (flows, direction) == (count, mode)]
                rates.append(round(statistics.median(v["mbps"] for v in group)))
                costs.append(round(statistics.median(v["cpu_seconds"] * (1 << 30) / v["bytes"] for v in group), 2))
        results.append((*key, values, rates, costs))
    return results


def validate(args):
    for values in (args.flows, args.held, args.stacks):
        if not values or len(set(values)) != len(values):
            raise ValueError("empty or duplicate test parameter")
    if (args.rounds < 1 or args.mib < 1 or min(args.held) < 0
            or args.settle < 0 or not math.isfinite(args.settle)):
        raise ValueError("invalid test parameter")
    total = args.mib * (1 << 20)
    if any(n <= 0 or total % n or not 0 < total // n < 2**32 for n in args.flows):
        raise ValueError("each flow needs a whole number of bytes between 1 and 2^32 - 1")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("programs", nargs="*", metavar="NAME=PATH")
    parser.add_argument("--meow", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--held", nargs="+", type=int, default=[0, 128])
    parser.add_argument("--flows", nargs="+", type=int, default=[1, 8])
    parser.add_argument("--stacks", nargs="+", choices=["gvisor", "system"], default=["gvisor"])
    parser.add_argument("--mib", type=int, default=128, help="每个方向、每轮所有流的总 MiB")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--settle-seconds", dest="settle", type=float, default=28)
    parser.add_argument("--summarize", type=Path, help="检查 JSONL 完整性并输出中位数")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.summarize:
        with args.summarize.open() as lines:
            results = summarize(lines)
        for stack, name, held, *fields in results:
            print("|", stack, "|", name, "|", held, "|", " | ".join(" / ".join(map(str, f)) for f in fields), "|")
        return
    try:
        validate(args)
    except ValueError as error:
        parser.error(str(error))
    if not args.inside:
        if not args.meow or not args.programs:
            parser.error("provide --meow and at least one NAME=PATH")
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))
        from run import install_reference

        with tempfile.TemporaryDirectory() as directory:
            ref = install_reference(args.reference_archive, Path(directory))
            cmd = ["unshare", "-rn", sys.executable, "-B", __file__, "--inside",
                   f"mihomo={ref}", f"meow={args.meow.resolve(strict=True)}", *args.programs,
                   "--held", *map(str, args.held), "--flows", *map(str, args.flows), "--stacks", *args.stacks,
                   "--rounds", str(args.rounds), "--mib", str(args.mib), "--settle-seconds", str(args.settle)]
            raise SystemExit(subprocess.call(cmd))
    programs = {}
    for spec in args.programs:
        name, sep, path = spec.partition("=")
        if not name or not sep or not path or name in programs:
            parser.error(f"invalid or repeated NAME=PATH: {spec}")
        programs[name] = Path(path).resolve(strict=True)
    digests = {}
    for name, path in programs.items():
        with path.open("rb") as handle:
            digests[name] = hashlib.file_digest(handle, "sha256").hexdigest()
    record({"machine": os.uname().machine, "programs": digests, "stacks": args.stacks, "held": args.held,
            "flows": args.flows, "mib": args.mib, "rounds": args.rounds, "settle": args.settle})
    listener = start_origin()
    failed = 0
    for stack in args.stacks:
        for count in args.held:
            for name, path in programs.items():
                key = {"stack": stack, "name": name, "held": count}
                print("testing", key, file=sys.stderr, flush=True)
                try:
                    exercise(listener.getsockname()[1], path, key, args)
                except (OSError, EOFError, RuntimeError, subprocess.TimeoutExpired) as error:
                    record(key | {"error": type(error).__name__, "detail": str(error)})
                    failed += 1
    if failed:
        raise SystemExit(f"{failed} incomplete measurements")


if __name__ == "__main__":
    main()
