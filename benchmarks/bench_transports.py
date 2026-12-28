#!/usr/bin/env python3
"""各加密协议的单流吞吐、CPU 与内存。

被测程序依次担任服务端和客户端，另一端总是固定版 mihomo，默认各传 1 GiB。每行输出一条 JSON：
`gbit` 为吞吐，`cpu` 为被测进程用掉的 CPU 秒数，`idle` 与 `peak` 为传输前和传输中的 RSS（MiB）。
`started_at` 是传输开始时的 Unix 时间，`seconds` 是实际传输时间，不含回落等待。
指定 --settle-seconds 后另测传输结束后的 RSS。sha256 是该行被测程序的摘要。
rss_kib 来自同一份进程状态，executable 仅在传输计时之外读取主程序的可执行映射。
程序不支持某个角色时输出带 `error` 的一行。
"""

import argparse
import hashlib
from functools import partial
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

from bench_memory import executable_pages
import quic_delay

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


def send(connection, *, total=TOTAL):
    for _ in range(total // len(BLOCK)):
        connection.sendall(BLOCK)


def receive(connection, *, total=TOTAL):
    received, buffer = 0, bytearray(1 << 18)
    while received < total:
        count = connection.recv_into(buffer)
        if not count:
            return f"closed at {received}"
        received += count
    return "ok" if received == total else f"received {received}, expected {total}"


def configure_payload(mib):
    total = mib << 20
    cases.send_in_pieces = partial(send, total=total)
    cases.receive_slowly = partial(receive, total=total)
    return total


class Usage:
    """只统计本次启动的子进程，忽略使用同一个文件的常驻服务。"""

    def __init__(self, binary):
        for entry in Path("/proc").iterdir():
            try:
                if not entry.name.isdigit() or os.readlink(entry / "exe") != str(binary):
                    continue
                if int((entry / "stat").read_text().rsplit(")", 1)[1].split()[1]) == os.getpid():
                    self.process = entry
                    self.binary = binary
                    return
            except OSError:
                continue
        raise RuntimeError(f"{binary} is not running")

    def memory(self):
        sample = {}
        for line in (self.process / "status").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in ("VmRSS", "RssAnon", "RssFile", "RssShmem"):
                sample[key] = int(value.split()[0])
        if "VmRSS" not in sample:
            raise ProcessLookupError("RSS of the measured child is no longer available")
        return sample

    def executable(self):
        with (self.process / "smaps").open(errors="replace") as smaps:
            return executable_pages(smaps, self.binary)

    def cpu(self):
        fields = (self.process / "stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / TICKS


def measure(transfer, binary, row, settle_seconds, *, total=TOTAL, link=None):
    def measured(proxy, origin, direction):
        if direction == "echo":
            return cases.SENT
        if link:
            packets, drops = quic_delay.counters()
            udp = quic_delay.udp_counters()
        usage, stop = Usage(binary), threading.Event()
        executable = {"idle": usage.executable()}
        idle = peak = usage.memory()

        def sample():
            nonlocal peak
            while not stop.wait(0.05):
                try:
                    sample = usage.memory()
                    if sample["VmRSS"] > peak["VmRSS"]:
                        peak = sample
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
        memory = {"idle": idle, "peak": peak}
        result = {
            "ok": outcome, "gbit": round(total * 8 / 1e9 / elapsed, 4 if link else 2), "cpu": round(cpu, 2),
            "started_at": round(wall_time, 3), "seconds": round(elapsed, 6),
        }
        if settle_seconds:
            time.sleep(settle_seconds)
            memory["settled"] = usage.memory()
            executable["settled"] = usage.executable()
            result["settle_seconds"] = settle_seconds
        result.update({key: round(sample["VmRSS"] / 1024, 1) for key, sample in memory.items()})
        result.update(rss_kib=memory, executable=executable)
        if link:
            result["udp_counts"] = quic_delay.udp_delta(udp, quic_delay.udp_counters())
            final_packets, final_drops = quic_delay.counters()
            result.update(packets=final_packets - packets, drops=final_drops - drops)
        print(json.dumps(row | {"dir": direction} | result), flush=True)
        return outcome

    return measured


def settling_time(rows):
    waits = {r.get("settle_seconds") if "settled" in r else None for r in rows}
    return waits.pop() if len(waits) == 1 else None


def check_samples(rows, label, rounds, delay):
    actual = sorted(row.get("round", 0) for row in rows)
    if actual != rounds:
        raise SystemExit(f"{label}: expected rounds {rounds}, got {actual}")
    if delay and settling_time(rows) != delay:
        raise SystemExit(f"{label}: expected settled RSS after {delay:g}s")
    fields = ("gbit", "cpu", "idle", "peak")
    if delay:
        fields += ("settled",)
    for row in rows:
        for field in fields:
            value = row.get(field)
            if type(value) not in (float, int) or not math.isfinite(value) or value <= 0:
                raise SystemExit(f"{label} round {row['round']}: invalid {field}={value}")
        if row["idle"] > row["peak"]:
            raise SystemExit(f"{label} round {row['round']}: peak RSS below idle RSS")


def check_coverage(groups, names, protocols, rounds, delay):
    """两边漏测相同的方向或轮次时，单独比较成功记录仍会给出满覆盖。"""
    rounds = list(rounds)
    expected = set(itertools.product(protocols, ("client", "server"), ("upload", "download")))
    outside = groups.keys() - expected
    if outside:
        raise SystemExit(f"unexpected measurements: {sorted(outside)}")
    for key in sorted(expected):
        for name in names:
            rows = groups.get(key, {}).get(name, [])
            check_samples(rows, f"{name} {' '.join(key)}", rounds, delay)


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


def workload_of(row):
    """旧版数据都使用 1 GiB 原生回环。额外的队列丢包会改变实测条件。"""
    mib, rtt = row.get("mib", 1024), row.get("udp_rtt_ms")
    if type(mib) is not int or mib < 1:
        raise ValueError("invalid payload size")
    if "udp_rtt_ms" in row:
        quic_delay.check_rtt(rtt, row.get("measured_rtt_ms"))
        if (row.get("proto") not in quic_delay.PROTOCOLS or type(row.get("packets")) is not int
                or row["packets"] < 1 or type(row.get("drops")) is not int or row["drops"] != 0):
            raise ValueError("missing UDP traffic or netem drops")
        if "udp_counts" in row:
            counts = row["udp_counts"]
            quic_delay.check_udp_counts(counts)
            if not counts["InDatagrams"] or not counts["OutDatagrams"]:
                raise ValueError("no IPv4 UDP traffic")
    elif any(key in row for key in ("measured_rtt_ms", "packets", "drops", "udp_counts")):
        raise ValueError("missing configured UDP RTT")
    return mib, rtt


def check_memory_details(row):
    """有分项的新版样本须与总量相符，原来只记录 MiB 的样本仍可复算。"""
    if "rss_kib" not in row and "executable" not in row:
        return
    rss, mappings = row.get("rss_kib"), row.get("executable")
    phases = {"idle", "settled"} if "settled" in row else {"idle"}
    if (not isinstance(rss, dict) or set(rss) != phases | {"peak"}
            or not isinstance(mappings, dict) or set(mappings) != phases):
        raise ValueError("incomplete RSS or executable samples")
    parts = ("RssAnon", "RssFile", "RssShmem")
    for phase, sample in rss.items():
        if not isinstance(sample, dict) or any(
            type(sample.get(k)) is not int or sample[k] < 0 for k in ("VmRSS", *parts)
        ):
            raise ValueError(f"invalid RSS components at {phase}")
        if (sum(sample[k] for k in parts) != sample["VmRSS"]
                or round(sample["VmRSS"] / 1024, 1) != row.get(phase)):
            raise ValueError(f"inconsistent RSS at {phase}")
    if rss["peak"]["VmRSS"] < rss["idle"]["VmRSS"]:
        raise ValueError("peak RSS below idle RSS")
    for phase, info in mappings.items():
        if not isinstance(info, dict) or type(info.get("aligned_2m")) is not bool:
            raise ValueError(f"invalid executable mapping at {phase}")
        code = info.get("code_kib")
        if not isinstance(code, dict) or type(code.get("Rss")) is not int or code["Rss"] <= 0:
            raise ValueError(f"invalid executable RSS at {phase}")
        if info["aligned_2m"] != mappings["idle"]["aligned_2m"]:
            raise ValueError("executable alignment changed during transfer")


def read_groups(paths):
    """读取原始结果。旧数据可以没有摘要，每个程序名对应的文件必须一致。"""
    groups = {}
    digests = {}
    seen = set()
    workload = None
    for path in paths:
        for number, line in enumerate(Path(path).read_text().splitlines(), 1):
            row = json.loads(line) if line.startswith("{") else {}
            if "prog" in row:
                name = row["prog"]
                digest = row.get("sha256")
                if "sha256" in row and (not isinstance(digest, str) or len(digest) != 64
                                        or any(c not in "0123456789abcdef" for c in digest)):
                    raise SystemExit(f"{path}:{number}: invalid sha256 for {name}")
                if digests.setdefault(name, digest) != digest:
                    raise SystemExit(f"{path}:{number}: inconsistent sha256 for {name}")
            if row.get("ok") == "ok":
                try:
                    current = workload_of(row)
                    check_memory_details(row)
                    if "round" in row and (type(row["round"]) is not int or row["round"] < 1):
                        raise ValueError("expected a positive integer round")
                except ValueError as error:
                    raise SystemExit(f"{path}:{number}: {error}") from error
                if workload is not None and workload != current:
                    raise SystemExit(f"{path}:{number}: cannot mix payload sizes or network delays")
                workload = current
                key = row["proto"], row["role"], row["dir"]
                if "round" in row:
                    sample = (*key, row["prog"], row["round"])
                    if sample in seen:
                        raise SystemExit(f"{path}:{number}: duplicate sample {sample}")
                    seen.add(sample)
                groups.setdefault(key, {}).setdefault(row["prog"], []).append(row)
    return groups, workload, digests


def summarize(paths, baseline=None, *, require=(), protocols=(), rounds=(), delay=0):
    """按协议、方向和角色输出各程序的中位数。"""
    groups, workload, _ = read_groups(paths)
    if require:
        names = dict.fromkeys(require)
        if baseline:
            names[baseline] = None
        check_coverage(groups, names, protocols, rounds, delay)
    if workload is not None and workload != (1024, None):
        network = "loopback" if workload[1] is None else f"udp_rtt_ms={workload[1]}"
        print(f"payload={workload[0]}MiB {network}")
    for key, programs in groups.items():
        fields = [("gbit", 3 if workload[1] is not None else 2), ("cpu", 2), ("peak", 0)]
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
        for name, rows in programs.items():
            counters = [row["udp_counts"] for row in rows if "udp_counts" in row]
            if counters:
                totals = " ".join(f"{field}={sum(c[field] for c in counters)}" for field in quic_delay.UDP_FIELDS)
                print(f"  {name} UDP totals ({len(counters)}/{len(rows)}) {totals}")
    if baseline:
        compare(groups, baseline)


def schedule(programs, start, rounds):
    """续测时也沿用完整运行中该轮的测量顺序。"""
    for number in range(start, start + rounds):
        offset = (number - 1) % len(programs)
        yield number, programs[offset:] + programs[:offset]


def program_digests(programs):
    digests = {}
    for name, binary in programs:
        with binary.open("rb") as file:
            digests[name] = hashlib.file_digest(file, "sha256").hexdigest()
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("programs", nargs="*", metavar="NAME=PATH")
    parser.add_argument("--protocols", default=DEFAULT)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--start-round", type=int, default=1, help="Resume rotation at this round number.")
    parser.add_argument("--mib", type=int, help="Transfer size per direction in MiB (default: 1024).")
    parser.add_argument("--udp-rtt-ms", type=int, help="Add this RTT to QUIC only, in an isolated Linux namespace.")
    parser.add_argument("--settle-seconds", type=float, default=0, help="Wait before sampling post-transfer RSS.")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--summarize", nargs="+", metavar="FILE", help="Print medians of earlier outputs.")
    parser.add_argument("--relative-to", metavar="NAME", help="Compare medians with this program in --summarize.")
    parser.add_argument("--require-complete", metavar="NAMES",
                        help="In --summarize, require all rounds and directions for these comma-separated programs.")
    args = parser.parse_args()
    if args.summarize and (args.udp_rtt_ms is not None or args.mib is not None):
        parser.error("--summarize reads the payload size and UDP delay from the measurement file")
    if args.mib is None:
        args.mib = 1024
    if args.summarize and args.require_complete is None:
        return summarize(args.summarize, args.relative_to)
    if not args.summarize and (args.relative_to or args.require_complete is not None):
        parser.error("--relative-to and --require-complete require --summarize")
    if args.rounds < 1 or args.start_round < 1 or args.mib < 1 or not 0 <= args.settle_seconds < float("inf"):
        parser.error("expected positive rounds and MiB and a non-negative, finite settling time")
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

    link = None
    if args.udp_rtt_ms is not None:
        if not 0 <= args.udp_rtt_ms <= 500 or set(protocols) - quic_delay.PROTOCOLS:
            parser.error("--udp-rtt-ms expects 0..500 ms and only hysteria2, tuic or shadowquic protocols")
        if not args.reference_archive or not args.reference_archive.is_file():
            parser.error("an offline --reference-archive is required for --udp-rtt-ms")
        link = quic_delay.Delay.setup(args.udp_rtt_ms)
    transfer = cases.transfer
    total = configure_payload(args.mib)
    cases.DEADLINE = 120
    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        # 换一个路径，便于把被测的 mihomo 与对端区分开。
        tested = shutil.copy(reference, Path(directory) / "tested")
        programs = [("mihomo", Path(tested)), *extra.items()]
        digests = program_digests(programs)
        for number, order in schedule(programs, args.start_round, args.rounds):
            for protocol in protocols:
                for name, binary in order:
                    for role, server, client in (
                        ("server", binary, reference), ("client", reference, binary),
                    ):
                        row = {"prog": name, "role": role, "proto": protocol, "round": number, "sha256": digests[name]}
                        if args.mib != 1024 or link:
                            row["mib"] = args.mib
                        if link:
                            row.update(udp_rtt_ms=link.requested, measured_rtt_ms=link.measured)
                        cases.transfer = measure(transfer, binary, row, args.settle_seconds, total=total, link=link)
                        try:
                            cases.observe(server, client, [protocol])
                        except Exception as error:  # noqa: BLE001 - 记下后继续测其余组合
                            print(json.dumps(row | {"error": str(error)[:200]}), flush=True)


if __name__ == "__main__":
    main()
