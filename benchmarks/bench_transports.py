#!/usr/bin/env python3
"""各加密协议的单流吞吐、CPU 与内存。

被测程序依次担任服务端和客户端，另一端总是固定版 mihomo，各传 1 GiB。每行输出一条 JSON：
`gbit` 为吞吐，`cpu` 为被测进程用掉的 CPU 秒数，`idle` 与 `peak` 为传输前和传输中的 RSS（MiB）。
程序不支持某个角色时输出带 `error` 的一行。
"""

import argparse
import json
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
    """某个可执行文件的唯一进程。"""

    def __init__(self, binary):
        for entry in Path("/proc").iterdir():
            try:
                if entry.name.isdigit() and os.readlink(entry / "exe") == str(binary):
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


def measure(transfer, binary, row):
    def measured(proxy, origin, direction):
        if direction == "echo":
            return cases.SENT
        usage, stop = Usage(binary), threading.Event()
        idle = peak = usage.rss()

        def sample():
            nonlocal peak
            while not stop.wait(0.05):
                peak = max(peak, usage.rss())

        sampler = threading.Thread(target=sample)
        sampler.start()
        cpu, started = usage.cpu(), time.monotonic()
        try:
            outcome = transfer(proxy, origin, direction)
        except OSError as error:
            outcome = repr(error)
        elapsed = time.monotonic() - started
        cpu = usage.cpu() - cpu
        stop.set()
        sampler.join()
        result = {
            "ok": outcome, "gbit": round(TOTAL * 8 / 1e9 / elapsed, 2), "cpu": round(cpu, 2),
            "idle": round(idle, 1), "peak": round(peak, 1),
        }
        print(json.dumps(row | {"dir": direction} | result), flush=True)
        return outcome

    return measured


def summarize(paths):
    """按协议、方向和角色输出各程序的中位数。"""
    groups = {}
    for path in paths:
        for line in Path(path).read_text().splitlines():
            row = json.loads(line) if line.startswith("{") else {}
            if row.get("ok") == "ok":
                key = row["proto"], row["role"], row["dir"]
                groups.setdefault(key, {}).setdefault(row["prog"], []).append(row)
    for key, programs in groups.items():
        cells = [
            f"{name} " + "/".join(
                f"{statistics.median(row[field] for row in rows):.{digits}f}"
                for field, digits in (("gbit", 2), ("cpu", 2), ("peak", 0))
            ) + f" (n={len(rows)})"
            for name, rows in programs.items()
        ]
        print(f"{' '.join(key):34}", " | ".join(cells))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("programs", nargs="*", metavar="NAME=PATH")
    parser.add_argument("--protocols", default=DEFAULT)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--summarize", nargs="+", metavar="FILE", help="Print medians of earlier outputs.")
    args = parser.parse_args()
    if args.summarize:
        return summarize(args.summarize)

    transfer = cases.transfer
    cases.send_in_pieces, cases.receive_slowly = send, receive
    cases.DEADLINE = 120
    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        # 换一个路径，便于把被测的 mihomo 与对端区分开。
        tested = shutil.copy(reference, Path(directory) / "tested")
        programs = [("mihomo", Path(tested))]
        for program in args.programs:
            name, path = program.split("=", 1)
            programs.append((name, Path(path).resolve()))
        for _ in range(args.rounds):
            for protocol in args.protocols.split(","):
                for name, binary in programs:
                    for role, server, client in (
                        ("server", binary, reference), ("client", reference, binary),
                    ):
                        row = {"prog": name, "role": role, "proto": protocol}
                        cases.transfer = measure(transfer, binary, row)
                        try:
                            cases.observe(server, client, [protocol])
                        except Exception as error:  # noqa: BLE001 - 记下后继续测其余组合
                            print(json.dumps(row | {"error": str(error)[:200]}), flush=True)


if __name__ == "__main__":
    main()
