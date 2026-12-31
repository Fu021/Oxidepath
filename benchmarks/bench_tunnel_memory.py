#!/usr/bin/env python3
"""在独立的 Linux 网络命名空间内，通过 ZeroTier 核对长连接上传、尾包重传和内存回落。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import socket
from statistics import median
import subprocess
import sys
import time

from bench_tunnel import usage

MODES = {
    "sack": ("cubic", True),
    "no-sack": ("cubic", False),
    "bbr3": ("bbr3", True),
    "probe": ("bbr3", True),
}


def namespace():
    return os.readlink("/proc/self/ns/net")


def receive(stream, count):
    result = bytearray()
    while len(result) < count:
        block = stream.recv(count - len(result))
        if not block:
            raise EOFError("short read")
        result.extend(block)
    return bytes(result)


def serve(listener, size):
    listener.settimeout(45)
    with listener.accept()[0] as client:
        client.settimeout(60)
        # Linux struct tcp_info.tcpi_options & TCPI_OPT_SACK.
        sack = bool(client.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)[5] & 2)
        client.sendall(b"S" if sack else b"N")
        if receive(client, 1) != b"p":
            raise ValueError("missing probe marker")
        client.sendall(b"r")
        for _ in range(4):
            digest = hashlib.sha256()
            remaining = size
            while remaining:
                block = client.recv(min(remaining, 1 << 16))
                if not block:
                    raise EOFError("incomplete transfer")
                digest.update(block)
                remaining -= len(block)
            client.sendall(digest.digest())
        if client.recv(1):
            raise ValueError("extra upload data")
        client.sendall(b"done")


@contextmanager
def discard_udp(enabled):
    """短时丢弃本次测试命名空间内的 UDP，代理的回环 TCP 不经过该队列。"""
    state = {"drops": 0}
    if enabled:
        subprocess.run("tc qdisc add dev lo root handle 1: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0".split(),
                       check=True)
        subprocess.run("tc qdisc add dev lo parent 1:2 handle 20: netem loss 100%".split(), check=True)
        subprocess.run("tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff flowid 1:2".split(),
                       check=True)
    try:
        yield state
    finally:
        if enabled:
            time.sleep(0.025)
            stats = json.loads(subprocess.check_output(["tc", "-s", "-j", "qdisc", "show", "dev", "lo"]))
            subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], check=True)
            state["drops"] = next(q["drops"] for q in stats if q["handle"] == "20:")


def transfer(mixed, host, port, pid, mode, mib):
    probe = mode == "probe"
    block = random.Random(42).randbytes(1 << 16)
    digest = hashlib.sha256()
    for _ in range(mib * 16):
        digest.update(block)
    with socket.create_connection(("127.0.0.1", mixed), timeout=60) as client:
        client.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: bench\r\n\r\n".encode())
        head = bytearray()
        while not head.endswith(b"\r\n\r\n"):
            head.extend(receive(client, 1))
            if len(head) > 8192:
                raise ValueError("oversized response")
        if b" 200" not in head.split(b"\r\n")[0]:
            raise ConnectionError("CONNECT failed")
        flag = receive(client, 1)
        if flag != (b"S" if MODES[mode][1] else b"N"):
            raise ValueError(f"unexpected SACK negotiation: {flag!r}")
        time.sleep(0.2)
        with discard_udp(probe) as stats:
            start = time.monotonic()
            client.sendall(b"p")
        if receive(client, 1) != b"r":
            raise ValueError("missing probe response")
        elapsed = time.monotonic() - start
        if probe and not stats["drops"]:
            raise RuntimeError("probe never reached the drop queue")
        initial = usage(pid)
        results = []
        start = time.monotonic()
        for iteration in range(1, 5):
            for _ in range(mib * 16):
                client.sendall(block)
            if receive(client, 32) != digest.digest():
                raise ValueError("byte mismatch")
            results.append({"mib": iteration * mib, "seconds": round(time.monotonic() - start, 3),
                            **usage(pid)})
        client.shutdown(socket.SHUT_WR)
        if receive(client, 4) != b"done":
            raise ValueError("missing final receipt")
        return {"sack": flag == b"S", "probe_ms": round(elapsed * 1000, 2), "udp_drops": stats["drops"],
                "initial": initial, "progress": results}


def measure(binary, mode, mib, settle, parent_fd):
    import zerotier_transport_cases as cases

    check_namespace(parent_fd)
    algorithm, sack = MODES[mode]
    key = Path("/proc/sys/net/ipv4/tcp_sack")
    key.write_text("1\n" if sack else "0\n")
    with cases.setting(binary, **{"ip-stack": {"congestion-controller": algorithm}}) as (program, _, _, _, echo):
        with program() as mixed:
            if not cases.reach(mixed, echo, 60):
                raise RuntimeError("peer did not become ready")
            pid = program.process.pid
            with ThreadPoolExecutor(1) as pool, socket.create_server(("0.0.0.0", 0)) as listener:
                future = pool.submit(serve, listener, mib << 20)
                row = transfer(mixed, cases.base.PEER_IP, listener.getsockname()[1], pid, mode, mib)
                future.result(timeout=15)
            time.sleep(settle)
            return {**row, "algorithm": algorithm, "settled": usage(pid)}


def check_namespace(fd):
    # 父进程把原网络命名空间的只读描述符传进来。进入用户命名空间
    # 后可能无权查看父进程的 /proc，但总能检查自己的描述符和网卡。
    original = os.readlink(f"/proc/self/fd/{fd}")
    os.close(fd)
    if (not original.startswith("net:[") or namespace() == original
            or socket.if_nameindex() != [(1, "lo")]):
        raise RuntimeError("an isolated network namespace is required")


def samples(row):
    return [row["initial"], *row["progress"], row["settled"]]


def peak(row):
    return max(max(sample["rss_mib"], sample["peak_rss_mib"]) for sample in samples(row))


def checked_groups(header, rows):
    """检查每轮协商结果与累计字节数，拒绝残缺、重复或混用不同算法的记录。"""
    programs, modes = header["programs"], header["modes"]
    rounds, mib = header["rounds"], header["mib_per_step"]
    if (not programs or not all(re.fullmatch("[0-9a-f]{64}", v) for v in programs.values())
            or header["steps"] != 4 or mib < 1 or rounds < 1 or header["settle"] < 0
            or not modes or not set(modes) <= MODES.keys() or len(set(modes)) != len(modes)):
        raise ValueError("invalid header")
    groups = {(mode, name): {} for mode in modes for name in programs}
    for row in rows:
        mode, name, index = row["mode"], row["name"], row["round"]
        group = groups.get((mode, name))
        if group is None or not 1 <= index <= rounds or index in group:
            raise ValueError("unexpected result or duplicate round")
        if (not isinstance(row["sack"], bool) or (row["algorithm"], row["sack"]) != MODES[mode]
                or (row["udp_drops"] > 0) != (mode == "probe") or row["udp_drops"] < 0
                or not math.isfinite(row["probe_ms"]) or row["probe_ms"] <= 0):
            raise ValueError("unexpected TCP options or probe result")
        progress = row["progress"]
        if [item["mib"] for item in progress] != [mib * n for n in range(1, 5)]:
            raise ValueError("incomplete upload")
        times = [0, *(item["seconds"] for item in progress)]
        if any(not math.isfinite(b) or b <= a for a, b in zip(times, times[1:])):
            raise ValueError("unexpected upload time")
        if any(not math.isfinite(entry[field]) or entry[field] <= 0
               for entry in samples(row) for field in ("rss_mib", "peak_rss_mib")):
            raise ValueError("invalid RSS sample")
        group[index] = row
    if any(len(group) != rounds for group in groups.values()):
        raise ValueError("missing result")
    return groups


def summarize(path):
    with path.open(encoding="utf-8") as f:
        header = json.loads(next(f))
        groups = checked_groups(header, map(json.loads, f))
    print("| 场景 | 程序 | 负载前 | 四个检查点 | 峰值 | 回落 |")
    print("| --- | --- | ---: | ---: | ---: | ---: |")
    for (mode, name), group in groups.items():
        def rss(key):
            return f"{median(sample[key]['rss_mib'] for sample in group.values()):.1f}"
        points = " / ".join(f"{median(sample['progress'][i]['rss_mib'] for sample in group.values()):.1f}"
                            for i in range(4))
        high = median(peak(row) for row in group.values())
        print(f"| {mode} | {name} | {rss('initial')} | {points} | {high:.1f} "
              f"| {rss('settled')} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executables", nargs="*", metavar="NAME=EXECUTABLE")
    parser.add_argument("--summarize", type=Path, help="核对原始记录并按场景汇总 RSS 中位数，单位 MiB")
    parser.add_argument("--mib", type=int, default=64, help="每个检查点上传的 MiB，合计四次")
    parser.add_argument("--settle", type=int, default=28)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--modes", default=",".join(MODES))
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.summarize:
        if args.executables or args.worker is not None:
            parser.error("unexpected executable in summary mode")
        summarize(args.summarize)
        return
    if not args.executables:
        parser.error("expected at least one executable")
    modes = args.modes.split(",")
    if (args.mib < 1 or args.settle < 0 or args.rounds < 1 or len(set(modes)) != len(modes)
            or not set(modes) <= MODES.keys()):
        parser.error("invalid load or mode")
    if args.worker is not None:
        if len(args.executables) != 1 or len(modes) != 1:
            parser.error("a worker expects one executable and one mode")
        print(json.dumps(measure(Path(args.executables[0]), modes[0], args.mib, args.settle, args.worker)))
        return
    programs = {}
    for item in args.executables:
        name, _, path = item.partition("=")
        if name in programs or not re.fullmatch(r"[a-zA-Z0-9_.-]+", name) or not Path(path).is_file():
            parser.error("expected unique NAME=EXECUTABLE arguments")
        programs[name] = Path(path).resolve()
    print(json.dumps({"machine": platform.machine(), "modes": modes, "mib_per_step": args.mib,
                      "steps": 4, "settle": args.settle, "rounds": args.rounds,
                      "programs": {n: hashlib.sha256(p.read_bytes()).hexdigest() for n, p in programs.items()}}),
          flush=True)
    for n in range(args.rounds):
        for mode in modes:
            names = list(programs)
            index = n % len(names)
            for name in names[index:] + names[:index]:
                with open("/proc/self/ns/net", "rb") as parent:
                    command = ["unshare", "-rnm", sys.executable, "-B", __file__, "--worker", str(parent.fileno()),
                               "--mib", str(args.mib), "--settle", str(args.settle), "--modes", mode, programs[name]]
                    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, timeout=360 + args.settle,
                                            pass_fds=(parent.fileno(),))
                result.check_returncode()
                row = json.loads(result.stdout.splitlines()[-1])
                print(json.dumps({"round": n + 1, "name": name, "mode": mode, **row}), flush=True)


if __name__ == "__main__":
    main()
