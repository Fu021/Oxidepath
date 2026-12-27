#!/usr/bin/env python3
"""从四方回环实测复算中英文 README 的表格，不运行代理或改动文档。"""

import argparse
import json
import math
from pathlib import Path
import re
from statistics import geometric_mean, median

from bench_transports import DEFAULT, check_coverage, read_groups

DISPLAY = ("mihomo", "meow", "candidate")
DOWNLOADS = {
    "ss2022-aes-128": "Shadowsocks 2022", "trojan": "Trojan", "anytls": "AnyTLS",
    "vless-vision": "VLESS Vision", "vmess": "VMess", "hysteria2": "Hysteria2",
}
PHASES = {
    "minimal": ("最简配置，空闲", "Minimal configuration, idle"),
    "idle": ("完整配置，空闲", "Full configuration, idle"),
    "download_peak": ("完整配置，1,000 条连接下载期间的采样峰值",
                      "Full configuration, sampled peak during 1,000 downloads"),
    "downloaded": ("完整配置，1,000 条连接下载后", "Full configuration, after 1,000 connections download"),
    "disconnected": ("完整配置，连接全部断开后", "Full configuration, after all connections close"),
}


def rss(sample):
    value = sample["rss_mib"]
    if type(value) not in (float, int) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"invalid rss_mib={value}")
    return value


def idle(path, binaries, machine):
    header, *rows = (json.loads(line) for line in path.read_text().splitlines())
    if header.get("scenario", "minimal") != "minimal":
        raise ValueError(f"{path}: expected the minimal configuration")
    if header["machine"] != machine or header["binaries"] != binaries:
        raise ValueError(f"{path}: measurements are from different builds or architectures")
    samples = {}
    for row in rows:
        key = row["name"], row["round"]
        last = row["observations"][-1]
        if type(row["round"]) is not int or key in samples or last["after"] != 8:
            raise ValueError(f"{path}: duplicate or mistimed idle sample for {key}")
        samples[key] = rss(last)
    if set(samples) != {(name, i) for name in binaries for i in range(1, 6)}:
        raise ValueError(f"{path}: expected 5 starts for each program")
    return samples


def table_row(title, values, rank, digits):
    best = f"{rank(values):.{digits}f}"
    cells = [f"{value:.{digits}f}" for value in values]
    return "| " + " | ".join([title] + [f"**{cell}**" if cell == best else cell for cell in cells]) + " |"


def full_samples(folder, data):
    """旧结果只有首次测量。附有四轮复测时，首轮也参与各列中位数。"""
    rows = [data["scenarios"]["all"]]
    path = folder / "memory-full.json"
    if not path.exists():
        return rows
    extra = json.loads(path.read_text())
    if (extra["failures"] or extra["machine"] != data["machine"] or extra["binaries"] != data["binaries"]
            or not re.fullmatch("[0-9a-f]{64}", data.get("geosite_sha256") or "")
            or extra["geosite_sha256"] != data["geosite_sha256"]):
        raise ValueError("incomplete full runs or different builds, architectures or GeoSite data")
    full = extra["full"]
    if full["connections"] != 1000 or full["download_bytes"] != 2_000_000 or len(full["rounds"]) != 4:
        raise ValueError("expected four rotations of the full 1,000-connection workload")
    names = list(data["binaries"])
    if list(rows[0]) != names:
        raise ValueError("invalid initial memory measurements")
    for start, row in enumerate(full["rounds"]):
        if list(row) != names[start:] + names[:start]:
            raise ValueError("incomplete or out-of-order full memory measurements")
        rows.append(row)
    for row in rows:
        for phases in row.values():
            for key in ("idle", "connected", "download_peak", "downloaded", "disconnected", "reloaded-1", "reloaded-10"):
                if key not in phases:
                    raise ValueError(f"missing full memory phase {key}")
                rss(phases[key])
    return rows


def calculate(folder):
    data = json.loads((folder / "memory.json").read_text())
    binaries = data["binaries"]
    extra = set(binaries).difference(DISPLAY)
    if len(extra) != 1 or not set(DISPLAY) <= binaries.keys():
        raise ValueError("expected mihomo, meow, the previous build and candidate")
    if data["failures"]:
        raise ValueError("incomplete memory measurement")
    full = full_samples(folder, data)
    batches = [idle(folder / path, binaries, data["machine"]) for path in ("idle.jsonl", "idle-repeat.jsonl")]
    groups, workload, digests = read_groups([folder / "transports.jsonl"])
    if workload != (1024, None):
        raise ValueError("README uses 1 GiB loopback measurements without added delay")
    if digests != {name: binary["sha256"] for name, binary in binaries.items()}:
        raise ValueError("throughput and memory results must identify the same four binaries")
    check_coverage(groups, ["mihomo", "candidate", *extra], DEFAULT.split(","), range(1, 4), 3)
    # meow-rs 对部分协议不支持服务端角色。这里只要求表格里列出的客户端下载数据齐全。
    selected = {(p, "client", "download") for p in DOWNLOADS}
    for key in selected:
        samples = groups[key].get("meow", [])
        if sorted(row["round"] for row in samples) != [1, 2, 3]:
            raise ValueError(f"incomplete meow measurements for {key}")
        if any(row["settle_seconds"] != 3 or type(row["gbit"]) not in (int, float)
               or not math.isfinite(row["gbit"]) or row["gbit"] <= 0 for row in samples):
            raise ValueError(f"invalid meow measurements for {key}")

    def speed(samples):
        return median(r["gbit"] for r in samples)

    ratios = [speed(r["candidate"]) / speed(r["mihomo"]) for r in groups.values()]
    docs = {"README.md": [], "README.en.md": []}
    for phase, labels in PHASES.items():
        if phase == "minimal":
            values = [median(batch[name, i] for batch in batches for i in range(1, 6)) for name in DISPLAY]
        else:
            values = [median(rss(row[name][phase]) for row in full) for name in DISPLAY]
        for lines, label in zip(docs.values(), labels):
            lines.append(table_row(label, values, min, 1))
    for protocol, label in DOWNLOADS.items():
        results = groups[protocol, "client", "download"]
        values = [speed(results[name]) for name in DISPLAY]
        for lines in docs.values():
            lines.append(table_row(label, values, max, 2))
    return docs, ratios


def check_lines(doc, expected):
    lines = doc.splitlines()
    for row in expected:
        prefix = row.split("|", 2)[1]
        actual = [line for line in lines if line.startswith(f"|{prefix}|")]
        if actual != [row]:
            raise ValueError(f"expected {row}, got {actual}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="包含内存和吞吐原始结果的目录")
    parser.add_argument("--check", action="store_true", help="核对两个 README 中的 11 行数据及加粗位置")
    args = parser.parse_args()
    docs, ratios = calculate(args.folder)
    for name, expected in docs.items():
        if args.check:
            check_lines((Path(__file__).resolve().parents[1] / name).read_text(), expected)
            print(name, len(expected), "rows OK")
        else:
            print(name, *expected, sep="\n")
    print(f"candidate/mihomo: geometric mean {geometric_mean(ratios):.2%}, "
          f"at least 90% in {sum(r >= 0.9 for r in ratios)}/{len(ratios)} cases")


if __name__ == "__main__":
    main()
