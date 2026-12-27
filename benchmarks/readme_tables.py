#!/usr/bin/env python3
"""从四方回环实测复算中英文 README 和性能基准的表格，不运行代理或改动文档。"""

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
import re
from statistics import geometric_mean, median

from bench_transports import DEFAULT, check_coverage, check_samples, read_groups

DISPLAY = ("mihomo", "meow", "candidate")
DOWNLOADS = {
    "ss2022-aes-128": "Shadowsocks 2022", "trojan": "Trojan", "anytls": "AnyTLS",
    "vless-vision": "VLESS Vision", "vmess": "VMess", "hysteria2": "Hysteria2",
}
PROTOCOLS = DOWNLOADS | {
    "vless-grpc": "VLESS gRPC", "vless-xhttp": "VLESS XHTTP", "vmess-ws": "VMess WebSocket",
    "trojan-ws": "Trojan WebSocket", "trusttunnel": "TrustTunnel", "tuic": "TUIC",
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


def measurements(folder, binaries):
    extra = set(binaries).difference(DISPLAY)
    if len(extra) != 1 or not set(DISPLAY) <= binaries.keys():
        raise ValueError("expected mihomo, meow, the previous build and candidate")
    groups, workload, digests = read_groups([folder / "transports.jsonl"])
    if workload != (1024, None):
        raise ValueError("README uses 1 GiB loopback measurements without added delay")
    if digests != {name: binary["sha256"] for name, binary in binaries.items()}:
        raise ValueError("throughput and memory results must identify the same four binaries")
    check_coverage(groups, ["mihomo", "candidate", *extra], DEFAULT.split(","), range(1, 4), 3)
    return groups, extra.pop()


def calculate(folder):
    data = json.loads((folder / "memory.json").read_text())
    binaries = data["binaries"]
    if data["failures"]:
        raise ValueError("incomplete memory measurement")
    full = full_samples(folder, data)
    batches = [idle(folder / path, binaries, data["machine"]) for path in ("idle.jsonl", "idle-repeat.jsonl")]
    groups, _ = measurements(folder, binaries)
    # meow-rs 对部分协议不支持服务端角色。这里只要求表格里列出的客户端下载数据齐全。
    selected = {(p, "client", "download") for p in DOWNLOADS}
    for key in selected:
        check_samples(groups[key].get("meow", []), f"meow {' '.join(key)}", [1, 2, 3], 3)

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


def transport_table(folder):
    """有三轮失败记录才显示为空，缺少整个角色或部分轮次均报错。"""
    data = json.loads((folder / "memory.json").read_text())
    groups, previous = measurements(folder, data["binaries"])
    names = ("mihomo", "meow", previous, "candidate")
    failures = defaultdict(list)
    for line in (folder / "transports.jsonl").read_text().splitlines():
        row = json.loads(line)
        if row.get("ok") == "ok":
            continue
        if (row.get("prog") != "meow" or not row.get("error") or "dir" in row
                or type(row.get("round")) is not int):
            raise ValueError("unexpected transfer failure")
        failures[row["proto"], row["role"]].append(row["round"])

    lines = ["| 协议 | 客户端下载 | 客户端上传 | 服务端下载 | 服务端上传 | 峰值 RSS（MiB） |",
             "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for protocol in DEFAULT.split(","):
        peaks = {name: [] for name in names}
        cells = [PROTOCOLS[protocol]]
        for role in ("client", "server"):
            errors = sorted(failures.pop((protocol, role), []))
            for direction in ("download", "upload"):
                samples = groups[protocol, role, direction]
                meow = samples.get("meow", [])
                if errors:
                    if errors != [1, 2, 3] or meow:
                        raise ValueError(f"inconsistent meow failures for {protocol} {role}")
                else:
                    check_samples(meow, f"meow {protocol} {role} {direction}", [1, 2, 3], 3)
                values = []
                for name in names:
                    rows = samples.get(name, [])
                    peaks[name].extend(row["peak"] for row in rows)
                    values.append(f"{median(row['gbit'] for row in rows):.2f}" if rows else "—")
                cells.append(" / ".join(values))
        cells.append(" / ".join(f"{median(v):.0f}" if v else "—" for v in peaks.values()))
        lines.append("| " + " | ".join(cells) + " |")
    if failures:
        raise ValueError("unexpected meow measurements")
    return lines


def check_transport_table(doc, version, expected):
    parts = re.split(r"(?m)^(#{1,5} .+)$", doc)
    heading = f"##### {version}"
    sections = [body for title, body in zip(parts[1::2], parts[2::2]) if title == heading]
    if len(sections) != 1:
        raise ValueError(f"expected one {heading} heading")
    tables = [part.splitlines() for part in sections[0].strip().split("\n\n") if part.startswith(expected[0])]
    if tables != [expected]:
        raise ValueError(f"unexpected transport table for {version}")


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
    parser.add_argument("--check", action="store_true", help="核对文档中的表格")
    parser.add_argument("--transports", metavar="VERSION", help="只复算性能基准中指定版本的 12 行吞吐明细")
    args = parser.parse_args()
    if args.transports:
        expected = transport_table(args.folder)
        if args.check:
            path = Path(__file__).resolve().parents[1] / "docs/benchmark.md"
            check_transport_table(path.read_text(), args.transports, expected)
            print("docs/benchmark.md", args.transports, len(expected) - 2, "rows OK")
        else:
            print(*expected, sep="\n")
        return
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
