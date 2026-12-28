"""复算实机 16 MiB 下载。固定一端，在同轮、同站点与同协议内比较另一端。"""
import argparse
import json
import math
from pathlib import Path
import re
from statistics import median

PROGRAMS = ("mihomo", "oxidepath")
SIZE = 16 * 1024**2


def rate(sample):
    """探测将 curl 总耗时记到 0.1 ms，平均速度记到 0.01 Mbit/s。"""
    if sample is None:
        return None
    ms, mbps = sample["ms"], sample["mbps"]
    if (any(type(v) not in (int, float) or not math.isfinite(v) or v <= 0 for v in (ms, mbps))
            or ms <= 0.05):
        raise ValueError("expected positive time and throughput")
    lower = SIZE * 8 / (ms + 0.05) / 1000
    upper = SIZE * 8 / (ms - 0.05) / 1000
    # speed_download 是整数 B/s，另留 1 B/s 的截断余量。
    if not lower - 0.005008 <= mbps <= upper + 0.005008:
        raise ValueError("speed and elapsed time disagree")
    return mbps


def validate(report):
    if (report["site"] not in ("A", "B") or report["server_order"] != list(PROGRAMS)
            or not re.fullmatch(r"0\.1\.0-alpha\.[1-9][0-9]*", report["version"])
            or report["protocol"] not in ("shadowquic", "tuic", "hysteria2") or report["bytes"] != SIZE):
        raise ValueError("invalid release or workload")
    digests = [report["body_sha256"]]
    for key in ("client_sha256", "server_sha256"):
        entries = report[key]
        if set(entries) != set(PROGRAMS):
            raise ValueError("invalid programs")
        digests.extend(entries.values())
    if len(set(digests)) != len(digests) or not all(re.fullmatch("[0-9a-f]{64}", d) for d in digests):
        raise ValueError("expected distinct program and body digests")
    previous = None
    complete, failures = [], 0
    for row in report["rounds"]:
        number, pairs = row["round"], row["pairs"]
        if (type(number) is not int or number < 12 or number % 12
                or (previous is not None and number != previous + 12)):
            raise ValueError("missing, duplicate or out-of-order download round")
        previous = number
        if row["first"] != PROGRAMS[(number // 12) % 2]:
            raise ValueError("unexpected client order")
        if set(pairs) != set(PROGRAMS) or any(set(paths) != set(PROGRAMS) for paths in pairs.values()):
            raise ValueError("expected two clients and two servers per round")
        values = [rate(pairs[c][s]) for c in PROGRAMS for s in PROGRAMS]
        if None in values:
            failures += values.count(None)
        else:
            complete.append((row["first"], values))
    return complete, failures


def summarize(reports, *, clients=False):
    fixed, compared = ("server", "client") if clients else ("client", "server")
    lines = [f"site release protocol rounds complete failures {fixed} first mihomo_Mbps oxidepath_Mbps {compared}_delta_%"]
    identity = None
    last = 0
    versions = set()
    for report in reports:
        rows, failures = validate(report)
        version, protocol = report["version"], report["protocol"]
        site = report["site"]
        plan = (site, protocol, report["body_sha256"], report["client_sha256"]["mihomo"], report["server_sha256"]["mihomo"])
        if identity is not None and identity != plan:
            raise ValueError("different workload, reference or route")
        identity = plan
        rounds = report["rounds"]
        if not rounds or rounds[0]["round"] <= last or version in versions:
            raise ValueError("expected distinct releases with ordered, non-overlapping rounds")
        last = rounds[-1]["round"]
        versions.add(version)
        for i, program in enumerate(PROGRAMS):
            # 顺序为客户端优先的 2 × 2 矩阵，固定服务端比较列，固定客户端比较行。
            if clients:
                first = len(rows) if i == 0 else 0
                values = [v[i::2] for _, v in rows]
            else:
                first = sum(label == program for label, _ in rows)
                values = [v[2*i:2*i+2] for _, v in rows]
            result = "- - -"
            if values:
                ref, own = zip(*values)
                delta = median((y / x - 1) * 100 for x, y in values)
                result = f"{median(ref):.2f} {median(own):.2f} {delta:+.2f}"
            lines.append(f"{site} {version} {protocol} {len(rounds)} {len(rows)} {failures} {program} {first} {result}")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", action="store_true", help="固定服务端，比较客户端")
    parser.add_argument("reports", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        print(summarize((json.loads(path.read_text()) for path in args.reports), clients=args.clients))
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(f"invalid report: {error}")
