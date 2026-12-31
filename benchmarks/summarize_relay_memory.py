"""复算发布基准中 500 条 HTTP 连接和 UDP 会话的内存。仅分析已有报告。"""
import argparse
import json
import math
from pathlib import Path
import re
from statistics import median

from readme_tables import DISPLAY, rss


def reading(point):
    anonymous = point["anonymous_mib"]
    fds = point["fds"]
    if (type(anonymous) not in (float, int) or not math.isfinite(anonymous) or anonymous < 0
            or type(fds) is not int or fds < 1):
        raise ValueError("invalid anonymous memory or descriptor count")
    return rss(point), anonymous, fds


def http(report):
    scenario = report["scenario"]
    order = ["mihomo", "meow", "baseline", "candidate"]
    if (scenario not in ("keep-alive", "single-post") or list(report["binaries"]) != order
            or report["count"] != 500 or report["bytes"] != 65536 or len(report["rounds"]) != 3
            or report.get("ready_hold_seconds", 0) != 0 or report["hold_seconds"] != 2
            or report["cooldown_seconds"] != 10):
        raise ValueError("expected the standard three rounds of 500 HTTP connections")
    rows = {name: [] for name in order}
    phases = ("idle", "ready", "sending", "peak", "held", "after")
    for measurements in report["rounds"]:
        if list(measurements) != order:
            raise ValueError("missing or out-of-order HTTP run")
        order = order[1:] + order[:1]
        for name, row in measurements.items():
            if "unsupported" in row:
                if (scenario != "keep-alive" or name != "meow" or row["requests"] != 500
                        or row["unsupported"] != "Connection: close after GET"):
                    raise ValueError("unexpected HTTP exclusion")
                continue
            if (row["requests"] != (500 if scenario == "single-post" else 1500)
                    or row["sending"]["origin_pending"] != 500
                    or type(row["samples"]) is not int or row["samples"] < 2
                    or rss(row["peak"]) < rss(row["sending"])):
                raise ValueError(f"{name}: incomplete HTTP workload or peak")
            rows[name].append([reading(row[key]) for key in phases])
    for name, points in rows.items():
        if not points:
            yield f"{name} skipped (Connection: close after GET)"
            continue
        if len(points) != 3:
            raise ValueError(f"{name}: inconsistent keep-alive support")
        yield name + " " + " ".join(
            format_point(label, tuple(map(median, zip(*samples))))
            for label, samples in zip(phases, zip(*points))
        )


def udp(report):
    routes = [report[key] for key in ("udp_socks5_via", "udp_ss_via", "udp_vless_via", "udp_vmess_via") if key in report]
    mode = report.get("udp_after_close")
    if (len(routes) > 1 or (routes and routes[0] not in ("direct", "ss", "socks5"))
            or any(report.get(key, "direct") != "direct" for key in ("udp_vless_via", "udp_vmess_via"))
            or mode not in (None, "quiet", "echo") or report["failures"]
            or set(report["udp"]) != set(report["binaries"])):
        raise ValueError("invalid or incomplete UDP report")
    hops = {}
    if routes:
        hops["last"] = 500
        if routes[0] != "direct":
            hops["first"] = 500
    for name, row in report["udp"].items():
        if (row["sessions"] != 500 or row["payload_bytes"] != 1200 or len(row["active"]) != 16
                or row.get("hop_sessions", {}) != hops):
            raise ValueError(f"{name}: unexpected UDP workload or hop count")
        points = {"idle": reading(row["idle"]), "associated": reading(row["associated"]),
                  "peak": max(map(reading, row["active"]), key=lambda p: p[0]), "held": reading(row["held"])}
        for seconds in ((10, 57, 61, 65, 66, 68, 70, 72, 80, 86, 91) if mode else (10, 70)):
            key = f"closed-{seconds}"
            elapsed = row[key]["elapsed_seconds"]
            if type(elapsed) not in (float, int) or not seconds <= elapsed < seconds + 1:
                raise ValueError(f"{name}: mistimed sample {key}")
            point = reading(row[key])
            if seconds in (10, 70, 91):
                points[key] = point
        yield name + " " + " ".join(format_point(label, p) for label, p in points.items())
    if report["retried"]:
        yield f'retries {len(report["retried"])}'


def format_point(label, point):
    total, anonymous, fds = point
    return f"{label}={total:.1f}/{anonymous:.1f}/{fds}"


def summarize(reports):
    lines = ["RSS MiB / anonymous MiB / fds"]
    builds = {}
    for label, report in reports:
        binaries = report["binaries"]
        if not set(DISPLAY) <= binaries.keys() or len(binaries) > 4:
            raise ValueError(f"{label}: missing or extra binaries")
        for name, binary in binaries.items():
            # HTTP 叫 baseline，UDP 按版本号命名。部分旧版本不支持相应的 UDP 组合。
            role = name if name in DISPLAY else "baseline"
            digest = binary["sha256"]
            identity = (report["machine"], digest)
            if not re.fullmatch("[0-9a-f]{64}", digest) or identity != builds.setdefault(role, identity):
                raise ValueError(f"{label}: inconsistent binary or architecture for {name}")
        lines.append(str(label))
        lines.extend(udp(report) if "udp" in report else http(report))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+")
    args = parser.parse_args()
    print(summarize((path.name, json.loads(path.read_text())) for path in args.reports))


if __name__ == "__main__":
    main()
