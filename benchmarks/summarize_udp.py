"""按实发率复算 bench.py 单个 UDP 关联的四方回显数据。每份报告独立配对。"""
import argparse
import json
import math
from pathlib import Path
from statistics import median

from bench import udp_cpu_sets

PROXIES = ("mihomo", "meow", "baseline", "oxidepath")


def validate(load, count, seconds, payload, direct):
    counters = ("sent", "missed_schedule", "timely", "late", "lost")
    if any(type(load[k]) is not int or load[k] < 0 for k in counters):
        raise ValueError("invalid packet counter")
    sent = load["sent"]
    if (load["seconds"] != seconds or load["scheduled"] != count
            or load["send_errors"] != 0 or load["invalid_replies"] != 0
            or sent + load["missed_schedule"] != count
            or sent != load["timely"] + load["late"] + load["lost"]
            or load["received_bytes"] != load["timely"] * payload):
        raise ValueError("inconsistent UDP counters or invalid messages")
    if not sent or not math.isclose(load["loss_pct"], 100 * load["lost"] / sent):
        raise ValueError("expected loss as a fraction of actual sends")
    p99 = load["rtt_ms"]["p99"]
    if sent == load["lost"]:
        if p99 is not None:
            raise ValueError("no echoes for latency measurement")
    elif p99 is None or not math.isfinite(p99) or p99 < 0:
        raise ValueError("invalid echo latency")
    if not direct and (not math.isfinite(load["cpu_cores"]) or load["cpu_cores"] < 0):
        raise ValueError("invalid CPU usage")


def pair(report):
    p = report["parameters"]
    seconds, payload, rates, rounds = (p[k] for k in ("seconds", "udp_payload", "udp_rates", "rounds"))
    if (report["schema_version"] != 3 or report["suite"] != "direct" or p["udp_origin_process"] is not True
            or set(report["binaries"]) != set(PROXIES)
            or any(type(k) is not int or k < 1 for k in (rounds, payload, *rates))
            or not rates or len(set(rates)) != len(rates) or not math.isfinite(seconds) or seconds <= 0):
        raise ValueError("expected four proxies with a separate UDP echo process")
    cpus = p.get("udp_cpu_sets")
    if cpus is not None and cpus != {} and cpus != udp_cpu_sets(report["environment"]["cpu_affinity"]):
        raise ValueError("inconsistent UDP CPU allocation")
    targets = {f"udp-{rate}": rate for rate in rates}
    blocks = {rate: {n: {} for n in range(1, rounds + 1)} for rate in rates}
    for run in report["runs"]:
        rate, n = targets.get(run["scenario"]), run["round"]
        name, load = run["binary"], run["load"]
        if (run["workload"] != "udp" or rate is None or type(n) is not int or n not in blocks[rate]
                or name not in (*PROXIES, "direct") or name in blocks[rate][n]):
            raise ValueError("unknown or duplicate UDP run")
        validate(load, round(rate * seconds), seconds, payload, name == "direct")
        blocks[rate][n][name] = load

    for rate, rows in blocks.items():
        selected = []
        for n, row in rows.items():
            if len(row) != len(PROXIES) + 1:
                raise ValueError(f"incomplete UDP comparison at {rate} pps, round {n}")
            sent = [row[k]["sent"] for k in PROXIES]
            target = rate * seconds
            if 100 * min(sent) >= 95 * target and 100 * (max(sent) - min(sent)) <= 2 * target:
                selected.append(n)
        yield rate, rows, selected


def summarize(report):
    p = report["parameters"]
    lines = [f"seconds={p['seconds']} payload={p['udp_payload']} CPUs={p.get('udp_cpu_sets') or 'shared'}"]
    for rate, rows, selected in pair(report):
        direct = median(row["direct"]["sent"] / p["seconds"] for row in rows.values())
        lines.append(f"{rate} pps: rounds={selected} of {len(rows)}, direct={direct:.1f} pps")
        if not selected:
            continue
        for name in PROXIES:
            loads = [rows[n][name] for n in selected]
            sent = median(r["sent"] / p["seconds"] for r in loads)
            loss = median(r["loss_pct"] for r in loads)
            p99 = [r["rtt_ms"]["p99"] for r in loads]
            latency = "n/a" if None in p99 else f"{median(p99):.3f} ms"
            cpu = median(r["cpu_cores"] for r in loads)
            lines.append(f"  {name:10} {sent:,.0f} pps  loss={loss:.3f}%  p99={latency}  CPU={cpu:.2f}")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+")
    for path in parser.parse_args().reports:
        try:
            print(path, summarize(json.loads(path.read_text())))
        except (KeyError, TypeError, ValueError) as error:
            parser.error(f"{path}: invalid UDP echo report ({error})")
