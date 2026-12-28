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
    if not direct:
        cpu, sample = load["cpu_seconds"], load["process_sample_seconds"]
        if (not math.isfinite(cpu) or cpu < 0 or not math.isfinite(sample) or sample <= 0
                or not math.isclose(cpu / sample, load["cpu_cores"])):
            raise ValueError("inconsistent CPU usage")
    if "udp_socket_drops" in load:
        counts = load["udp_socket_drops"]
        sides = {"client", "echo"} if direct else {"client", "listener", "outbound", "echo"}
        if set(counts) != sides or any(type(n) is not int or n < 0 for n in counts.values()):
            raise ValueError("invalid UDP socket drops")
        if "udp_socket_limits" in load:
            limits = load["udp_socket_limits"]
            if (set(limits) != sides or any(not isinstance(arr, list) or not arr for arr in limits.values())
                    or any(type(n) is not int or n < 1 for arr in limits.values() for n in arr)
                    or limits["echo"] != [load["udp_echo_rcvbuf"]]):
                raise ValueError("invalid UDP socket limits")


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
    sampling = set()
    for run in report["runs"]:
        rate, n = targets.get(run["scenario"]), run["round"]
        name, load = run["binary"], run["load"]
        if (run["workload"] != "udp" or rate is None or type(n) is not int or n not in blocks[rate]
                or name not in (*PROXIES, "direct") or name in blocks[rate][n]):
            raise ValueError("unknown or duplicate UDP run")
        validate(load, round(rate * seconds), seconds, payload, name == "direct")
        sampling.add(("udp_socket_drops" in load, "udp_socket_limits" in load, load.get("udp_echo_rcvbuf")))
        blocks[rate][n][name] = load

    if len(sampling) != 1:
        raise ValueError("missing or inconsistent UDP diagnostic data")
    observed, limits, buffer = sampling.pop()
    if p.get("udp_socket_limits", False) != limits or (limits and not observed):
        raise ValueError("inconsistent UDP socket limits")
    if p.get("udp_socket_drops", observed) != observed:
        raise ValueError("inconsistent UDP drop collection")
    if buffer is not None or p.get("udp_socket_drops") or p.get("udp_echo_rcvbuf") is not None:
        if type(buffer) is not int or buffer < 1:
            raise ValueError("missing or invalid UDP echo buffer size")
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


def drop_totals(loads):
    sides = ("listener", "echo", "outbound", "client")
    totals = {side: sum(r["udp_socket_drops"][side] for r in loads) for side in sides}
    lost = sum(r["lost"] for r in loads)
    totals["residual"] = lost - sum(totals.values())
    return f"lost={lost} " + " ".join(f"{side}={count}" for side, count in totals.items())


def cpu_per_echo(load):
    # 计时包含等待迟到回包的时间，CPU 总秒数不能用目标发包时长乘平均核数还原。
    replies = load["timely"] + load["late"]
    if not replies or not load["cpu_seconds"] or load.get("cpu_quantized"):
        return None
    return 1e6 * load["cpu_seconds"] / replies


def summarize(report):
    p = report["parameters"]
    lines = [f"seconds={p['seconds']} payload={p['udp_payload']} CPUs={p.get('udp_cpu_sets') or 'shared'}"]
    for rate, rows, selected in pair(report):
        if buffer := rows[1]["direct"].get("udp_echo_rcvbuf"):
            lines.append(f"echo SO_RCVBUF={buffer} bytes")
        direct = median(row["direct"]["sent"] / p["seconds"] for row in rows.values())
        lines.append(f"{rate} pps: rounds={selected} of {len(rows)}, direct={direct:.1f} pps")
        if not selected:
            continue
        costs = {}
        for name in PROXIES:
            loads = [rows[n][name] for n in selected]
            sent = median(r["sent"] / p["seconds"] for r in loads)
            loss = median(r["loss_pct"] for r in loads)
            p99 = [r["rtt_ms"]["p99"] for r in loads]
            latency = "n/a" if None in p99 else f"{median(p99):.3f} ms"
            cpu = median(r["cpu_cores"] for r in loads)
            times = [cpu_per_echo(r) for r in loads]
            costs[name] = times
            per_echo = "n/a" if None in times else f"{median(times):.3f} us"
            lines.append(f"  {name:10} {sent:,.0f} pps  loss={loss:.3f}%  p99={latency}  CPU={cpu:.2f}"
                         f"  CPU/echo={per_echo}")
            if "udp_socket_drops" in loads[0]:
                lines.append("    " + drop_totals(loads))
            if "udp_socket_limits" in loads[0]:
                for side in ("listener", "outbound"):
                    limits = sorted({n for r in loads for n in r["udp_socket_limits"][side]})
                    lines.append(f"    {side} SO_RCVBUF bytes={limits}")
        if None not in costs["oxidepath"] and None not in costs["baseline"]:
            ratios = [new / old for new, old in zip(costs["oxidepath"], costs["baseline"], strict=True)]
            lower = sum(r < 1 for r in ratios)
            lines.append(f"  oxidepath CPU/echo relative to baseline={median(ratios):.2%}  lower={lower}/{len(ratios)}")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+")
    for path in parser.parse_args().reports:
        try:
            print(path, summarize(json.loads(path.read_text())))
        except (KeyError, TypeError, ValueError) as error:
            parser.error(f"{path}: invalid UDP echo report ({error})")
