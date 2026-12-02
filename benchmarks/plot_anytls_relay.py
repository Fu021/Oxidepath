"""绘制 AnyTLS 下载转发缓冲实验并输出逐份审计。"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median

from bench import summarize
from plot import ARCHITECTURES, CHINESE_FONT, DISPLAY_SERIES, Patch, chinese_font, plot_panel, plt


CURRENT_LABEL, _ = DISPLAY_SERIES["oxidepath"]
SERIES = {
    **{name: style for name, style in DISPLAY_SERIES.items() if name != "oxidepath"},
    "relay-8": (f"{CURRENT_LABEL} 8 KiB", "#649989"),
    "relay-32": (f"{CURRENT_LABEL} 32 KiB", "#018878"),
    "relay-64": (f"{CURRENT_LABEL} 64 KiB", "#135847"),
}
STREAMS = (1, 4, 8, 64)
PANELS = (
    ("下载吞吐", "goodput_mbps", "Gbit/s", 1e-3, True),
    ("客户端系统态 CPU", "cpu_system_seconds_per_gib", "CPU 秒/GiB", 1, False),
    ("客户端用户态 CPU", "cpu_user_seconds_per_gib", "CPU 秒/GiB", 1, False),
    ("客户端总 CPU", "cpu_seconds_per_gib", "CPU 秒/GiB", 1, False),
    ("下载峰值 RSS", "load_rss_peak_kib", "MiB", 1 / 1024, False),
    ("下载后短回显 P99", "rtt_p99_ms", "毫秒", 1, False),
)


def load(directory, stream_counts):
    reference = json.loads((Path(__file__).resolve().parents[1] / "compat/reference.json").read_text())
    meow = json.loads(Path(__file__).with_name("meow-lock.json").read_text())
    reports = defaultdict(list)
    audit = {}
    for runner in sorted(directory.glob("anytls-relay-*")):
        build_file = runner / "build.json"
        build = json.loads(build_file.read_text()) if build_file.is_file() else {}
        audit[runner.name] = {"build": build, "workloads": {}}
        for streams in stream_counts:
            filename = f"streams-{streams}.json"
            path = runner / filename
            if not path.is_file() or not path.stat().st_size:
                audit[runner.name]["workloads"][filename] = {"error": "missing or empty report"}
                continue
            report = json.loads(path.read_text())
            runs = report["runs"]
            binaries = report["binaries"]
            architecture = report["environment"]["architecture"]
            hashes = {name: binary["sha256"] for name, binary in binaries.items()}
            download = [run for run in runs if run["scenario"] == "anytls-tcp"]
            reuse = [run for run in runs if run["scenario"] == "anytls-reuse"]
            counts = {name: sum(run["binary"] == name for run in download) for name in SERIES}
            reuse_counts = {name: sum(run["binary"] == name and run["load"]["reuse"]["verified"]
                                     for run in reuse) for name in SERIES}
            reuse_issues = [
                {"binary": run["binary"], "round": run["round"],
                 "failures": run["load"]["failed_connections"],
                 "missed": run["load"]["missed_schedule"], "sockets": run["load"]["reuse"]}
                for run in reuse if not run["load"]["reuse"]["verified"]
                or run["load"]["failed_connections"] or run["load"]["missed_schedule"]
            ]
            warmup_retries = [
                {"binary": run["binary"], "round": run["round"], "first_attempt": run["failed_warmup"]}
                for run in runs if "failed_warmup" in run
            ]
            rounds = report["parameters"]["rounds"]
            if streams == 4 and reuse:
                paired = [
                    number for number in range(1, rounds + 1)
                    if all(any(run["binary"] == name and run["round"] == number
                               and run["load"]["reuse"]["verified"]
                               for run in reuse) for name in SERIES)
                ]
                report["reuse_paired_rounds"] = paired
                report["reuse_paired_summary"] = summarize(
                    [run for run in reuse if run["round"] in paired]
                )
            orders = [[run["binary"] for run in download if run["round"] == number]
                      for number in range(1, rounds + 1)]
            flags = {
                "mihomo_lock_matches": (
                    report["reference"]["commit"] == reference["commit"]
                    and report["reference"]["archive"] == reference["assets"][f"linux-{architecture}"]
                ),
                "meow_lock_matches": (build.get("meow") == meow and
                                      binaries.get("meow", {}).get("version", "").split()[-1:]
                                      == [meow["version"].removeprefix("v")]),
                "stream_count_matches": report["parameters"]["tcp_streams"] == streams,
                "candidate_controls_share_executable": len({hashes.get(f"relay-{size}") for size in (8, 32, 64)}) == 1,
                "compared_distinct_binaries": len(set(hashes.values())) == 4 and set(hashes) == set(SERIES),
                "balanced_full_download": (
                    set(counts.values()) == {rounds} and orders == report["parameters"]["proxy_run_orders"]
                    and all(set(position) == set(SERIES) for position in zip(*orders))
                ),
            }
            failed = [
                {"binary": run["binary"], "round": run["round"], "load": run["load"]["failed_streams"],
                 "short_echo_missing": run["latency"]["requested"] - run["latency"]["completed"]}
                for run in download
                if run["load"]["failed_streams"] or run["latency"]["requested"] != run["latency"]["completed"]
            ]
            audit[runner.name]["workloads"][filename] = {
                "architecture": architecture, "counts": counts, "reuse_verified": reuse_counts,
                "reuse_paired_rounds": report.get("reuse_paired_rounds", []),
                "reuse_issues": reuse_issues, "warmup_retries": warmup_retries,
                "failed_downloads_or_echoes": failed,
                "failure": report.get("failure"), **flags,
            }
            if all(flags.values()) and not failed:
                reports[streams].append(report)
    return reports, audit


def grouped(reports, key, scale, architectures):
    colors = [color for _, color in SERIES.values()]
    groups = []
    for architecture, label in ARCHITECTURES.items():
        if architecture not in architectures:
            continue
        summaries = [report["summary"] for report in reports
                     if report["environment"]["architecture"] == architecture]
        matches = (
            [summary[f"anytls-tcp/{name}"][key] for name in SERIES]
            for summary in summaries
        )
        values = list(matches)
        measurements = [
            (median(item["median"] for item in per_runner) * scale,
             min(item["min"] for item in per_runner) * scale,
             max(item["max"] for item in per_runner) * scale)
            for per_runner in zip(*values)
        ]
        groups.append((f"{label} · {len(values)} 台", measurements, colors))
    return groups


def draw(directory, reports, streams, font, architectures):
    figure, axes = plt.subplots(2, 3, figsize=(15, 9))
    figure.suptitle(f"AnyTLS 下载转发 · {streams} 条并发流", fontproperties=font, fontsize=20, y=0.96)
    handles = [Patch(facecolor=color, label=label, alpha=0.8) for label, color in SERIES.values()]
    figure.legend(handles=handles, prop=font, loc="upper center", ncol=6,
                  bbox_to_anchor=(0.5, 0.91), frameon=False)
    for axis, (title, key, unit, scale, higher) in zip(axes.flat, PANELS):
        plot_panel(axis, title, unit, higher, grouped(reports, key, scale, architectures), font)
    figure.text(0.04, 0.025, "圆点为各机中位数的中位数，细线覆盖每轮最小值和最大值。",
                fontproperties=font, fontsize=9, color="#536175")
    figure.subplots_adjust(left=0.085, right=0.98, top=0.84, bottom=0.09, hspace=0.43, wspace=0.43)
    figure.savefig(directory / f"relay-{streams}-streams.png", dpi=140)
    plt.close(figure)


def draw_reuse(directory, reports, font):
    figure, axes = plt.subplots(1, 3, figsize=(15, 6))
    figure.suptitle("AnyTLS 复用短流 · 同机配对验证通过的轮次", fontproperties=font, fontsize=19, y=0.96)
    handles = [Patch(facecolor=color, label=label, alpha=0.8) for label, color in SERIES.values()]
    figure.legend(handles=handles, prop=font, loc="upper center", ncol=6,
                  bbox_to_anchor=(0.5, 0.90), frameon=False)
    metrics = (
        ("成功速率", "connections_per_second", "次/秒", True),
        ("客户端 CPU", "cpu_cores", "核心", False),
        ("短流回显 P99", "rtt_p99_ms", "毫秒", False),
    )
    colors = [color for _, color in SERIES.values()]
    for axis, (title, metric, unit, higher) in zip(axes, metrics):
        groups = []
        for architecture, label in ARCHITECTURES.items():
            summaries = [report["reuse_paired_summary"] for report in reports
                         if report["environment"]["architecture"] == architecture
                         and report.get("reuse_paired_rounds")]
            values = [[summary[f"anytls-reuse/{name}"][metric] for name in SERIES]
                      for summary in summaries]
            measurements = [
                (median(value["median"] for value in group), min(value["min"] for value in group),
                 max(value["max"] for value in group)) for group in zip(*values)
            ]
            groups.append((f"{label} · {len(values)} 台", measurements, colors))
        plot_panel(axis, title, unit, higher, groups, font)
    figure.text(0.04, 0.04, "同机轮有任一组未通过复用验证时，六组一起剔除；原始结果和原因见审计。",
                fontproperties=font, fontsize=9, color="#536175")
    figure.subplots_adjust(left=0.085, right=0.98, top=0.79, bottom=0.13, wspace=0.43)
    figure.savefig(directory / "relay-reuse.png", dpi=140)
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--font", type=Path, default=CHINESE_FONT)
    parser.add_argument("--streams", nargs="+", type=int, choices=STREAMS, default=STREAMS)
    args = parser.parse_args()
    reports, audit = load(args.directory, args.streams)
    architectures = {workload["architecture"] for runner in audit.values()
                     for workload in runner["workloads"].values() if "architecture" in workload}
    with chinese_font(args.font) as font:
        for streams, data in sorted(reports.items()):
            draw(args.directory, data, streams, font, architectures)
        if any(report.get("reuse_paired_rounds") for report in reports.get(4, [])):
            draw_reuse(args.directory, reports[4], font)
    print(json.dumps(audit, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
