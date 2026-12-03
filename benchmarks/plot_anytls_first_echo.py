"""审计并绘制 AnyTLS 首次回显的系统调用时间段。"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median

from plot import ARCHITECTURES, CHINESE_FONT, DISPLAY_SERIES, Patch, chinese_font, plot_panel, plt


WRITES = {"sendto", "sendmsg", "write", "writev"}
READS = {"recvfrom", "recvmsg", "read", "readv"}
TITLES = (
    "请求至上游 TCP connect",
    "上游 TCP connect 至首次写入",
    "首次写入至上游首次响应",
    "上游首次响应至首条回显写入",
)


def stages(run):
    echo = run["echo"]
    if echo["completed"] != echo["requested"] or run["established_before"] or run["new_observed"] != 1:
        return None
    upstream = [event for event in run["events"] if event["side"] == "upstream"]
    connect = next((event["start"] for event in upstream if event["call"] == "connect"), None)
    sent = next((event["start"] for event in upstream if event["call"] in WRITES
                 and event["result"].isdigit() and int(event["result"])), None)
    received = next((event["start"] for event in upstream if event["call"] in READS
                     and event["result"].isdigit() and int(event["result"])), None)
    reply = next((event["start"] for event in run["events"] if event["side"] == "socks5"
                  and event["call"] in WRITES and event["result"] == "7"), None)
    times = (run["echo_start"], connect, sent, received, reply)
    if None in times or tuple(sorted(times)) != times:
        return None
    return [1000 * (end - start) for start, end in zip(times, times[1:])]


def draw(directory, font):
    reference = json.loads((Path(__file__).resolve().parents[1] / "compat/reference.json").read_text())
    meow = json.loads(Path(__file__).with_name("meow-lock.json").read_text())
    names = tuple(DISPLAY_SERIES)
    labels = None
    colors = [DISPLAY_SERIES[name][1] for name in names]
    audit = {}
    groups = defaultdict(list)
    for runner in sorted(directory.glob("anytls-relay-*")):
        build = json.loads((runner / "build.json").read_text())
        path = runner / "anytls-first-echo.json"
        if not path.is_file() or not path.stat().st_size:
            audit[runner.name] = {"build": build, "error": "missing or empty trace report"}
            continue
        report = json.loads(path.read_text())
        hashes = report["binaries"]
        identity = {
            "meow_lock_matches": build["meow"] == meow,
            "different_binaries": set(hashes) == set(names) and len(set(hashes.values())) == len(names),
            "build_hashes_match": build["sha256"] == {
                "baseline": hashes.get("baseline"), "candidate": hashes.get("oxidepath"),
            },
        }
        rounds = defaultdict(dict)
        incomplete = []
        ca_openings = defaultdict(list)
        for run in report["runs"]:
            name = run["binary"]
            stage = stages(run)
            if stage is None:
                incomplete.append({key: run[key] for key in ("round", "binary", "echo", "new_observed")})
            else:
                rounds[run["round"]][name] = stage
            ca_openings[name].append([
                1000 * (event["start"] - run["echo_start"]) for event in run["events"]
                if event["side"] == "trusted_ca"
            ])
        paired = {number: row for number, row in rounds.items() if set(row) == set(names)}
        audit[runner.name] = {
            "build": build, "architecture": report["architecture"], "checks": identity,
            "paired_stages_ms": paired, "unmatched_traces": incomplete, "ca_open_after_request_ms": ca_openings,
        }
        if all(identity.values()) and paired:
            baseline_label = "优化前" if build["baseline_kind"] == "previous" else "main 基线"
            current_labels = (
                f"mihomo {reference['version']}", f"meow-rs {meow['version']}",
                f"{baseline_label} {build['baseline'][:7]}", f"当前 {build['candidate'][:7]}",
            )
            if labels is not None and labels != current_labels:
                raise ValueError(f"{runner}: inconsistent runner versions")
            labels = current_labels
            groups[report["architecture"]].append(paired)
    (directory / "audit.json").write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n")
    if not groups:
        raise ValueError(f"{directory}: no complete traces")
    figure, axes = plt.subplots(2, 2, figsize=(11.6, 7.0))
    figure.subplots_adjust(left=0.13, right=0.97, top=0.81, bottom=0.11, hspace=0.68, wspace=0.35)
    figure.suptitle("AnyTLS · 空闲新建会话的首次回显诊断", fontproperties=font, fontsize=19, x=0.06, y=0.97, ha="left")
    figure.legend([Patch(color=color) for color in colors], labels, loc="upper left",
                  bbox_to_anchor=(0.055, 0.91), ncol=len(names), prop=font, frameon=False)
    for index, (axis, title) in enumerate(zip(axes.flat, TITLES)):
        plotted = []
        for architecture, label in ARCHITECTURES.items():
            replicas = groups.get(architecture)
            if not replicas:
                continue
            values = []
            for name in names:
                samples = [[row[name][index] for row in replica.values()] for replica in replicas]
                values.append((median(map(median, samples)), min(map(min, samples)), max(map(max, samples))))
            plotted.append((f"{label}\n{len(replicas)} 台", values, colors))
        plot_panel(axis, title, "毫秒", False, plotted, font)
    figure.text(0.06, 0.018, "strace 会改变系统调用耗时。图用于定位新会话路径中的等待阶段。",
                fontproperties=font, fontsize=9, color="#536175")
    figure.savefig(directory / "anytls-first-echo.png", dpi=144)
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--font", type=Path, default=CHINESE_FONT)
    args = parser.parse_args()
    with chinese_font(args.font) as font:
        draw(args.directory, font)


if __name__ == "__main__":
    main()
