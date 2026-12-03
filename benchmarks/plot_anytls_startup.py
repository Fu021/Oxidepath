"""审计并绘制 AnyTLS 进程启动到监听就绪的时间。"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median

from plot import ARCHITECTURES, CHINESE_FONT, DISPLAY_SERIES, Patch, chinese_font, plot_panel, plt


def draw(directory, font):
    reference = json.loads((Path(__file__).resolve().parents[1] / "compat/reference.json").read_text())
    meow = json.loads(Path(__file__).with_name("meow-lock.json").read_text())
    names = tuple(DISPLAY_SERIES)
    audit = {}
    groups = defaultdict(list)
    labels = None
    for runner in sorted(directory.glob("anytls-relay-*")):
        build = json.loads((runner / "build.json").read_text())
        path = runner / "anytls-startup.json"
        if not path.is_file() or not path.stat().st_size:
            audit[runner.name] = {"build": build, "error": "missing or empty startup report"}
            continue
        report = json.loads(path.read_text())
        hashes = report["binaries"]
        checks = {
            "meow_lock_matches": build["meow"] == meow,
            "different_binaries": set(hashes) == set(names) and len(set(hashes.values())) == len(names),
            "build_hashes_match": build["sha256"] == {
                "baseline": hashes.get("baseline"), "candidate": hashes.get("oxidepath"),
            },
        }
        rounds = defaultdict(dict)
        for run in report["runs"]:
            row = rounds[run["round"]]
            if run["binary"] in row or run["startup_ms"] < 0:
                raise ValueError(f"{runner}: invalid or duplicate startup sample")
            row[run["binary"]] = run["startup_ms"]
        paired = {number: row for number, row in rounds.items() if set(row) == set(names)}
        audit[runner.name] = {
            "build": build, "architecture": report["architecture"], "checks": checks,
            "intended_rounds": report["rounds"], "paired_startup_ms": paired,
            "incomplete_rounds": {number: row for number, row in rounds.items() if number not in paired},
        }
        if not all(checks.values()) or not paired:
            continue
        baseline_label = "优化前" if build["baseline_kind"] == "previous" else "main 基线"
        versions = {
            "mihomo": reference["version"], "meow": meow["version"],
            "baseline": build["baseline"][:7], "oxidepath": build["candidate"][:7],
        }
        current_labels = tuple(
            f"{baseline_label if name == 'baseline' else DISPLAY_SERIES[name][0]} {versions[name]}"
            for name in names
        )
        if labels is not None and labels != current_labels:
            raise ValueError(f"{runner}: inconsistent runner versions")
        labels = current_labels
        groups[report["architecture"]].append(paired)
    (directory / "audit.json").write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n")
    if not groups:
        raise ValueError(f"{directory}: no complete startup runs")
    colors = [DISPLAY_SERIES[name][1] for name in names]
    figure, axis = plt.subplots(figsize=(11.6, 4.2))
    figure.subplots_adjust(left=0.15, right=0.96, top=0.67, bottom=0.23)
    figure.suptitle("AnyTLS · 进程启动到监听就绪", x=0.06, y=0.95, ha="left",
                    fontproperties=font, fontsize=19)
    figure.legend([Patch(color=color) for color in colors], labels, loc="upper left",
                  bbox_to_anchor=(0.055, 0.87), ncol=len(names), prop=font, frameon=False)
    plotted = []
    for architecture, label in ARCHITECTURES.items():
        replicas = groups.get(architecture)
        if not replicas:
            continue
        values = []
        for name in names:
            samples = [[row[name] for row in replica.values()] for replica in replicas]
            values.append((median(map(median, samples)), min(map(min, samples)), max(map(max, samples))))
        plotted.append((f"{label}\n{len(replicas)} 台", values, colors))
    plot_panel(axis, "监听端口接受连接", "毫秒", False, plotted, font)
    figure.text(0.06, 0.045, "每轮使用全新进程和配置目录；时间包含进程启动和配置解析。",
                fontproperties=font, fontsize=9, color="#536175")
    figure.savefig(directory / "anytls-startup.png", dpi=144)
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
