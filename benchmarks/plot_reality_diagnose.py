"""审计并绘制 VLESS Reality 内层 TLS 的早期断流诊断。"""

import argparse
from collections import Counter
import json
from pathlib import Path

from plot import CHINESE_FONT, DISPLAY_SERIES, Patch, chinese_font, plot_panel, plt


def draw(directory, font):
    reference = json.loads((Path(__file__).resolve().parents[1] / "compat/reference.json").read_text())
    meow = json.loads(Path(__file__).with_name("meow-lock.json").read_text())
    names = tuple(DISPLAY_SERIES)
    colors = [DISPLAY_SERIES[name][1] for name in names]
    groups = []
    audit = {}
    versions = None
    baseline_kind = None
    for runner in sorted(directory.glob("anytls-relay-*")):
        build = json.loads((runner / "build.json").read_text())
        report = json.loads((runner / "reality-plain-tls13-diagnose.json").read_text())
        parameters = report["parameters"]
        architecture = report["environment"]["architecture"]
        binaries = report["binaries"]
        compared = {name: binaries[name] for name in names}
        hashes = {name: item["sha256"] for name, item in compared.items()}
        checks = {
            "diagnostic_logging": parameters["debug_client_logs"],
            "reality_without_vision": report["suite"] == "reality" and report["reality"]["flow"] == "",
            "mihomo_lock_matches": report["reference"]["version"] == reference["version"]
            and report["reference"]["commit"] == reference["commit"]
            and report["reference"]["archive"] == reference["assets"][f"linux-{architecture}"],
            "meow_lock_matches": build["meow"] == meow
            and compared["meow"]["version"].split()[-1] == meow["version"].removeprefix("v"),
            "different_binaries": len(set(hashes.values())) == len(names),
            "build_hashes_match": build["sha256"] == {
                "baseline": hashes["baseline"], "candidate": hashes["oxidepath"],
            },
        }
        if not all(checks.values()):
            raise ValueError(f"{runner}: diagnostic identity mismatch: {checks}")
        current_versions = (
            report["reference"]["version"], build["meow"]["version"],
            build["baseline"][:7], build["candidate"][:7],
        )
        if versions is None:
            versions = current_versions
            baseline_kind = build["baseline_kind"]
        if versions != current_versions or baseline_kind != build["baseline_kind"]:
            raise ValueError(f"{runner}: mismatched binary versions")
        counts = Counter(run["binary"] for run in report["runs"])
        failures = [
            {"round": run["round"], "binary": run["binary"], "load": run["load"]["stream_failure_samples"],
             "client_log": run.get("client_log")}
            for run in report["runs"] if run["load"]["failed_streams"]
        ]
        warmups = [
            {"round": run["round"], "binary": run["binary"], "load": run["failed_warmup"],
             "client_log": run.get("failed_warmup_log")}
            for run in report["runs"] if "failed_warmup" in run
        ]
        failed_trials = report.get("trial_failures", [])
        complete = counts == Counter(dict.fromkeys(names, parameters["rounds"])) and not failed_trials
        audit[runner.name] = {
            "build": build, "architecture": architecture, "checks": checks,
            "completed_trials": counts, "intended_rounds": parameters["rounds"],
            "streams_per_trial": parameters["tcp_streams"], "complete": complete,
            "failed_load_streams": failures, "retried_warmups": warmups,
            "failed_trials": failed_trials, "interrupted": report.get("failure"),
            "server_log_present": bool(report["reality"].get("upstream_log")),
        }
        if not complete or report.get("failure"):
            continue
        label = "ARM64" if architecture == "aarch64" else "x86-64"
        maximum = parameters["rounds"] * parameters["tcp_streams"]
        totals = {name: sum(run["load"]["failed_streams"] for run in report["runs"] if run["binary"] == name)
                  for name in names}
        groups.append((f"{label} · {build['replica']} 号机\n共 {maximum} 条测量流",
                       [(totals[name], totals[name], totals[name]) for name in names], colors))
    if not audit:
        raise ValueError(f"{directory}: no runner results")
    (directory / "audit.json").write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n")
    if not groups:
        raise ValueError(f"{directory}: no complete runner results; see audit.json")
    figure, axis = plt.subplots(figsize=(11, 6.7), facecolor="#ffffff")
    figure.subplots_adjust(left=0.22, right=0.96, top=0.76, bottom=0.16)
    figure.text(0.07, 0.95, "Reality 内层 TLS 下载断流诊断", fontproperties=font, fontsize=20)
    labels = [f'{("优化前" if name == "baseline" and baseline_kind == "previous" else DISPLAY_SERIES[name][0])} {version}'
              for name, version in zip(names, versions)]
    figure.legend([Patch(facecolor=color) for color in colors], labels, loc="upper left",
                  bbox_to_anchor=(0.07, 0.88), ncol=4, prop=font, frameon=False)
    plot_panel(axis, "提前断流数", "条", False, groups, font)
    figure.text(0.07, 0.045, "开启调试日志，仅用于定位断流，不能用于比较吞吐或 CPU；未断流不代表问题不存在。",
                fontproperties=font, fontsize=10, color="#536175")
    figure.savefig(directory / "reality-diagnose.png", dpi=140)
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
