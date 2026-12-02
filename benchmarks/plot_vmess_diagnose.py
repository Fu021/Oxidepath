"""绘制 VMess 长流诊断中的提前断流数。"""

import argparse
import json
from pathlib import Path

from plot import CHINESE_FONT, DISPLAY_SERIES, Patch, chinese_font, plot_panel, plt


def draw(directory, font):
    groups = []
    binaries = tuple(DISPLAY_SERIES)
    colors = [DISPLAY_SERIES[name][1] for name in binaries]
    versions = None
    for runner in sorted(directory.glob("anytls-relay-*")):
        report = json.loads((runner / "vmess-aead-diagnose.json").read_text())
        build = json.loads((runner / "build.json").read_text())
        if not report["parameters"]["debug_client_logs"]:
            raise ValueError(f"{runner}: expected diagnostic logging")
        current_versions = (
            report["reference"]["version"], build["meow"]["version"],
            build["baseline"][:7], build["candidate"][:7],
        )
        if versions is None:
            versions = current_versions
        if versions != current_versions:
            raise ValueError(f"{runner}: mismatched binary versions")
        counts = {}
        for name in binaries:
            runs = [run for run in report["runs"] if run["binary"] == name]
            if len(runs) != report["parameters"]["rounds"]:
                raise ValueError(f"{runner}: incomplete diagnostic runs for {name}")
            counts[name] = sum(run["load"]["failed_streams"] for run in runs)
        architecture = report["environment"]["architecture"]
        label = "ARM64" if architecture == "aarch64" else "x86-64"
        maximum = report["parameters"]["rounds"] * report["parameters"]["tcp_streams"]
        groups.append((f"{label} · {build['replica']} 号机\n共 {maximum} 条流",
                       [(counts[name], counts[name], counts[name]) for name in binaries], colors))
    if not groups:
        raise ValueError(f"{directory}: no runner reports")
    figure, axis = plt.subplots(figsize=(11, 6.7), facecolor="#ffffff")
    figure.subplots_adjust(left=0.22, right=0.96, top=0.76, bottom=0.16)
    figure.text(0.07, 0.95, "VMess AEAD 三秒下载断流诊断", fontproperties=font, fontsize=20)
    labels = [f"{DISPLAY_SERIES[name][0]} {version}" for name, version in zip(binaries, versions)]
    figure.legend([Patch(facecolor=color) for color in colors], labels, loc="upper left",
                  bbox_to_anchor=(0.07, 0.88), ncol=4, prop=font, frameon=False)
    plot_panel(axis, "提前断流数", "条", False, groups, font)
    figure.text(0.07, 0.045, "开启调试日志，仅用于确认断流，不能用于比较性能。未断流不代表不存在长度限制。",
                fontproperties=font, fontsize=10, color="#536175")
    figure.savefig(directory / "vmess-diagnose.png", dpi=140)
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
