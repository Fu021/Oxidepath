"""绘制 AnyTLS 下载系统调用诊断并保留四方配对审计。"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median

from bench import COMPAT_DIR
from plot import ARCHITECTURES, CHINESE_FONT, DISPLAY_SERIES, Patch, chinese_font, plot_panel, plt


PANELS = (
    ("上游 TLS 读取调用", "upstream_socket_read", "successful_calls"),
    ("下游 SOCKS5 写入调用", "client_socket_write", "successful_calls"),
    ("上游 TLS 读取 EAGAIN", "upstream_socket_read", "eagain"),
    ("下游 SOCKS5 写入 EAGAIN", "client_socket_write", "eagain"),
)
ENGINES = tuple(DISPLAY_SERIES)


def load(directory):
    reference = json.loads((COMPAT_DIR / "reference.json").read_text())
    meow = json.loads(Path(__file__).with_name("meow-lock.json").read_text())
    audit = {}
    samples = defaultdict(list)
    for runner in sorted(directory.glob("anytls-relay-*")):
        build_path = runner / "build.json"
        build = json.loads(build_path.read_text()) if build_path.is_file() else {}
        entry = audit[runner.name] = {"build": build}
        path = runner / "anytls-syscalls.json"
        if not path.is_file() or not path.stat().st_size:
            entry["error"] = "missing or empty report"
            continue
        report = json.loads(path.read_text())
        architecture = report["architecture"]
        locked_reference = {
            "version": reference["version"], "commit": reference["commit"],
            "archive": reference["assets"][f"linux-{architecture}"],
        }
        hashes = report["binaries"]
        entry["architecture"] = architecture
        entry["provenance"] = {
            "mihomo_lock_matches": report["reference"] == locked_reference,
            "meow_lock_matches": build.get("meow") == meow,
            "distinct_binaries": set(hashes) == set(ENGINES) and len(set(hashes.values())) == len(ENGINES),
            "build_hashes_match": all(
                hashes.get(name) and hashes[name] == build.get("sha256", {}).get(key)
                for name, key in (("baseline", "baseline"), ("oxidepath", "candidate"))
            ),
        }
        entry["workloads"] = {}
        for streams in report["streams"]:
            runs = [sample for sample in report["runs"] if sample["streams"] == streams]
            paired = []
            for number in range(1, report["rounds"] + 1):
                trials = [sample for sample in runs if sample["round"] == number]
                if (len(trials) == len(ENGINES) and {trial["binary"] for trial in trials} == set(ENGINES)
                        and all("error" not in trial for trial in trials)):
                    paired.extend(trials)
            entry["workloads"][streams] = {
                "intended_rounds": report["rounds"],
                "paired_rounds": sorted({sample["round"] for sample in paired}),
                "failed_trials": [sample for sample in runs if "error" in sample],
            }
            if paired and all(entry["provenance"].values()):
                samples[streams].append((architecture, paired, build, report["reference"]["version"]))
    if not audit:
        raise ValueError(f"{directory}: no runner results")
    return samples, audit


def draw(directory, streams, replicas, font):
    _, _, build, reference_version = replicas[0]
    colors = [DISPLAY_SERIES[engine][1] for engine in ENGINES]
    baseline = "优化前" if build["baseline_kind"] == "previous" else DISPLAY_SERIES["baseline"][0]
    labels = [
        f"mihomo {reference_version}", f"meow-rs {build['meow']['version']}",
        f"{baseline} {build['baseline'][:7]}", f"当前 {build['candidate'][:7]}",
    ]
    figure, axes = plt.subplots(2, 2, figsize=(11.6, 7.5))
    figure.subplots_adjust(left=0.13, right=0.97, top=0.79, bottom=0.12, hspace=0.75, wspace=0.35)
    figure.suptitle(f"AnyTLS 下载系统调用 · {streams} 流", fontproperties=font, fontsize=19,
                    x=0.06, y=0.96, ha="left")
    figure.legend([Patch(color=color) for color in colors], labels, loc="upper left",
                  bbox_to_anchor=(0.055, 0.905), ncol=len(labels), prop=font, frameon=False)
    for axis, (title, side, metric) in zip(axes.flat, PANELS):
        groups = []
        for architecture, label in ARCHITECTURES.items():
            matching = [samples for arch, samples, _, _ in replicas if arch == architecture]
            if not matching:
                continue
            values = []
            for engine in ENGINES:
                sample_sets = [
                    [sample[side][metric] * 2**30 / sample["download"]["received_bytes"]
                     for sample in samples if sample["binary"] == engine]
                    for samples in matching
                ]
                values.append((
                    median(map(median, sample_sets)), min(map(min, sample_sets)), max(map(max, sample_sets)),
                ))
            groups.append((f"{label}\n{len(matching)} 台", values, colors))
        plot_panel(axis, title, "次/下载 GiB", False, groups, font)
    figure.text(0.06, 0.025, "同机同轮配对。strace 会改变调用时序，调用密度仅用于定位开销。",
                fontproperties=font, fontsize=9, color="#536175")
    figure.savefig(directory / f"anytls-syscalls-{streams}.png", dpi=144)
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--font", type=Path, default=CHINESE_FONT)
    args = parser.parse_args()
    samples, audit = load(args.directory)
    (args.directory / "audit.json").write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n")
    with chinese_font(args.font) as font:
        for streams, replicas in sorted(samples.items()):
            draw(args.directory, streams, replicas, font)


if __name__ == "__main__":
    main()
