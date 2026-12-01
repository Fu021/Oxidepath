"""从同批 GitHub Actions 报告生成中文三方对比图。"""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import median

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.font_manager import FontProperties
from matplotlib.patches import Patch


BINARIES = ("mihomo", "baseline", "oxidepath")
LABELS = ("原版 mihomo", "main 基线", "当前版本")
COLORS = ("#707887", "#3876c3", "#00866a")
ARCHITECTURES = {"x86_64": "x86-64", "aarch64": "ARM64"}
GBIT = 1e-3
MIB = 1 / 1024
FILE_MIB = 1 / 2**20
FIGURES = {
    "tcp": ("TCP 吞吐、建连和延迟", (
        ("四流持续下载", "tcp", "goodput_mbps", "Gbit/s", GBIT, True),
        ("64 MiB 回显", "tcp-64m", "goodput_mbps", "Gbit/s", GBIT, True),
        ("1 MiB 回显", "tcp-1m", "goodput_mbps", "Gbit/s", GBIT, True),
        ("4 KiB 顺序回显", "tcp-4k", "goodput_mbps", "Mbit/s", 1, True),
        ("64 并发建连", "tcp-connection-rate", "connections_per_second", "次/秒", 1, True),
        ("单客户端建连 P99", "tcp-connect", "rtt_p99_ms", "毫秒", 1, False),
        ("7 字节回显 P99", "tcp", "rtt_p99_ms", "毫秒", 1, False),
        ("256 连接快照 P99", "tcp-active", "rtt_p99_ms", "毫秒", 1, False),
    )),
    "dns-udp": ("DNS 与 UDP", (
        ("普通 DNS", "dns", "queries_per_second", "次/秒", 1, True),
        ("fake-IP DNS", "dns-fake-ip", "queries_per_second", "次/秒", 1, True),
        ("UDP 1 万包档有效吞吐", "udp-10000", "goodput_mbps", "Mbit/s", 1, True),
        ("UDP 1 万包档回显 P95", "udp-10000", "rtt_p95_ms", "毫秒", 1, False),
        ("UDP 4 万包档有效吞吐", "udp-40000", "goodput_mbps", "Mbit/s", 1, True),
        ("UDP 4 万包档实际发流", "udp-40000", "offered_mbps", "Mbit/s", 1, True),
        ("UDP 4 万包档丢包率", "udp-40000", "loss_pct", "%", 1, False),
        ("UDP 4 万包档回显 P95", "udp-40000", "rtt_p95_ms", "毫秒", 1, False),
    )),
    "cpu": ("代理进程 CPU 占用", (
        ("四流持续下载", "tcp", "cpu_cores", "核心", 1, False),
        ("四流下载单位开销", "tcp", "cpu_seconds_per_gib", "CPU 秒/GiB", 1, False),
        ("单客户端建连", "tcp-connect", "cpu_us_per_operation", "CPU 微秒/次", 1, False),
        ("64 并发建连", "tcp-connection-rate", "cpu_us_per_operation", "CPU 微秒/次", 1, False),
        ("256 连接快照", "tcp-active", "cpu_cores", "核心", 1, False),
        ("普通 DNS", "dns", "cpu_us_per_operation", "CPU 微秒/次", 1, False),
        ("UDP 1 万包档", "udp-10000", "cpu_cores", "核心", 1, False),
        ("UDP 4 万包档", "udp-40000", "cpu_cores", "核心", 1, False),
    )),
    "memory-size": ("进程内存与发布包体积", (
        ("TCP 空闲 RSS", "tcp", "idle_rss_kib", "MiB", MIB, False),
        ("四流下载峰值 PSS", "tcp", "load_pss_peak_kib", "MiB", MIB, False),
        ("64 并发建连峰值 PSS", "tcp-connection-rate", "load_pss_peak_kib", "MiB", MIB, False),
        ("256 连接快照峰值 PSS", "tcp-active", "load_pss_peak_kib", "MiB", MIB, False),
        ("UDP 4 万包档峰值 PSS", "udp-40000", "load_pss_peak_kib", "MiB", MIB, False),
        ("原始二进制", None, "artifact_bytes", "MiB", FILE_MIB, False),
        ("剥离后二进制", None, "stripped_bytes", "MiB", FILE_MIB, False),
        ("剥离后 gzip", None, "stripped_gzip_bytes", "MiB", FILE_MIB, False),
    )),
}
COUNTERS = (
    "failed_streams", "failed_connections", "errors", "timeouts",
    "send_errors", "invalid_replies", "missed_schedule",
)


def load_batch(directory):
    lock = json.loads((Path(__file__).resolve().parents[1] / "compat/reference.json").read_text())
    batch = []
    for path in sorted(directory.glob("performance-*/benchmark.json")):
        build = json.loads(path.with_name("build.json").read_text())
        report = json.loads(path.read_text())
        architecture = report["environment"]["architecture"]
        reference = report["reference"]
        expected = (lock["version"], lock["commit"], lock["assets"][f"linux-{architecture}"])
        if (reference["version"], reference["commit"], reference["archive"]) != expected:
            raise ValueError(f"{path}: reference lock mismatch")
        if reference["version"] not in report["binaries"]["mihomo"]["version"].split():
            raise ValueError(f"{path}: unexpected mihomo version")
        batch.append((path.parent.name, build, report))
    if not batch:
        raise ValueError(f"{directory}: no runner reports")
    for name, build, report in batch:
        for key in ("baseline", "candidate", "run", "attempt"):
            if build[key] != batch[0][1][key]:
                raise ValueError(f"{name}: mixed {key}")
        if report["parameters"] != batch[0][2]["parameters"]:
            raise ValueError(f"{name}: mixed benchmark parameters")
    return batch


def audit(batch):
    result = {}
    for name, _, report in batch:
        binaries = report["binaries"]
        counts = defaultdict(Counter)
        cells = set()
        for run in report["runs"]:
            scenario, binary = run["scenario"], run["binary"]
            cell = (scenario, binary, run["round"])
            if cell in cells:
                raise ValueError(f"{name}: duplicate measurement {cell}")
            cells.add(cell)
            counters = counts[f"{scenario}/{binary}"]
            for key in COUNTERS:
                if run["load"].get(key):
                    counters[key] += run["load"][key]
            if "latency" in run:
                incomplete = run["latency"]["requested"] - run["latency"]["completed"]
                if incomplete:
                    counters["incomplete_latency_requests"] += incomplete
        result[name] = {
            "runs": len(cells),
            "failure": report.get("failure"),
            "identical_candidate": binaries["baseline"]["sha256"] == binaries["oxidepath"]["sha256"],
            "nonzero_counters": {name: totals for name, totals in counts.items() if totals},
        }
    return result


def collect(batch, scenario, key, scale):
    grouped = defaultdict(list)
    for _, _, report in batch:
        if scenario is None:
            values = [{field: report["binaries"][name][key] for field in ("median", "min", "max")}
                      for name in BINARIES]
        else:
            values = [report["summary"].get(f"{scenario}/{name}", {}).get(key) for name in BINARIES]
            if any(value is None or value["n"] != report["parameters"]["rounds"] for value in values):
                continue
        grouped[report["environment"]["architecture"]].append(values)
    return {
        architecture: [
            (median(value["median"] for value in replicas) * scale,
             min(value["min"] for value in replicas) * scale,
             max(value["max"] for value in replicas) * scale)
            for replicas in zip(*measurements)
        ]
        for architecture, measurements in grouped.items()
    }, {architecture: len(reports) for architecture, reports in grouped.items()}


def plot_panel(axis, batch, metric, font):
    title, scenario, key, unit, scale, higher = metric
    values, counts = collect(batch, scenario, key, scale)
    direction = "越高越好 ↑" if higher else "越低越好 ↓"
    axis.set_title(f"{title} · {direction}", loc="left", fontproperties=font, fontsize=12)
    axis.set_xlabel(unit, fontproperties=font, fontsize=9, color="#536175")
    axis.set_yticks([1, 5], labels=[
        f"{label}\n{counts.get(architecture, 0)} 台"
        for architecture, label in ARCHITECTURES.items()
    ], fontproperties=font, fontsize=9)
    axis.set_ylim(6.7, -0.8)
    axis.set_xlim(0, max((high for group in values.values() for _, _, high in group), default=1) * 1.30 or 1)
    axis.grid(axis="x", color="#e5ebf2", linewidth=0.6)
    axis.set_axisbelow(True)
    axis.tick_params(length=0, labelsize=8, colors="#536175")
    for spine in axis.spines.values():
        spine.set_visible(False)
    for group_index, architecture in enumerate(ARCHITECTURES):
        first = group_index * 4
        if architecture not in values:
            axis.text(0.04, first + 1, "无完整三方数据", transform=axis.get_yaxis_transform(),
                      fontproperties=font, color="#536175", va="center")
        for binary_index, ((point, low, high), color) in enumerate(zip(values.get(architecture, []), COLORS)):
            row = first + binary_index
            axis.barh(row, point, color=color, height=0.62, alpha=0.8)
            axis.errorbar(point, row, xerr=((point - low,), (high - point,)),
                          fmt="o", markerfacecolor="white", markeredgecolor=color,
                          color=color, markersize=4, linewidth=0.9, capsize=2)
            label = f"{point:,.0f}" if point >= 1000 else f"{point:.3g}"
            axis.annotate(label, (high, row), xytext=(5, 0),
                          textcoords="offset points", va="center", color="#263547", fontsize=8)


def plot_batch(directory, batch, checks, font):
    build = batch[0][1]
    identical = sum(check["identical_candidate"] for check in checks.values())
    interrupted = sum(bool(check["failure"]) for check in checks.values())
    notes = []
    if identical:
        notes.append(f"{identical} 台候选与基线二进制相同，Oxidepath 优化对照无效")
    if interrupted:
        notes.append(f"{interrupted} 台中断，逐项使用完整的三方轮次")
    for filename, (title, metrics) in FIGURES.items():
        figure, axes = plt.subplots(4, 2, figsize=(12, 13), facecolor="#ffffff")
        figure.subplots_adjust(left=0.11, right=0.97, top=0.865, bottom=0.11, wspace=0.32, hspace=0.65)
        figure.text(0.11, 0.967, title, fontproperties=font, fontsize=24, color="#14243a")
        figure.text(
            0.11, 0.938,
            f"GitHub Actions {build['run']} · 同机交错测量 · 每台 {batch[0][2]['parameters']['rounds']} 轮",
            fontproperties=font, fontsize=11, color="#536175",
        )
        figure.legend(
            [Patch(facecolor=color) for color in COLORS],
            [f"{label}  {version}" for label, version in zip(
                LABELS, (batch[0][2]["reference"]["version"], build["baseline"][:7], build["candidate"][:7]),
            )],
            loc="upper left", bbox_to_anchor=(0.10, 0.922), ncol=3, frameon=False,
            prop=FontProperties(fname=font.get_file(), size=11),
        )
        for axis, metric in zip(axes.flat, metrics):
            plot_panel(axis, batch, metric, font)
        caption = "柱长为同架构各 runner 中位数的中位数，细线为覆盖各轮的最小至最大值。"
        if filename == "tcp":
            failures = sum(
                counters.get("failed_connections", 0)
                for check in checks.values()
                for counters in check["nonzero_counters"].values()
            )
            if failures:
                caption += f"\n建连场景合计记录 {failures:,} 次失败。建连速率按成功次数计算。"
        elif filename == "dns-udp":
            caption += "\nUDP 高档结合实际发流、丢包和延迟判读。"
        elif filename == "cpu":
            caption += "\n单位开销只纳入计数达到 20 个 CPU 记账周期的完整组。快照占用受计时精度影响。"
        elif filename == "memory-size":
            caption += "\n进程 RSS/PSS 取自 smaps_rollup，包含进程映射。包体积统一按 MiB 计算。"
        figure.text(0.11, 0.06, caption, fontproperties=font, fontsize=10, color="#536175")
        if notes:
            figure.text(0.11, 0.025, "。".join(notes) + "。", fontproperties=font, fontsize=10, color="#a03e22")
        figure.savefig(directory / f"{filename}.png", dpi=140)
        plt.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="包含 performance-*/benchmark.json 的批次目录")
    parser.add_argument("--font", type=Path, default=Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"))
    args = parser.parse_args()
    if not args.font.is_file():
        parser.error("请用 --font 指定支持简体中文的字体文件")
    batch = load_batch(args.directory)
    checks = audit(batch)
    plot_batch(args.directory, batch, checks, FontProperties(fname=args.font))
    print(json.dumps(checks, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
