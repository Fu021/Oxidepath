"""从同批 GitHub Actions 报告生成中文对比图。"""

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
import json
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from fontTools.ttLib import TTCollection
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.font_manager import FontProperties
from matplotlib.patches import Patch

from bench import summarize


BINARIES = ("mihomo", "baseline", "oxidepath")
DISPLAY_SERIES = {
    "mihomo": ("mihomo", "#707887"),
    "meow": ("meow-rs", "#8157ae"),
    "baseline": ("main 基线", "#3876c3"),
    "oxidepath": ("当前", "#00866a"),
}
ARCHITECTURES = {"x86_64": "x86-64", "aarch64": "ARM64"}
CHINESE_FONT = Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc")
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
    "send_errors", "invalid_replies", "missed_schedule", "late", "lost",
)
ANYTLS_TCP = ("AnyTLS TCP 与会话复用", (
    ("四流持续下载", "anytls-tcp", "goodput_mbps", "Gbit/s", GBIT, True),
    ("下载客户端 CPU 开销", "anytls-tcp", "cpu_seconds_per_gib", "CPU 秒/GiB", 1, False),
    ("下载客户端 CPU", "anytls-tcp", "cpu_cores", "核心", 1, False),
    ("下载固定服务端 CPU", "anytls-tcp", "server_cpu_cores", "核心", 1, False),
    ("下载客户端峰值 RSS", "anytls-tcp", "load_rss_peak_kib", "MiB", MIB, False),
    ("下载后短回显 P99", "anytls-tcp", "rtt_p99_ms", "毫秒", 1, False),
    ("复用短流成功速率", "anytls-reuse", "connections_per_second", "次/秒", 1, True),
    ("复用短流客户端 CPU", "anytls-reuse", "cpu_cores", "核心", 1, False),
    ("复用短流客户端峰值 RSS", "anytls-reuse", "load_rss_peak_kib", "MiB", MIB, False),
    ("复用短流建连回显 P99", "anytls-reuse", "rtt_p99_ms", "毫秒", 1, False),
))
MEOW_METRICS = (
    ("tcp_64m", "tcp-64m", "goodput_mbps"),
    ("tcp_1m", "tcp-1m", "goodput_mbps"),
    ("tcp_4k", "tcp-4k", "goodput_mbps"),
    ("connect_rate", "tcp-connection-rate", "connections_per_second"),
    ("connect_p99", "tcp-connect", "rtt_p99_ms"),
    ("idle_rss", "tcp", "idle_rss_kib"),
    ("stripped_size", None, "stripped_bytes"),
)


def load_batch(directory):
    lock = json.loads((Path(__file__).resolve().parents[1] / "compat/reference.json").read_text())
    batch = []
    for build_path in sorted(directory.glob("performance-*/build.json")):
        build = json.loads(build_path.read_text())
        expected_suites = {"benchmark.json": "direct"}
        if "compare_candidate" in build:
            expected_suites["anytls.json"] = "anytls"
        reports = {}
        failures = {}
        for filename, suite in expected_suites.items():
            path = build_path.with_name(filename)
            if not path.exists() or not path.stat().st_size:
                failures[suite] = {"message": f"Missing or empty {filename}"}
                continue
            measured = json.loads(path.read_text())
            if measured.get("suite", suite) != suite:
                raise ValueError(f"{path}: unexpected suite")
            reports[suite] = measured
            if "failure" in measured:
                failures[suite] = measured["failure"]
        if not reports:
            raise ValueError(f"{build_path.parent}: no readable benchmark reports")
        report = next(iter(reports.values())).copy()
        for suite, measured in reports.items():
            for key in ("binaries", "reference", "parameters"):
                if report[key] != measured[key]:
                    raise ValueError(f"{build_path.parent}: mismatched {suite} {key}")
        report["suite_runs"] = {suite: len(measured["runs"]) for suite, measured in reports.items()}
        report["runs"] = [run for measured in reports.values() for run in measured["runs"]]
        report["summary"] = {
            key: value for measured in reports.values() for key, value in measured["summary"].items()
        }
        if "compare_candidate" in build:
            reuse_runs = [run for run in reports.get("anytls", {}).get("runs", [])
                          if run["scenario"] == "anytls-reuse"]
            verified = Counter(run["round"] for run in reuse_runs if run["load"]["reuse"]["verified"])
            paired_rounds = {index for index, count in verified.items() if count == len(report["binaries"])}
            report["reuse_summary"] = summarize(run for run in reuse_runs if run["round"] in paired_rounds)
            report["reuse_paired_rounds"] = len(paired_rounds)
        if failures:
            report["suite_failures"] = failures
            report.setdefault("failure", next(iter(failures.values())))
        architecture = report["environment"]["architecture"]
        reference = report["reference"]
        expected = (lock["version"], lock["commit"], lock["assets"][f"linux-{architecture}"])
        if (reference["version"], reference["commit"], reference["archive"]) != expected:
            raise ValueError(f"{build_path.parent}: reference lock mismatch")
        if reference["version"] not in report["binaries"]["mihomo"]["version"].split():
            raise ValueError(f"{build_path.parent}: unexpected mihomo version")
        batch.append((build_path.parent.name, build, report))
    if not batch:
        raise ValueError(f"{directory}: no runner reports")
    for name, build, report in batch:
        for key in ("baseline", "candidate", "run", "attempt", "harness", "compare_candidate", "baseline_kind"):
            if build.get(key) != batch[0][1].get(key):
                raise ValueError(f"{name}: mixed {key}")
        if report["parameters"] != batch[0][2]["parameters"]:
            raise ValueError(f"{name}: mixed benchmark parameters")
        if report["binaries"].keys() != batch[0][2]["binaries"].keys():
            raise ValueError(f"{name}: mixed benchmark binaries")
    return batch


def audit(batch):
    result = {}
    for name, build, report in batch:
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
            if "reuse" in run["load"] and not run["load"]["reuse"]["verified"]:
                counters["unverified_reuse_rounds"] += 1
            if "latency" in run:
                incomplete = run["latency"]["requested"] - run["latency"]["completed"]
                if incomplete:
                    counters["incomplete_latency_requests"] += incomplete
        result[name] = {
            "runs": len(cells),
            "failure": report.get("failure"),
            "identical_candidate": build.get("compare_candidate", True)
            and binaries["baseline"]["sha256"] == binaries["oxidepath"]["sha256"],
            "nonzero_counters": {name: totals for name, totals in counts.items() if totals},
        }
        if "compare_candidate" in build:
            result[name]["suite_runs"] = report["suite_runs"]
            result[name]["reuse_paired_rounds"] = report["reuse_paired_rounds"]
        if "suite_failures" in report:
            result[name]["suite_failures"] = report["suite_failures"]
    return result


def series(build, report):
    compare_candidate = build.get("compare_candidate", True)
    versions = {
        "mihomo": report["reference"]["version"],
        "baseline": build["baseline"][:7],
    }
    if "meow" in report["binaries"]:
        versions["meow"] = report["binaries"]["meow"]["version"].split()[-1]
    if compare_candidate:
        versions["oxidepath"] = build["candidate"][:7]

    names = tuple(name for name in DISPLAY_SERIES if name in versions)
    binaries = tuple("oxidepath" if name == "baseline" and not compare_candidate else name
                     for name in names)
    colors = tuple(DISPLAY_SERIES[name][1] for name in names)
    labels = {name: DISPLAY_SERIES[name][0] for name in names}
    if build.get("baseline_kind") == "previous":
        labels["baseline"] = "优化前"
    return binaries, colors, tuple(f"{labels[name]} {versions[name]}" for name in names)


def collect(batch, scenario, key, scale):
    grouped = defaultdict(list)
    for _, build, report in batch:
        binaries, _, _ = series(build, report)
        if scenario is None:
            values = [{field: report["binaries"][name][key] for field in ("median", "min", "max")}
                      for name in binaries]
        else:
            summary = report["summary"]
            rounds = report["parameters"]["rounds"]
            if scenario == "anytls-reuse":
                summary = report["reuse_summary"]
                rounds = report["reuse_paired_rounds"]
            values = [summary.get(f"{scenario}/{name}", {}).get(key) for name in binaries]
            if any(value is None or value["n"] != rounds for value in values):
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


def plot_panel(axis, title, unit, higher, groups, font, reference=None):
    direction = "越高越好 ↑" if higher else "越低越好 ↓"
    axis.set_title(f"{title} · {direction}", loc="left", fontproperties=font, fontsize=12)
    axis.set_xlabel(unit, fontproperties=font, fontsize=9, color="#536175")
    stride = max(4, max(len(colors) for _, _, colors in groups) + 1)
    axis.set_yticks(
        [index * stride + (len(colors) - 1) / 2 for index, (_, _, colors) in enumerate(groups)],
        labels=[label for label, _, _ in groups], fontproperties=font, fontsize=9,
    )
    axis.set_ylim((len(groups) - 1) * stride + len(groups[-1][2]) - 0.3, -0.8)
    upper = max((high for _, values, _ in groups for _, _, high in values), default=1)
    axis.set_xlim(0, upper * 1.30 or 1)
    axis.grid(axis="x", color="#e5ebf2", linewidth=0.6)
    axis.set_axisbelow(True)
    if reference is not None:
        axis.axvline(reference, color="#536175", linewidth=0.8, linestyle="--", zorder=4)
    axis.tick_params(length=0, labelsize=8, colors="#536175")
    for spine in axis.spines.values():
        spine.set_visible(False)
    for group_index, (_, values, colors) in enumerate(groups):
        first = group_index * stride
        if not values:
            axis.text(0.04, first + 1, "无完整同机数据", transform=axis.get_yaxis_transform(),
                      fontproperties=font, color="#536175", va="center")
        for binary_index, ((point, low, high), color) in enumerate(zip(values, colors)):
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
    report = batch[0][2]
    _, colors, labels = series(build, report)
    identical = sum(check["identical_candidate"] for check in checks.values())
    interrupted = sum(bool(check["failure"]) for check in checks.values())
    notes = []
    if identical:
        notes.append(f"{identical} 台候选与基线二进制相同，Oxidepath 优化对照无效")
    if interrupted:
        notes.append(f"{interrupted} 台有测试中断，逐项使用完整的同机轮次")
    figures = dict(FIGURES)
    if {20_000, 30_000}.issubset(batch[0][2]["parameters"]["udp_rates"]):
        figures["udp-load"] = ("UDP 负载阶梯", tuple(
            (f"{rate // 10_000} 万包档{metric}", f"udp-{rate}", key, unit, 1, higher)
            for rate in (20_000, 30_000)
            for metric, key, unit, higher in (
                ("实际发流", "offered_mbps", "Mbit/s", True),
                ("丢包率", "loss_pct", "%", False),
                ("回显 P95", "rtt_p95_ms", "毫秒", False),
                ("代理 CPU", "cpu_cores", "核心", False),
            )
        ))
    if "compare_candidate" in build:
        figures["anytls-tcp"] = ANYTLS_TCP
        figures["anytls-udp"] = ("AnyTLS UDP 负载阶梯", tuple(
            (f"{rate:,} 包档{metric}", f"anytls-udp-{rate}", key, unit, 1, higher)
            for metric, key, unit, higher in (
                ("实际发流", "offered_mbps", "Mbit/s", True),
                ("丢包率", "loss_pct", "%", False),
                ("客户端 CPU", "cpu_cores", "核心", False),
                ("回显 P95", "rtt_p95_ms", "毫秒", False),
                ("回显 P99", "rtt_p99_ms", "毫秒", False),
            )
            for rate in report["parameters"]["anytls_udp_rates"]
        ))
    for filename, (title, metrics) in figures.items():
        columns = len(report["parameters"]["anytls_udp_rates"]) if filename == "anytls-udp" else 2
        rows = (len(metrics) + columns - 1) // columns
        figure, axes = plt.subplots(rows, columns, figsize=(6 * columns, 3.25 * rows),
                                    facecolor="#ffffff", squeeze=False)
        figure.subplots_adjust(left=0.11, right=0.97, top=0.865, bottom=0.11, wspace=0.32, hspace=0.65)
        figure.text(0.11, 0.967, title, fontproperties=font, fontsize=24, color="#14243a")
        figure.text(
            0.11, 0.938,
            f"GitHub Actions {build['run']} · 同机交错测量 · 每台 {batch[0][2]['parameters']['rounds']} 轮",
            fontproperties=font, fontsize=11, color="#536175",
        )
        figure.legend(
            [Patch(facecolor=color) for color in colors], labels,
            loc="upper left", bbox_to_anchor=(0.10, 0.922), ncol=len(labels), frameon=False,
            prop=FontProperties(fname=font.get_file(), size=11),
        )
        for axis, (name, scenario, key, unit, scale, higher) in zip(axes.flat, metrics):
            values, counts = collect(batch, scenario, key, scale)
            groups = [
                (f"{label}\n{counts.get(architecture, 0)} 台", values.get(architecture, []), colors)
                for architecture, label in ARCHITECTURES.items()
            ]
            plot_panel(axis, name, unit, higher, groups, font)
        caption = "柱长为同架构各 runner 中位数的中位数，细线为覆盖各轮的最小至最大值。"
        if filename == "tcp":
            failures = sum(
                counters.get("failed_connections", 0)
                for check in checks.values()
                for counters in check["nonzero_counters"].values()
            )
            if failures:
                caption += f"\n建连场景合计记录 {failures:,} 次失败。建连速率按成功次数计算。"
        elif filename in ("dns-udp", "udp-load"):
            caption += "\nUDP 高档结合实际发流、丢包和延迟判读。"
            if filename == "dns-udp":
                failures = sum(
                    counters.get("errors", 0) + counters.get("timeouts", 0)
                    for check in checks.values()
                    for scenario, counters in check["nonzero_counters"].items()
                    if scenario.startswith("dns")
                )
                if failures:
                    caption += f"\nDNS 合计记录 {failures:,} 次错误或超时。吞吐按有效回复计算。"
        elif filename == "cpu":
            caption += "\n单位开销只纳入计数达到 20 个 CPU 记账周期的完整组。快照占用受计时精度影响。"
        elif filename == "memory-size":
            caption += "\n进程 RSS/PSS 取自 smaps_rollup，包含进程映射。包体积统一按 MiB 计算。"
        elif filename == "anytls-tcp":
            rate = report["parameters"]["anytls_reuse_connections_per_second"]
            paired = sum(check["reuse_paired_rounds"] for check in checks.values())
            expected = len(batch) * report["parameters"]["rounds"]
            caption += f"\n短流目标每秒 {rate} 次，图中使用验证复用的 {paired}/{expected} 个同机对照轮次。"
        elif filename == "anytls-udp":
            caption += "\nP95、P99 以收到的有效回包计算。结合实际发流和丢包率判读。"
        figure.text(0.11, 0.06, caption, fontproperties=font, fontsize=10, color="#536175")
        if notes:
            figure.text(0.11, 0.025, "。".join(notes) + "。", fontproperties=font, fontsize=10, color="#a03e22")
        figure.savefig(directory / f"{filename}.png", dpi=140)
        plt.close(figure)


def plot_meow(directory, batch, source, font):
    _, build, report = batch[0]
    reference_version = report["reference"]["version"]
    binaries, colors, labels = series(build, report)
    legend = dict(zip(binaries, zip(labels, colors)))
    if not build.get("compare_candidate", True):
        legend["baseline"] = legend.pop("oxidepath")
    meow_label, meow_color = DISPLAY_SERIES["meow"]
    if "meow" in legend:
        legend["meow"] = (meow_label, meow_color)
        linux_meow_version = report["binaries"]["meow"]["version"].split()[-1]
        meow_versions = f"meow-rs · Linux {linux_meow_version} · macOS {source['meow_version']}\n"
    else:
        legend["meow"] = (f"{meow_label} README {source['meow_version']}", meow_color)
        meow_versions = ""
    entries = [legend[name] for name in DISPLAY_SERIES if name in legend]
    figure, axes = plt.subplots(4, 2, figsize=(12, 14), facecolor="#ffffff")
    figure.subplots_adjust(left=0.14, right=0.97, top=0.865, bottom=0.09, wspace=0.37, hspace=0.55)
    figure.text(0.14, 0.966, "Oxidepath 与 meow-rs 公开基准", fontproperties=font, fontsize=23, color="#14243a")
    figure.text(
        0.14, 0.937,
        f"Linux 四机 · 原版 {reference_version}   |   {source['host']} · {source['system']} · 原版 {source['mihomo_version']}",
        fontproperties=font, fontsize=10, color="#536175",
    )
    figure.legend(
        [Patch(facecolor=color) for _, color in entries], [label for label, _ in entries],
        loc="upper left", bbox_to_anchor=(0.13, 0.921), ncol=len(entries), frameon=False,
        prop=FontProperties(fname=font.get_file(), size=10),
    )
    metrics = {(metric[1], metric[2]): metric for _, panels in FIGURES.values() for metric in panels}
    for axis, (source_key, scenario, key) in zip(axes.flat, MEOW_METRICS):
        title, _, _, _, _, higher = metrics[scenario, key]
        values, counts = collect(batch, scenario, key, 1)
        groups = []
        for architecture, label in ARCHITECTURES.items():
            points = [point for point, _, _ in values.get(architecture, [])]
            ratios = [100 * point / points[0] for point in points]
            groups.append((f"Linux {label}\n{counts.get(architecture, 0)} 台",
                           [(ratio, ratio, ratio) for ratio in ratios], colors))
        external = source["metrics"][source_key]
        meow = 100 * external["meow"] / external["mihomo"]
        groups.append(("macOS M4 Pro\nREADME", [(100, 100, 100), (meow, meow, meow)],
                       (colors[0], meow_color)))
        plot_panel(axis, title, "本组原版 mihomo = 100", higher, groups, font, reference=100)
    notes = axes.flat[-1]
    notes.axis("off")
    notes.text(
        0, 0.97,
        f"读图方式\n{meow_versions}"
        "每组用同一环境的原版 mihomo 设为 100。\n"
        "Linux 每台跑 6 轮，按架构汇总中位数。\n"
        f"macOS 数值取 README 的 {source['rounds']} 轮中位数。\n\n"
        "建连时长、压测客户端和操作系统有差异。\n"
        "各组只在自己的测试环境内判读。\n"
        "上游 DNS 的并发和缓存口径见性能文档。",
        transform=notes.transAxes, fontproperties=font, fontsize=11, color="#536175", va="top",
        linespacing=1.55,
    )
    figure.savefig(directory / "meow-reference.png", dpi=140)
    plt.close(figure)


@contextmanager
def chinese_font(path):
    if not path.is_file():
        raise ValueError("请用 --font 指定支持简体中文的字体文件")
    if path.suffix.lower() != ".ttc":
        yield FontProperties(fname=path)
        return
    with TemporaryDirectory(prefix="oxidepath-plot-font-") as temporary:
        collection = TTCollection(path, lazy=True)
        try:
            simplified = next(
                (font for font in collection.fonts
                 if "Noto Sans CJK SC" in (font["name"].getDebugName(1) or "")),
                None,
            )
            if simplified is None:
                raise ValueError("字体集合中未找到 Noto Sans CJK SC，请用 --font 指定简体中文字体文件")
            extracted = Path(temporary) / "NotoSansCJKSC-Regular.otf"
            simplified.save(extracted)
        finally:
            collection.close()
        yield FontProperties(fname=extracted)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="包含 performance-*/benchmark.json 的批次目录")
    parser.add_argument("--font", type=Path, default=CHINESE_FONT)
    parser.add_argument("--meow-reference", type=Path, help="加绘与 meow-rs README 公开数据的归一化对照")
    args = parser.parse_args()
    batch = load_batch(args.directory)
    checks = audit(batch)
    with chinese_font(args.font) as font:
        plot_batch(args.directory, batch, checks, font)
        if args.meow_reference:
            plot_meow(args.directory, batch, json.loads(args.meow_reference.read_text()), font)
    print(json.dumps(checks, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
