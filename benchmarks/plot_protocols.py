"""从加密协议同机报告生成简体中文图表和审计。"""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import median

from bench import summarize
from plot import (
    ARCHITECTURES, BINARIES, CHINESE_FONT, DISPLAY_SERIES,
    Patch, chinese_font, plot_panel, plt,
)


NAMES = tuple(DISPLAY_SERIES)
TITLES = {
    "hysteria2-tcp": "Hysteria2 持续下载",
    "hysteria2-udp": "Hysteria2 UDP 回显",
    "vision-tcp": "VLESS Vision 普通 TCP 目标",
    "vision-tls13": "VLESS Vision 内层 TLS 1.3 下载",
    "vision-short": "VLESS Vision 内层 TLS 1.3 短连接",
    "reality-tcp": "普通 TCP 目标",
    "reality-tls13": "内层 TLS 1.3 下载",
    "reality-short": "内层 TLS 1.3 短连接",
    "anytls-tcp": "AnyTLS 持续下载",
    "anytls-upload": "AnyTLS 持续上传",
    "anytls-reuse": "AnyTLS 复用短流",
    "anytls-udp": "AnyTLS UDP 回显",
    "classic-tcp": "持续下载",
    "classic-upload": "持续上传",
    "classic-short": "短连接",
    "classic-udp": "UDP 回显",
    "udp": "SOCKS5 直连 UDP 回显",
    "tcp-4k": "直连 4 KiB 顺序回显",
    "rules-domain": "域名规则集匹配与回显",
    "rules-cidr": "CIDR 规则集匹配与回显",
    "dns": "DNS 混合查询",
    "dns-burst": "DNS 同名并发查询",
    "dns-cached": "DNS 缓存命中",
    "dns-fake-ip": "DNS fake-IP 查询",
}
PROFILES = {
    "trojan": "Trojan TLS",
    "ss-aes-gcm": "Shadowsocks AES-128-GCM",
    "ss-chacha": "Shadowsocks ChaCha20-Poly1305",
    "ss-2022": "Shadowsocks AEAD-2022 AES-128-GCM",
    "vmess-aead": "VMess AEAD AES-128-GCM",
    "vless-tcp": "VLESS TCP",
    "vless-tls": "VLESS TLS",
    "snell-v3": "Snell v3",
    "tuic-v5": "TUIC v5",
}
TCP = (
    ("下载吞吐", "goodput_mbps", "Gbit/s", 1e-3, True),
    ("客户端 CPU 开销", "cpu_seconds_per_gib", "CPU 秒/GiB", 1, False),
    ("客户端实际 CPU 占用", "cpu_cores", "核心", 1, False),
    ("服务端实际 CPU 占用", "server_cpu_cores", "核心", 1, False),
    ("客户端峰值 RSS", "load_rss_peak_kib", "MiB", 1 / 1024, False),
    ("短回显 P99", "rtt_p99_ms", "毫秒", 1, False),
)
UPLOAD = (("上传吞吐", *TCP[0][1:]), *TCP[1:])
ANYTLS_ECHO = (
    ("下载后短流建连", "echo_connect_ms", "毫秒", 1, False),
    ("建连加前三次回显", "echo_third_reply_ms", "毫秒", 1, False),
)
ANYTLS_CONNECT = (
    ("下载后本机 TCP 建连", "echo_tcp_connect_ms", "毫秒", 1, False),
    ("下载后 SOCKS5 协商与应答", "echo_proxy_setup_ms", "毫秒", 1, False),
)
ANYTLS_SOCKS5 = (
    ("SOCKS5 方法协商", "echo_socks_method_ms", "毫秒", 1, False),
    ("SOCKS5 CONNECT 请求与应答", "echo_socks_request_ms", "毫秒", 1, False),
)
ANYTLS_CONTROLS = (
    ("新建会话档 SOCKS5 建连", "echo_cold_connect_ms", "毫秒", 1, False),
    ("复用会话档 SOCKS5 建连", "echo_reuse_connect_ms", "毫秒", 1, False),
    ("新建会话至第三次回显", "echo_cold_third_reply_ms", "毫秒", 1, False),
    ("复用会话至第三次回显", "echo_reuse_third_reply_ms", "毫秒", 1, False),
    ("负载后建连至第十二次回显", "echo_twelfth_reply_ms", "毫秒", 1, False),
    ("负载后去掉前十二次的回显 P99", "echo_after_first_12_p99_ms", "毫秒", 1, False),
)
ECHO = (("回显吞吐", "goodput_mbps", "Mbit/s", 1, True), TCP[2], TCP[4], TCP[5])
UDP = (
    ("实际发包率", "offered_mbps", "包/秒", None, True),
    ("丢包率", "loss_pct", "%", 1, False),
    ("回显 P99", "rtt_p99_ms", "毫秒", 1, False),
    ("客户端 CPU", "cpu_cores", "核心", 1, False),
    ("客户端峰值 RSS", "load_rss_peak_kib", "MiB", 1 / 1024, False),
    ("发生器漏发", "missed_schedule", "包", 1, False),
)
SHORT = (
    ("建连与回显", "connections_per_second", "次/秒", 1, True),
    ("客户端 CPU 开销", "cpu_us_per_operation", "CPU 微秒/次", 1, False),
    ("客户端峰值 RSS", "load_rss_peak_kib", "MiB", 1 / 1024, False),
    ("建连与回显 P99", "rtt_p99_ms", "毫秒", 1, False),
)
DNS = (
    ("有效查询", "queries_per_second", "次/秒", 1, True),
    *SHORT[1:-1],
    ("DNS 查询 P99", "rtt_p99_ms", "毫秒", 1, False),
)


def valid(run):
    load = run["load"]
    latency = run.get("latency")
    return (
        not any(load.get(key) for key in (
            "failed_streams", "failed_connections", "send_errors", "invalid_replies", "errors", "timeouts",
        ))
        and (latency is None or latency["completed"] == latency["requested"])
        and (load.get("received_bytes", 1) > 0)
        and load.get("completed", 1) > 0
        and load.get("server_cpu_cores", 1) > 0
        and load.get("reuse", {}).get("verified", True)
    )


def load_batch(directory, expected):
    reference = json.loads((Path(__file__).resolve().parents[1] / "compat/reference.json").read_text())
    meow = json.loads(Path(__file__).with_name("meow-lock.json").read_text())
    audit = {}
    workloads = defaultdict(list)
    for runner in sorted(directory.glob("anytls-relay-*")):
        build_path = runner / "build.json"
        build = json.loads(build_path.read_text()) if build_path.is_file() else {}
        checks = {}
        audit[runner.name] = {"build": build, "workloads": checks}
        measured = {path.stem for path in runner.glob("*.json")} - {"build"}
        for filename in sorted(set(expected) | measured):
            path = runner / f"{filename}.json"
            if not path.is_file() or not path.stat().st_size:
                checks[filename] = {"error": "missing or empty report"}
                continue
            report = json.loads(path.read_text())
            if report["parameters"].get("debug_client_logs"):
                checks[filename] = {
                    "diagnostic_only": True,
                    "reason": "debug logging changes benchmark cost",
                    "failure": report.get("failure"),
                    "trial_failures": report.get("trial_failures", []),
                    "failed_downloads": [
                        {key: run[key] for key in ("round", "binary")}
                        | {"stream_failure_samples": run["load"].get("stream_failure_samples", [])}
                        for run in report["runs"] if run["load"].get("failed_streams")
                    ],
                }
                continue
            architecture = report["environment"]["architecture"]
            lock = report["reference"]
            binaries = report["binaries"]
            hashes = {name: binary["sha256"] for name, binary in binaries.items()}
            compared = BINARIES if report.get("classic", {}).get("profile") == "tuic-v5" else NAMES
            identity = {
                "mihomo_lock_matches": (
                    lock["version"] == reference["version"] and lock["commit"] == reference["commit"]
                    and lock["archive"] == reference["assets"][f"linux-{architecture}"]
                ),
                "meow_lock_matches": (
                    build.get("meow") == meow
                    and ("meow" not in compared or binaries.get("meow", {}).get("version", "").split()[-1:]
                         == [meow["version"].removeprefix("v")])
                ),
                "compared_distinct_binaries": set(hashes) == set(compared) and len(set(hashes.values())) == len(compared),
                "build_hashes_match": build.get("sha256") == {
                    "baseline": hashes.get("baseline"), "candidate": hashes.get("oxidepath"),
                },
            }
            cells = defaultdict(dict)
            issues = []
            for run in report["runs"]:
                if valid(run):
                    cells[run["round"]][run["binary"]] = run
                else:
                    issues.append({
                        "round": run["round"], "binary": run["binary"],
                        "load": run["load"], "latency": run.get("latency"),
                    })
            core = [number for number, cell in sorted(cells.items()) if set(BINARIES) <= cell.keys()]
            full = [number for number in core if "meow" in cells[number]]
            unmatched_rate = {}
            if filename.startswith(("direct-udp-", "anytls-udp-")) or (
                build.get("profile") == "hysteria2-payload" and filename.startswith("hysteria2-udp-")
            ):
                target_rate = int(filename.rsplit("-", 1)[1])
                duration = "anytls_seconds" if filename.startswith("anytls-udp-") else "seconds"
                seconds = report["parameters"][duration]
                for number in full:
                    rates = {name: cells[number][name]["load"]["sent"] / seconds for name in NAMES}
                    if min(rates.values()) < 0.95 * target_rate or max(rates.values()) - min(rates.values()) > 0.02 * target_rate:
                        unmatched_rate[number] = rates
                core = [number for number in core if number not in unmatched_rate]
                full = [number for number in full if number not in unmatched_rate]
            reality = report.get("reality")
            probe = (reality or report.get("vision", {})).get("direct_probe")
            require_probe = (
                filename in {"vision-tls13", "vision-short"} and probe
                or reality and reality["flow"] and filename.endswith(("-tls13", "-short"))
            )
            if require_probe:
                probe_matches = {
                    name for name, check in (probe or {}).items()
                    if check["read"] and check["write"] and check["error"] is None
                }
                if not set(BINARIES) <= probe_matches:
                    core = []
                if not set(NAMES) <= probe_matches:
                    full = []
            paired = full if compared == NAMES else core
            checks[filename] = {
                "counts": Counter(run["binary"] for run in report["runs"]),
                "architecture": architecture, "intended_rounds": report["parameters"]["rounds"],
                "paired_rounds": paired, "four_way_paired_rounds": full,
                "invalid_measurements": issues, "failure": report.get("failure"),
                "trial_failures": report.get("trial_failures", []),
                "vision_direct_probe": probe,
                "compared_binaries": compared,
                "unmatched_offered_rate_pps": unmatched_rate,
                "retried_warmups": [
                    {key: run[key] for key in ("round", "binary", "failed_warmup")}
                    for run in report["runs"] if "failed_warmup" in run
                ], **identity,
            }
            control_rounds = []
            if report["parameters"].get("anytls_tail_controls"):
                unverified = []
                for run in report["runs"]:
                    controls = run.get("echo_controls", {})
                    if not all(controls.get(phase, {}).get("verified") for phase in ("cold", "reuse")):
                        unverified.append({
                            "round": run["round"], "binary": run["binary"],
                            "error": run.get("echo_control_error"), "controls": controls,
                        })
                bad_rounds = {issue["round"] for issue in unverified}
                control_rounds = [number for number in paired if number not in bad_rounds]
                checks[filename]["echo_control_rounds"] = control_rounds
                checks[filename]["unverified_echo_controls"] = unverified
            if not all(identity.values()) or not paired:
                continue
            paired_summary = summarize(cells[number][name] for number in paired for name in compared)
            checks[filename]["paired_summary"] = paired_summary
            workloads[filename].append((runner.name, report, paired_summary, compared, len(paired), build))
            if control_rounds:
                summary = summarize(cells[number][name] for number in control_rounds for name in compared)
                checks[filename]["echo_control_summary"] = summary
                workloads[f"{filename}-controls"].append(
                    (runner.name, report, summary, compared, len(control_rounds), build)
                )
    if not audit:
        raise ValueError(f"{directory}: no runner results")
    return workloads, audit


def draw(directory, filename, batch, font):
    _, first, _, _, _, build = batch[0]
    scenario = first["runs"][0]["scenario"]
    workload = first["runs"][0]["workload"]
    stream_count = first["parameters"]["tcp_streams"]
    title = TITLES[workload]
    if first.get("classic"):
        title = f"{PROFILES[first['classic']['profile']]} {title}"
    if first.get("reality"):
        flow = "Vision" if first["reality"]["flow"] else "无 Vision"
        title = f"VLESS Reality · {flow} · {title}"
    panels = TCP
    if workload in {"udp", "hysteria2-udp", "classic-udp", "anytls-udp"}:
        panels = UDP
        title += f" · {scenario.rsplit('-', 1)[1]} 包/秒档"
        if workload == "hysteria2-udp":
            title += f" · {first['parameters']['udp_payload']:,} 字节"
    elif workload == "anytls-reuse":
        panels = SHORT
    elif workload in {"vision-short", "reality-short", "classic-short"}:
        panels = SHORT
        title += f" · {first['parameters']['connection_workers']} 并发"
    elif workload in {"rules-domain", "rules-cidr"}:
        panels = SHORT
        title += f" · {first['parameters']['rule_count']:,} 条"
    elif workload == "dns-burst":
        panels = (*DNS[:-1], ("整批完成 P99", "burst_p99_ms", "毫秒", 1, False))
        title += f" · 每批 {first['parameters']['dns_workers']} 次"
    elif workload in {"dns", "dns-cached", "dns-fake-ip"}:
        panels = DNS
        title += f" · {first['parameters']['dns_workers']} 并发"
    elif workload == "tcp-4k":
        panels = ECHO
        inbound = "HTTP CONNECT" if first["parameters"]["tcp_inbound"] == "http-connect" else "SOCKS5"
        title += f" · {inbound}"
    else:
        title += f" · {stream_count} 流"
        if workload in {"anytls-upload", "classic-upload"}:
            panels = UPLOAD
        if workload in {"anytls-tcp", "anytls-upload"} and "connect_ms" in first["runs"][0]["latency"]:
            panels = (*panels, *ANYTLS_ECHO)
            if "proxy_setup_ms" in first["runs"][0]["latency"]:
                panels = (*panels, *ANYTLS_CONNECT)
            if "socks_method_ms" in first["runs"][0]["latency"]:
                panels = (*panels, *ANYTLS_SOCKS5)
    probe_delay = first["parameters"].get("anytls_echo_probe_delay_ms")
    if probe_delay is not None:
        title += f" · 套接字探针 {probe_delay} 毫秒档"
    if filename.endswith("-controls"):
        title = f"AnyTLS 短回显 · {stream_count} 流后的尾延迟与空闲会话对照"
        panels = ANYTLS_CONTROLS
    if first["parameters"].get("anytls_echo_origin_process"):
        title += " · 独立回显进程"
    if first["parameters"].get("anytls_post_load_direct"):
        title += " · 回显直连"
    if first["parameters"].get("anytls_post_load_native"):
        title += " · 基准程序直连回显"
    figure, axes = plt.subplots(len(panels) // 2, 2, figsize=(11.6, 2.8 * len(panels) / 2 + 1.0))
    figure.subplots_adjust(left=0.13, right=0.97, top=0.81 if len(panels) == 4 else 0.86,
                           bottom=0.11, hspace=0.74, wspace=0.35)
    figure.suptitle(title, fontproperties=font, fontsize=19, x=0.06, y=0.97, ha="left")
    versions = {
        "mihomo": first["reference"]["version"],
        "meow": build["meow"]["version"],
        "baseline": build["baseline"][:7],
        "oxidepath": build["candidate"][:7],
    }
    compared = [name for name in DISPLAY_SERIES if name in batch[0][3]]
    colors = [DISPLAY_SERIES[name][1] for name in compared]
    labels_by_name = {name: label for name, (label, _) in DISPLAY_SERIES.items()}
    if build.get("baseline_kind") == "previous":
        labels_by_name["baseline"] = "优化前"
    labels = [f"{labels_by_name[name]} {versions[name]}" for name in compared]
    figure.legend([Patch(color=color) for color in colors], labels,
                  loc="upper left",
                  bbox_to_anchor=(0.055, 0.91 if len(panels) == 4 else 0.935),
                  ncol=len(labels), prop=font, frameon=False)

    for axis, (label, key, unit, scale, higher) in zip(axes.flat, panels):
        if scale is None:
            scale = 1e6 / (8 * first["parameters"]["udp_payload"])
        groups = []
        for architecture, architecture_label in ARCHITECTURES.items():
            replicas = [replica for replica in batch if replica[1]["environment"]["architecture"] == architecture]
            if not replicas:
                continue
            values = []
            comparable = []
            for _, _, summary, _, rounds, _ in replicas:
                metrics = [summary.get(f"{scenario}/{name}", {}).get(key) for name in compared]
                if all(metric and metric["n"] == rounds for metric in metrics):
                    comparable.append(metrics)
            for replica_values in zip(*comparable):
                values.append(tuple(scale * stat(value[field] for value in replica_values)
                                    for field, stat in (("median", median), ("min", min), ("max", max))))
            groups.append((f"{architecture_label}\n{len(comparable)} 台", values, colors))
        plot_panel(axis, label, unit, higher, groups, font)
    note = "同机同轮配对。各架构取各机中位数的中位数，细线为配对样本范围。"
    if first.get("classic", {}).get("profile") == "tuic-v5":
        note += " 锁定版 meow-rs 缺少 TUIC 客户端。"
    if probe_delay is not None:
        note += " 回显前采样套接字，实际等待见原始数据。"
    if filename.endswith("-controls"):
        note += " 空闲会话使用独立代理。"
    figure.text(0.06, 0.018, note,
                fontproperties=font, fontsize=9, color="#536175")
    figure.savefig(directory / f"{filename}.png", dpi=144)
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--font", type=Path, default=CHINESE_FONT)
    parser.add_argument("--expect", nargs="*", default=())
    args = parser.parse_args()
    batch, audit = load_batch(args.directory, args.expect)
    with chinese_font(args.font) as font:
        for filename, reports in sorted(batch.items()):
            draw(args.directory, filename, reports, font)
    (args.directory / "audit.json").write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
