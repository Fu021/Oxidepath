"""从两个本地提交提取 BBR 核心供独立编译，或检查两份实现的成对回放结果。

prepare 只生成 Rust 输入文件，编译与计时另行执行。每个采样都与另一实现及同一
控制器从相同相位回放时的输出核对。这里不模拟套接字或链路，不能代替协议实测。
"""

import argparse
from collections import defaultdict
import hashlib
import itertools
import json
from pathlib import Path
from statistics import geometric_mean, median
import subprocess

ROOT = Path(__file__).resolve().parents[1]
VARIANTS = ("old", "candidate")
SETTINGS = ("window", "batch", "rtt_us", "gaps", "profile", "packets")
OUTPUTS = ("bytes", "checksum", "cwnd", "rate")


def core(read):
    # 仅替换带宽探测的随机起点。遇到不符合此接口的版本直接停止。
    sender = read("src/tunnel/bbr.rs")
    sampler = read("src/tunnel/bbr/sampler.rs")
    marker = "macro_rules! quic_controller"
    choice = "rand::random_range(0..PACING_GAIN.len() - 1)"
    if sender.count(marker) != 1:
        raise ValueError("unsupported QUIC controller bindings")
    # 适配两个 QUIC 栈的宏不参与测量，连同其文档注释一起去掉。
    body = sender.partition(marker)[0].rstrip().splitlines()
    while body and body[-1].startswith("///"):
        body.pop()
    code = "\n".join(body) + "\n"
    if code.count(choice) != 1 or code.count("mod sampler;") != 1:
        raise ValueError("unrecognized sampler or initial phase selection")
    return (code.replace(choice, "crate::PHASE.load(std::sync::atomic::Ordering::Relaxed)")
            .replace("mod sampler;", "mod sampler {\n" + sampler + "\n}"))


def prepare(output, baseline, candidate):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True)

    files = {"bbr_workload.rs": Path(__file__).with_name("bbr_workload.rs").read_text()}
    for name, revision in zip(VARIANTS, (baseline, candidate)):
        if revision:
            commit = git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").strip()
            code = core(lambda path: git("show", f"{commit}:{path}"))
        else:
            commit = "working-tree"
            code = core(lambda path: (ROOT / path).read_text())
        print(name, commit, hashlib.sha256(code.encode()).hexdigest())
        files[f"{name}.rs"] = code
    output.mkdir(parents=True, exist_ok=False)
    for name, code in files.items():
        (output / name).write_text(code)


def summarize(rows):
    missing = set(itertools.product(range(6), range(7), range(1, 5), VARIANTS))
    settings, outputs, costs = {}, {}, defaultdict(list)
    for row in rows:
        key = row["set"], row["phase"], row["round"], row["variant"]
        index, phase, _, variant = key
        if key not in missing:
            raise ValueError(f"duplicate or unexpected measurement: {key}")
        missing.remove(key)
        setup = tuple(row[k] for k in SETTINGS)
        if setup != settings.setdefault(index, setup):
            raise ValueError(f"workload changed in set {index}")
        result = tuple(row[k] for k in OUTPUTS)
        if result != outputs.setdefault((index, phase), result):
            raise ValueError(f"different controller output: {key}")
        if row["packets"] <= 0 or row["ns"] <= 0:
            raise ValueError(f"invalid timing: {key}")
        costs[index, variant].append(row["ns"] / row["packets"])
    if missing:
        raise ValueError(f"missing {len(missing)} measurements")
    ratios = []
    for index in sorted(settings):
        before, after = (median(costs[index, name]) for name in VARIANTS)
        ratios.append(after / before)
        print(f"set {index}: {before:.2f} -> {after:.2f} ns/packet, {after / before - 1:+.2%}")
    print(f"{len(outputs)} identical output sets, geometric mean change {geometric_mean(ratios) - 1:+.2%}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("prepare")
    build.add_argument("output", type=Path)
    build.add_argument("--baseline", required=True, help="base revision in the local checkout")
    build.add_argument("--candidate", help="second revision (default: working tree)")
    commands.add_parser("summarize").add_argument("measurements", type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.output, args.baseline, args.candidate)
    else:
        with args.measurements.open() as source:
            summarize(json.loads(line) for line in source if line.strip())


if __name__ == "__main__":
    main()
