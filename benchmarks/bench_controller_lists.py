#!/usr/bin/env python3
"""对照 Linux 回环控制器列出规则、节点、代理订阅或查询单个成员时的 RSS、CPU 和延迟。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import math
import re
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import threading
import time

from bench_memory import LOOPBACK, available_ports, describe, install_reference, memory, nodes, running_process
from bench import cpu_seconds

LISTS = ("rules", "proxies", "providers")
# 大配置的加载不计入接口耗时，给四个程序相同的监听就绪期限。
READY_TIMEOUT = 30
PATHS = {"rules": "/rules", "proxies": "/proxies", "providers": "/providers/proxies",
         "member": "/providers/proxies/Nodes/n{index}"}
NODE_TYPES = ("AnyTLS", "Trojan", "Vmess", "Vless", "Shadowsocks", "Hysteria2")
BUILTIN = {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE", "PASS", "PASS-RULE", "REJECT-DROP"}
NO_HITS = {"disabled": False, "hitCount": 0, "missCount": 0,
           "hitAt": "1970-01-01T00:00:00Z", "missAt": "1970-01-01T00:00:00Z"}


def configuration(scenario, count, port):
    config = {"external-controller": f"{LOOPBACK}:{port}", "log-level": "silent"}
    if scenario == "rules":
        rules = [f"DOMAIN,d{i}.test,DIRECT" for i in range(count)]
        return config | {"rules": rules + ["MATCH,DIRECT"]}
    proxies = nodes(count)
    if scenario == "member":
        return config | {
            "proxy-providers": {"Nodes": {"type": "inline", "payload": proxies}},
            "proxy-groups": [{"name": "All", "type": "select", "use": ["Nodes"]}],
            "rules": ["MATCH,All"],
        }
    # 只列举，不触发健康检查或访问节点。两组分别引用全部和一半节点。
    names = [node["name"] for node in proxies]
    groups = [{"name": "All", "type": "select", "proxies": names},
              {"name": "Even", "type": "select", "proxies": names[::2]}]
    return config | {"proxies": proxies, "proxy-groups": groups, "rules": ["MATCH,All"]}


def member_index(count, step):
    # 同一订阅按首项、中间项、末项循环，避免只测试立即命中的查询。
    return (0, count // 2, count - 1)[step % 3]


def validate(scenario, count, data, index=None):
    if scenario == "member":
        if (type(index) is not int or not 0 <= index < count or data.get("name") != f"n{index}"
                or data.get("provider-name") != "Nodes" or data.get("type") != NODE_TYPES[index % len(NODE_TYPES)]):
            raise ValueError("wrong subscription member")
        return
    if scenario == "rules":
        rules = data.get("rules", [])
        if len(rules) != count + 1:
            raise ValueError(f"expected {count + 1} rules, got {len(rules)}")
        for i, rule in enumerate(rules):
            payload = f"d{i}.test" if i < count else ""
            kind = "Domain" if i < count else "Match"
            if (rule.get("index") != i or rule.get("type") != kind or rule.get("payload") != payload
                    or rule.get("proxy") != "DIRECT" or rule.get("size") != -1 or rule.get("extra") != NO_HITS):
                raise ValueError(f"unexpected rule at index {i}")
        return
    names = [f"n{i}" for i in range(count)]
    members = {"All": names, "Even": names[::2]}
    if scenario == "proxies":
        proxies = data.get("proxies", {})
        if set(proxies) != BUILTIN.union(names, members):
            raise ValueError("wrong set of proxies")
        if not all(proxy.get("name") == name and proxy.get("type") for name, proxy in proxies.items()):
            raise ValueError("incomplete proxy view")
        if any(proxies[group].get("all") != items for group, items in members.items()):
            raise ValueError("wrong order of proxy group members")
        return
    providers = data.get("providers", {})
    members["default"] = ["DIRECT", "REJECT", *names, "All", "Even"]
    if set(providers) != set(members):
        raise ValueError("incompatible set of providers")
    for group, items in members.items():
        proxies = providers[group].get("proxies", [])
        if [proxy.get("name") for proxy in proxies] != items:
            raise ValueError(f"wrong list of proxies in {group}")


def load(port, scenario, count, barrier, repetitions):
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=30)
    output = []
    try:
        for step in range(repetitions):
            index = member_index(count, step) if scenario == "member" else None
            path = PATHS[scenario].format(index=index)
            # 每轮同时请求，所有响应都读完后才开始解析，避免与下一轮重叠。
            barrier.wait(timeout=60)
            start = time.monotonic()
            connection.request("GET", path)
            response = connection.getresponse()
            body = response.read()
            elapsed = time.monotonic() - start
            barrier.wait(timeout=60)
            if response.status != 200:
                raise RuntimeError(f"HTTP {response.status} for {path}")
            validate(scenario, count, json.loads(body), index)
            output.append({"bytes": len(body), "ms": round(elapsed * 1000, 3)})
            if index is not None:
                output[-1]["index"] = index
        return output
    except Exception:
        barrier.abort()
        raise
    finally:
        connection.close()


def measure(binary, config, port, scenario, count, options):
    started = time.monotonic()
    with running_process(binary, config, port, ready_timeout=READY_TIMEOUT) as (_, process):
        setup_ms = (time.monotonic() - started) * 1000
        time.sleep(options.idle)
        idle = memory(process.pid)
        barrier = threading.Barrier(options.workers)
        samples = []
        before = sum(cpu_seconds(process.pid))
        with ThreadPoolExecutor(max_workers=options.workers) as pool:
            futures = [pool.submit(load, port, scenario, count, barrier, options.repetitions)
                       for _ in range(options.workers)]
            while True:
                samples.append(memory(process.pid))
                if all(future.done() for future in futures):
                    break
                time.sleep(0.01)
            for future in futures:
                if not isinstance(future.exception(), threading.BrokenBarrierError):
                    future.result()
            responses = [row for future in futures for row in future.result()]
        cpu = sum(cpu_seconds(process.pid)) - before
        time.sleep(options.cooldown)
        return {
            "setup_ms": round(setup_ms, 3),
            "idle": idle,
            "load": max(samples, key=lambda sample: sample["rss_mib"]),
            "after": memory(process.pid),
            "cpu_seconds": round(cpu, 4),
            "median_ms": round(statistics.median(r["ms"] for r in responses), 3),
            "responses": responses,
            "samples": len(samples),
        }


def positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def check_measurement(row, count):
    responses = row["responses"]
    if (type(row["samples"]) is not int or row["samples"] < 1 or len(responses) != count
            or not all(type(r["bytes"]) is int and r["bytes"] > 0 and positive(r["ms"]) for r in responses)):
        raise ValueError("missing requests or samples")
    elapsed = statistics.median(r["ms"] for r in responses)
    cpu = row["cpu_seconds"]
    if (row["median_ms"] != round(elapsed, 3)
            or type(cpu) not in (int, float) or not math.isfinite(cpu) or cpu < 0):
        raise ValueError("invalid time")
    for phase in ("idle", "load", "after"):
        point = row[phase]
        if (not all(positive(point[key]) for key in ("rss_mib", "anonymous_mib", "peak_rss_mib"))
                or point["anonymous_mib"] > point["rss_mib"]):
            raise ValueError("invalid memory reading")


def summarize(report):
    """校验配置、顺序与请求数，每轮先统计请求中位数，再对各轮等权取中位数。"""
    counts = [report[k] for k in ("rounds", "workers", "repetitions")]
    if not all(type(n) is int and n > 0 for n in counts):
        raise ValueError("invalid measurement plan")
    rounds, workers, repetitions = counts
    programs = list(report["binaries"])
    if programs not in (["mihomo", "meow", "candidate"], ["mihomo", "meow", "candidate", "baseline"]):
        raise ValueError("unexpected list of programs")
    if not all(re.fullmatch("[0-9a-f]{64}", b["sha256"]) for b in report["binaries"].values()):
        raise ValueError("invalid binary digest")
    if not report["scenarios"]:
        raise ValueError("no scenarios")
    output = ["scenario program rounds idle_mib sampled_peak_mib after_mib hwm_mib cpu_s latency_ms"]
    for scenario, section in report["scenarios"].items():
        order = programs.copy()
        if (scenario not in PATHS or section["path"] != PATHS[scenario]
                or type(section["items"]) is not int or section["items"] <= 0 or len(section["rounds"]) != rounds):
            raise ValueError("invalid scenario or missing rounds")
        config = json.dumps(configuration(scenario, section["items"], section["port"]), separators=(",", ":"))
        if hashlib.sha256(config.encode()).hexdigest() != section["config_sha256"]:
            raise ValueError("configuration mismatch")
        if "skipped" in section:
            if scenario != "providers" or section["skipped"] != {"meow": "empty providers for groups and default"}:
                raise ValueError("unexpected exclusion")
            order.remove("meow")
            output.append("providers meow skipped (empty providers)")
        groups = {key: [] for key in order}
        for measurements in section["rounds"]:
            if list(measurements) != order:
                raise ValueError("inconsistent rotation or missing program")
            for label, result in measurements.items():
                check_measurement(result, workers * repetitions)
                if scenario == "member":
                    for i, response in enumerate(result["responses"]):
                        if (type(response.get("index")) is not int
                                or response["index"] != member_index(section["items"], i % repetitions)):
                            raise ValueError("wrong member order")
                readings = [result[k]["rss_mib"] for k in ("idle", "load", "after")]
                groups[label].append([*readings, result["after"]["peak_rss_mib"],
                                      result["cpu_seconds"], result["median_ms"]])
            order = order[1:] + order[:1]
        for name, rows in groups.items():
            values = [statistics.median(v) for v in zip(*rows)]
            output.append(f"{scenario} {name} {rounds} " + " ".join(f"{v:.3f}" for v in values))
    return "\n".join(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meow", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--scenario", action="append", choices=list(PATHS))
    parser.add_argument("--nodes", type=int, default=2000)
    parser.add_argument("--rules", type=int, default=20000)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--repetitions", type=int, default=6)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--idle", type=float, default=2)
    parser.add_argument("--cooldown", type=float, default=10)
    parser.add_argument("--summarize", type=Path)
    args = parser.parse_args()
    if args.summarize:
        try:
            print(summarize(json.loads(args.summarize.read_text())))
        except (KeyError, TypeError, ValueError, OSError) as error:
            parser.error(f"invalid report: {error}")
        return
    if not (args.meow and args.candidate):
        parser.error("--meow and --candidate are required")
    if args.scenario and len(set(args.scenario)) != len(args.scenario):
        parser.error("duplicate scenario")
    if (min(args.nodes, args.rules, args.workers, args.repetitions, args.rounds) < 1
            or not all(math.isfinite(t) and t >= 0 for t in (args.idle, args.cooldown))):
        parser.error("counts must be positive and waits must be nonnegative")
    with tempfile.TemporaryDirectory() as temporary:
        binaries = {
            "mihomo": install_reference(args.reference_archive, Path(temporary)),
            "meow": args.meow.resolve(strict=True),
            "candidate": args.candidate.resolve(strict=True),
        }
        if args.baseline:
            binaries["baseline"] = args.baseline.resolve(strict=True)
        report = {
            "machine": platform.machine(), "binaries": {k: describe(b) for k, b in binaries.items()},
            "rounds": args.rounds, "workers": args.workers, "repetitions": args.repetitions, "idle_seconds": args.idle,
            "cooldown_seconds": args.cooldown, "ready_timeout_seconds": READY_TIMEOUT, "scenarios": {},
        }
        for scenario in args.scenario or LISTS:
            port, = available_ports(1)
            count = args.rules if scenario == "rules" else args.nodes
            config = json.dumps(configuration(scenario, count, port), separators=(",", ":"))
            rounds = []
            section = report["scenarios"][scenario] = {
                "path": PATHS[scenario], "items": count, "port": port,
                "config_sha256": hashlib.sha256(config.encode()).hexdigest(), "rounds": rounds,
            }
            order = list(binaries)
            if scenario == "providers":
                # 锁定版 meow-rs 对同一配置返回空 providers，不以空响应作性能参照。
                with running_process(binaries["meow"], config, port, ready_timeout=READY_TIMEOUT):
                    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=30)
                    try:
                        connection.request("GET", PATHS[scenario])
                        response = connection.getresponse()
                        data = json.loads(response.read())
                    finally:
                        connection.close()
                    if response.status == 200 and data.get("providers") == {}:
                        section["skipped"] = {"meow": "empty providers for groups and default"}
                        order.remove("meow")
            for _ in range(args.rounds):
                results = {}
                for name in order:
                    result = measure(binaries[name], config, port, scenario, count, args)
                    results[name] = result
                    rss = [result[k]["rss_mib"] for k in ("idle", "load", "after")]
                    print(scenario, name, rss, result["cpu_seconds"], result["median_ms"], file=sys.stderr, flush=True)
                rounds.append(results)
                order = order[1:] + order[:1]
        summarize(report)
        print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
