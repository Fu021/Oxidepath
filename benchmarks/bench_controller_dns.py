#!/usr/bin/env python3
"""Linux 回环控制器 DNS 查询的空闲、负载峰值和停止查询后的 RSS。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import platform
import sys
import tempfile
import time

from bench_memory import LOOPBACK, available_ports, describe, install_reference, memory, running_process
from controller_dns_cases import records_response
from dns_cases import dns_upstream, read_name, upstream_response


WORKERS = 8
QUERIES = 512
COOLDOWN = 10
ANSWER = "203.0.113.7"


def respond(packet, queries, protocol):
    name, offset = read_name(packet, 12)
    if name == "records.test.":
        queries[(protocol, name, 255)] += 1
        return records_response(packet[:2], packet[12:offset + 4])
    return upstream_response(packet, queries, protocol, {(name, 1): (ANSWER, 120)})


def load(port, worker):
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=10)
    try:
        for index in range(QUERIES):
            # 重复查询多种记录的文本，交替查询新的 IPv4 地址。
            mixed = index % 2 == 0
            query = "name=records.test&type=ANY" if mixed else f"name=q{worker}-{index}.bench.test&type=A"
            connection.request("GET", f"/dns/query?{query}")
            response = connection.getresponse()
            body = json.loads(response.read())
            answers = body.get("Answer") or []
            valid = (sorted(rr["type"] for rr in answers) == [13, 15, 16, 64, 65, 99, 256, 258]
                     if mixed else len(answers) == 1 and answers[0]["data"] == ANSWER)
            if response.status != 200 or body.get("Status") != 0 or not valid:
                raise RuntimeError(f"unexpected DNS response: {response.status} {body!r}")
    finally:
        connection.close()


def measure(binary, config, port):
    with running_process(binary, config, port) as (_, process):
        time.sleep(2)
        idle = memory(process.pid)
        samples = []
        with ThreadPoolExecutor(max_workers=WORKERS) as workers:
            futures = [workers.submit(load, port, i) for i in range(WORKERS)]
            while True:
                samples.append(memory(process.pid))
                if all(future.done() for future in futures):
                    break
                time.sleep(0.02)
            for future in futures:
                future.result()
        time.sleep(COOLDOWN)
        return {
            "idle": idle,
            "load": max(samples, key=lambda sample: sample["rss_mib"]),
            "after": memory(process.pid),
            "samples": len(samples),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meow", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory, dns_upstream(respond) as upstream:
        binaries = {
            "mihomo": install_reference(args.reference_archive, Path(directory)),
            "meow": args.meow.resolve(strict=True),
            "candidate": args.candidate.resolve(strict=True),
        }
        if args.baseline:
            binaries["baseline"] = args.baseline.resolve(strict=True)
        port, = available_ports(1)
        config = {
            "external-controller": f"{LOOPBACK}:{port}",
            "log-level": "silent",
            "dns": {"enable": True, "ipv6": True, "nameserver": [f"{LOOPBACK}:{upstream.server_address[1]}"]},
        }
        report = {
            "machine": platform.machine(),
            "workload": "alternating repeated ANY (8 answers) and unique A",
            "config": config,
            "binaries": {name: describe(path) for name, path in binaries.items()},
            "workers": WORKERS, "queries_per_worker": QUERIES, "cooldown_seconds": COOLDOWN,
            "rounds": [],
        }
        order = list(binaries)
        for _ in range(3):
            results = {}
            for name in order:
                upstream.queries.clear()
                result = measure(binaries[name], json.dumps(config), port)
                result["upstream_queries"] = sum(upstream.queries.values())
                results[name] = result
                print(name, [result[key]["rss_mib"] for key in ("idle", "load", "after")],
                      file=sys.stderr, flush=True)
            report["rounds"].append(results)
            order = order[1:] + order[:1]
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
