#!/usr/bin/env python3
"""同一代理订阅使用多个健康检查 URL 时的耗时、实际请求数、并发和 RSS。"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import platform
import sys
import tempfile
from threading import Lock
import time

from bench_memory import LOOPBACK, available_ports, describe, install_reference, memory, running_process
from health_cases import HealthOrigin, health_origin, health_relay
from http_outbound_cases import definition


URLS = 5
COOLDOWN = 10
PATH = "/providers/proxies/Nodes"


def get(port, path):
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=30)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def check(port):
    start = time.monotonic()
    status, _ = get(port, PATH + "/healthcheck")
    return status, round((time.monotonic() - start) * 1000, 2)


def config(port, relay, urls, nodes):
    return json.dumps({
        "external-controller": f"{LOOPBACK}:{port}",
        "log-level": "silent",
        "proxy-providers": {
            "Nodes": {
                "type": "inline",
                "payload": [definition(relay, f"Node{i}") for i in range(nodes)],
                "health-check": {"enable": False, "url": urls[0], "timeout": 5000},
            },
        },
        "proxy-groups": [
            {"name": f"Group{i}", "type": "select", "use": ["Nodes"], "url": url, "interval": 0}
            for i, url in enumerate(urls[1:])
        ],
        "rules": ["MATCH,REJECT"],
    })


def measure(binary, nodes, delay_ms):
    active = peak = 0
    counter = Lock()

    class Delayed(HealthOrigin):
        def do_HEAD(self):
            nonlocal active, peak
            with counter:
                active += 1
                peak = max(peak, active)
            time.sleep(delay_ms / 1000)
            with counter:
                active -= 1
            super().do_HEAD()

    with health_origin(Delayed) as origin, health_relay(LOOPBACK) as relay:
        relay.socket.listen(64)
        origin.socket.listen(64)
        port, = available_ports(1)
        paths = [f"/check-{i}" for i in range(URLS)]
        urls = [f"http://{LOOPBACK}:{origin.server_port}{path}" for path in paths]
        with running_process(binary, config(port, relay, urls, nodes), port) as (_, process):
            time.sleep(2)
            idle = memory(process.pid)
            initial_requests = origin.requests.qsize()
            samples = []
            with ThreadPoolExecutor(max_workers=1) as worker:
                task = worker.submit(check, port)
                while True:
                    samples.append(memory(process.pid))
                    if task.done():
                        break
                    time.sleep(0.01)
                status, elapsed = task.result()
            time.sleep(COOLDOWN)
            after = memory(process.pid)
            # 控制器详细状态的序列化分配不计入健康检查的内存峰值。
            view, body = get(port, PATH)
            entries = json.loads(body).get("proxies", []) if view == 200 else []
            valid = sum(
                all(node.get("extra", {}).get(url, {}).get("alive") for url in urls)
                for node in entries
            )
            requests = Counter()
            while not origin.requests.empty():
                method, path = origin.requests.get_nowait()
                requests[path if method == "HEAD" else method] += 1
            complete = (initial_requests == 0 and status == 204 and valid == nodes
                        and requests == Counter({path: nodes for path in paths}))
            return {
                "complete": complete, "status": status, "elapsed_ms": elapsed,
                "initial_requests": initial_requests, "requests": dict(sorted(requests.items())),
                "peak_waiting": peak, "members_all_urls_alive": valid,
                "idle": idle, "load": max(samples, key=lambda x: x["rss_mib"]), "after": after,
                "samples": len(samples),
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meow", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        binaries = {
            "mihomo": install_reference(args.reference_archive, Path(directory)),
            "meow": args.meow.resolve(strict=True), "candidate": args.candidate.resolve(strict=True),
        }
        if args.baseline:
            binaries["baseline"] = args.baseline.resolve(strict=True)
        report = {
            "machine": platform.machine(), "urls": URLS, "cooldown_seconds": COOLDOWN,
            "binaries": {name: describe(path) for name, path in binaries.items()},
            "scenarios": [],
        }
        failed = False
        for nodes, delay_ms in ((2, 80), (48, 20)):
            scenario = {"nodes": nodes, "delay_ms": delay_ms, "rounds": []}
            order = list(binaries)
            for _ in range(3):
                results = {}
                for name in order:
                    try:
                        result = measure(binaries[name], nodes, delay_ms)
                    except (OSError, RuntimeError, ValueError, http.client.HTTPException) as error:
                        result = {"complete": False, "error": str(error)}
                    results[name] = result
                    if not result["complete"] and name != "meow":
                        failed = True
                    print(nodes, name, result.get("elapsed_ms"), result.get("peak_waiting"),
                          "ok" if result["complete"] else "incomplete", file=sys.stderr, flush=True)
                scenario["rounds"].append(results)
                order = order[1:] + order[:1]
            report["scenarios"].append(scenario)
        print(json.dumps(report, indent=2))
        if failed:
            raise SystemExit("missing requests or provider health data")


if __name__ == "__main__":
    main()
