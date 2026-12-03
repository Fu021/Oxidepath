"""汇总 AnyTLS 下载后短回显和上游套接字快照。"""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import median

from bench import ECHO_CONNECT_PHASES, percentiles
from plot import ARCHITECTURES, DISPLAY_SERIES
from plot_protocols import load_batch


def analyze(directory):
    workloads, audit = load_batch(directory, ())
    result = {}
    for filename, replicas in sorted(workloads.items()):
        if not filename.startswith(("anytls-tcp-", "anytls-tail-")) or filename.endswith("-controls"):
            continue
        groups = defaultdict(lambda: defaultdict(list))
        controls = defaultdict(lambda: defaultdict(list))
        for runner, report, _, compared, _, _ in replicas:
            checks = audit[runner]["workloads"][filename]
            paired = set(checks["paired_rounds"])
            control_rounds = set(checks.get("echo_control_rounds", ()))
            architecture = report["environment"]["architecture"]
            for run in report["runs"]:
                if run["round"] in paired and run["binary"] in compared:
                    groups[architecture][run["binary"]].append((runner, run["latency"]))
                    if run["round"] in control_rounds:
                        controls[architecture, run["binary"]][runner].append(run["echo_controls"])
        result[filename] = {}
        for architecture in ARCHITECTURES:
            if architecture not in groups:
                continue
            result[filename][architecture] = {}
            for binary in DISPLAY_SERIES:
                observations = groups[architecture].get(binary, [])
                if not observations:
                    continue
                by_runner = defaultdict(list)
                for runner, echo in observations:
                    by_runner[runner].append(echo)
                metrics = {
                    "connect_ms": lambda echo: echo["connect_ms"],
                    "first_echo_ms": lambda echo: echo["samples_ms"][0],
                    "through_third_echo_ms": lambda echo: echo["connect_ms"] + sum(echo["samples_ms"][:3]),
                    "through_twelfth_echo_ms": lambda echo: echo["connect_ms"] + sum(echo["samples_ms"][:12]),
                    "echo_p99_ms": lambda echo: echo["rtt_ms"]["p99"],
                    "echo_after_first_12_p99_ms": lambda echo: percentiles(echo["samples_ms"][12:])["p99"],
                }
                for phase in ECHO_CONNECT_PHASES:
                    if all(phase in echo for _, echo in observations):
                        metrics[phase] = lambda echo, phase=phase: echo[phase]
                if all("upstream_probe" in echo for _, echo in observations):
                    metrics |= {
                        "probe_snapshot_ms": lambda echo: echo["upstream_probe"]["snapshot_ms"],
                        "load_to_echo_ms": lambda echo: echo["upstream_probe"]["load_to_echo_ms"],
                        "upstream_established_before": lambda echo: echo["upstream_probe"]["established_before"],
                        "upstream_established_after": lambda echo: echo["upstream_probe"]["established_after"],
                        "upstream_retained": lambda echo: echo["upstream_probe"]["retained"],
                        "upstream_new_observed": lambda echo: echo["upstream_probe"]["new_observed"],
                    }
                summary = {
                    name: median(median(extract(echo) for echo in echoes) for echoes in by_runner.values())
                    for name, extract in metrics.items()
                }
                summary["samples"] = len(observations)
                summary["runners"] = len(by_runner)
                summary["p99_in_first_12"] = sum(
                    echo["rtt_ms"]["p99"] in echo["samples_ms"][:12] for _, echo in observations
                )
                if "upstream_new_observed" in summary:
                    summary["snapshot_observations"] = dict(Counter(
                        "new_endpoint_observed" if echo["upstream_probe"]["new_observed"] else
                        "retained_endpoint_no_new_observed" if echo["upstream_probe"]["retained"] else
                        "no_retained_or_new_endpoint_observed"
                        for _, echo in observations
                    ))
                idle = controls.get((architecture, binary))
                if idle:
                    summary["idle_controls"] = {
                        phase: {
                            name: median(median(extract(sample[phase]) for sample in samples)
                                         for samples in idle.values())
                            for name, extract in metrics.items() if name in {
                                "connect_ms", "first_echo_ms", "through_third_echo_ms", "through_twelfth_echo_ms",
                            }
                        }
                        for phase in ("cold", "reuse")
                    }
                    summary["idle_control_samples"] = sum(map(len, idle.values()))
                    summary["idle_control_runners"] = len(idle)
                result[filename][architecture][binary] = summary
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.directory), indent=2, ensure_ascii=False, allow_nan=False))


if __name__ == "__main__":
    main()
