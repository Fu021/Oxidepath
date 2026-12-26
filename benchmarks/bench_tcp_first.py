"""四方比较新进程的启动、空闲 CPU 时间和第一条 TCP 连接。仅使用本机回环。"""

import argparse
from contextlib import nullcontext
import json
import math
from pathlib import Path
import platform
import re
from statistics import median
import sys
import tempfile
import time

from bench import LOOPBACK, TcpOrigin, TcpServer, available_ports, cpu_seconds, origin, running_process, tcp_client
from bench_anytls_startup import listening
from bench_idle_rss import executable_pages
from bench_memory import describe, install_reference, memory, server_credentials, tunnel_options

PROGRAMS = ("mihomo", "meow", "baseline", "candidate")
PROTOCOLS = ("direct", "ss", "ss2022-aes-128", "ss-none", "ss-stream", "vless", "vless-plain", "vmess", "trojan", "anytls",
             "http", "https", "socks", "socks-tls", "hysteria2", "tuic")


def options(protocol, credentials):
    if protocol == "vless-plain":
        inbound, outbound = tunnel_options("vless", credentials)
        return ({"type": "vless", "allow-insecure": True, "users": inbound["users"]},
                {"type": "vless", "uuid": outbound["uuid"]})
    if protocol not in ("https", "socks-tls"):
        return tunnel_options(protocol, credentials)
    inbound, outbound = tunnel_options("http" if protocol == "https" else "socks", credentials)
    _, certificate, key = credentials
    return (inbound | {"certificate": certificate.read_text(), "private-key": key.read_text()},
            outbound | {"tls": True, "sni": "anytls.test", "skip-cert-verify": True})


def configuration(protocol, credentials):
    proxy, ready, port = available_ports(3, udp=True)
    if protocol == "direct":
        return proxy, {"mixed-port": proxy, "rules": ["MATCH,DIRECT"]}, None, None
    inbound, outbound = options(protocol, credentials)
    listener = inbound | {"name": "peer", "listen": LOOPBACK, "port": port}
    server = {"mixed-port": ready, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
    node = outbound | {"name": "Node", "server": LOOPBACK, "port": port}
    return proxy, {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,Node"]}, ready, server


def snapshot(process, binary):
    usage = memory(process.pid)
    with Path(f"/proc/{process.pid}/smaps").open(errors="replace") as f:
        usage["executable"] = executable_pages(f, binary)
    usage["cpu_ms"] = round(sum(cpu_seconds(process.pid)) * 1000, 3)
    return usage


def echoes(proxy, target):
    timing = {}
    first = time.monotonic_ns()
    with tcp_client(proxy, target, source_address=(LOOPBACK, 0), connect_timing=timing) as (client, stream):
        connected = time.monotonic_ns()
        client.sendall(b"E" + b"a" * 80)
        if stream.read(80) != b"a" * 80:
            raise ValueError("first TCP echo mismatch")
        received = time.monotonic_ns()
        client.sendall(b"b" * 80)
        if stream.read(80) != b"b" * 80:
            raise ValueError("second TCP echo mismatch")
        done = time.monotonic_ns()
    return first, connected, received, done, timing


def sample(root, binary, proxy, config, target, pause):
    with listening(root, binary, proxy, json.dumps(config)) as (process, start, bound):
        result = {"ready_ms": (bound - start) / 1e6}
        if pause:
            time.sleep(pause / 1000)
            result["idle"] = snapshot(process, binary)
        first, connected, received, done, timing = echoes(proxy, target)
        result.update({
            "before_connect_ms": (first - bound) / 1e6,
            "setup_ms": (connected - first) / 1e6,
            "first_echo_ms": (received - first) / 1e6,
            "launch_to_echo_ms": (received - start) / 1e6,
            "second_echo_ms": (done - received) / 1e6,
            "connect": timing,
            "after": snapshot(process, binary),
        })
        return result


def run(args):
    rows = []
    with tempfile.TemporaryDirectory() as temporary, origin(TcpServer, TcpOrigin) as tcp:
        root = Path(temporary)
        reference = install_reference(args.reference_archive, root)
        credentials = server_credentials(root)
        programs = {"mihomo": reference, "meow": args.meow.resolve(strict=True),
                    "baseline": args.baseline.resolve(strict=True), "candidate": args.candidate.resolve(strict=True)}
        report = {"machine": platform.machine(), "binaries": {k: describe(v) for k, v in programs.items()},
                  "protocols": args.protocol, "pause_ms": args.pause_ms, "rounds": args.rounds, "runs": rows}
        for protocol in args.protocol:
            proxy, config, ready, server = configuration(protocol, credentials)
            service = running_process(reference, json.dumps(server), ready) if server else nullcontext()
            with service:
                order = list(programs.items())
                for number in range(1, args.rounds + 1):
                    for pause in args.pause_ms:
                        for program, binary in order:
                            row = {"round": number, "program": program, "protocol": protocol, "pause_ms": pause}
                            try:
                                row.update(sample(root, binary, proxy, config, tcp.server_address[1], pause))
                            except (OSError, ValueError, EOFError, RuntimeError) as error:
                                row["error"] = type(error).__name__
                                if str(error):
                                    print(protocol, number, program, pause, type(error).__name__,
                                          str(error).splitlines()[0][:120], file=sys.stderr, flush=True)
                            rows.append(row)
                    order = order[1:] + order[:1]
                print(protocol, sum(r["protocol"] == protocol and "error" not in r for r in rows),
                      "/", args.rounds * len(programs) * len(args.pause_ms), file=sys.stderr, flush=True)
    return report


STAGES = ("ready_ms", "before_connect_ms", "setup_ms", "first_echo_ms", "launch_to_echo_ms", "second_echo_ms")


def valid_time(value):
    return type(value) in (float, int) and math.isfinite(value) and value >= 0


def validate_row(row, pause):
    present = {name for name in STAGES if name in row}
    if "error" in row:
        if not row["error"] or present:
            raise ValueError("ambiguous error row")
        return
    if len(present) != len(STAGES) or not all(valid_time(row[k]) for k in STAGES):
        raise ValueError("invalid time")
    total = row["ready_ms"] + row["before_connect_ms"] + row["first_echo_ms"]
    if (not math.isclose(total, row["launch_to_echo_ms"], abs_tol=1e-6)
            or row["setup_ms"] > row["first_echo_ms"] or row["before_connect_ms"] < pause):
        raise ValueError("inconsistent times")
    timing = row["connect"]
    if (not all(valid_time(timing[name]) for name in
                ("tcp_connect_ms", "socks_method_ms", "socks_request_ms", "proxy_setup_ms"))
            or timing["tcp_connect_ms"] + timing["proxy_setup_ms"] > row["setup_ms"] + 1e-6
            or timing["socks_method_ms"] + timing["socks_request_ms"] > timing["proxy_setup_ms"] + 1e-6):
        raise ValueError("inconsistent SOCKS connection timings")
    if ("idle" in row) != bool(pause):
        raise ValueError("unexpected idle phase")
    for phase in (("idle", "after") if pause else ("after",)):
        point = row[phase]
        if not all(valid_time(point[k]) for k in ("cpu_ms", "rss_mib", "anonymous_mib", "peak_rss_mib")):
            raise ValueError("invalid resource reading")
        if not 0 < point["anonymous_mib"] <= point["rss_mib"] or point["executable"]["code_kib"]["Rss"] <= 0:
            raise ValueError("invalid memory reading")
    if pause and row["after"]["cpu_ms"] < row["idle"]["cpu_ms"]:
        raise ValueError("CPU time went backwards")


def group_runs(report):
    protocols, pauses, rounds = (report[k] for k in ("protocols", "pause_ms", "rounds"))
    if (not protocols or not pauses or type(rounds) is not int or rounds <= 0
            or set(report["binaries"]) != set(PROGRAMS)
            or len(set(protocols)) != len(protocols) or len(set(pauses)) != len(pauses)
            or any(k not in PROTOCOLS for k in protocols)
            or any(type(ms) is not int or ms < 0 for ms in pauses)):
        raise ValueError("invalid measurement plan")
    for binary in report["binaries"].values():
        if not re.fullmatch("[0-9a-f]{64}", binary["sha256"]):
            raise ValueError("invalid binary hash")
    results = {(p, ms): {name: {} for name in PROGRAMS} for p in protocols for ms in pauses}
    for row in report["runs"]:
        key = row["protocol"], row["pause_ms"]
        name, number = row["program"], row["round"]
        if (key not in results or type(key[1]) is not int or name not in PROGRAMS
                or type(number) is not int or not 1 <= number <= rounds):
            raise ValueError("unexpected measurement")
        records = results[key][name]
        if number in records:
            raise ValueError("duplicate measurement")
        validate_row(row, key[1])
        records[number] = row
    if any(len(records) != rounds for group in results.values() for records in group.values()):
        raise ValueError("incomplete measurement plan")
    return results


def summarize(report):
    """只在相同轮次、协议与等待时间下配对，错误计入完成率。"""
    result = []
    keys = ("ready_ms", "setup_ms", "first_echo_ms", "second_echo_ms", "launch_to_echo_ms")
    result.append("protocol pause_ms program ok/total ready_ms setup_ms first_echo_ms second_echo_ms launch_to_echo_ms idle_cpu_ms idle_rss_mib")
    for (protocol, pause), group in group_runs(report).items():
        by_program = {}
        for name, records in group.items():
            ok = {i: r for i, r in records.items() if "error" not in r}
            by_program[name] = ok
            prefix = f"{protocol} {pause} {name} {len(ok)}/{len(records)}"
            if not ok:
                result.append(prefix)
                continue
            values = [median(r[k] for r in ok.values()) for k in keys]
            if pause:
                values.extend(median(r["idle"][k] for r in ok.values()) for k in ("cpu_ms", "rss_mib"))
            result.append(prefix + " " + " ".join(f"{x:.2f}" for x in values))
        candidate, baseline = by_program["candidate"], by_program["baseline"]
        pairs = sorted(candidate.keys() & baseline.keys())
        delta = [median(candidate[i][k] - baseline[i][k] for i in pairs) for k in keys] if pairs else []
        if pairs and pause:
            delta.extend(median(candidate[i]["idle"][k] - baseline[i]["idle"][k] for i in pairs)
                         for k in ("cpu_ms", "rss_mib"))
        prefix = f"{protocol} {pause} candidate-baseline {len(pairs)}/{report['rounds']}"
        result.append(" ".join([prefix, *(f"{x:+.2f}" for x in delta)]))
    return "\n".join(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meow", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--protocol", nargs="+", choices=PROTOCOLS, default=PROTOCOLS)
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--pause-ms", type=int, nargs="+", default=[0, 250])
    parser.add_argument("--summarize", type=Path)
    args = parser.parse_args()
    if args.summarize:
        try:
            print(summarize(json.loads(args.summarize.read_text())))
        except (OSError, ValueError, KeyError, TypeError) as error:
            parser.error(f"invalid report: {error}")
        return
    if not (args.meow and args.baseline and args.candidate):
        parser.error("--meow, --baseline and --candidate are required for measurement")
    if (args.rounds <= 0 or min(args.pause_ms) < 0 or len(set(args.protocol)) != len(args.protocol)
            or len(set(args.pause_ms)) != len(args.pause_ms)):
        parser.error("expected positive rounds, distinct protocols and distinct non-negative delays")
    report = run(args)
    group_runs(report)
    print(json.dumps(report, allow_nan=False, indent=2))


if __name__ == "__main__":
    main()
