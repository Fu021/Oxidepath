"""把进程启动、UDP 首次发往上游、首包往返和同一关联的第二包分开测量。

只用回环地址。中转套接字将数据报原样送到固定版服务端，记录首包到达时间，
不解析隧道内容。每次观测都启动新客户端，检查两包的目标地址与回显字节。
"""

import argparse
from contextlib import nullcontext
import json
import math
from pathlib import Path
import platform
import select
from statistics import median
from tempfile import TemporaryDirectory
import time

from bench import LOOPBACK, available_ports, install_reference, running_process, udp_client
from bench_anytls_startup import listening
from bench_memory import describe, memory, server_credentials, tunnel_options
from udp_cases import udp_socket


DEFAULT_PROTOCOLS = ("direct", "ss", "hysteria2", "tuic")
PROTOCOLS = DEFAULT_PROTOCOLS + ("ss-none", "ss-stream", "ss2022-aes-128")
PROGRAMS = ("mihomo", "meow", "baseline", "candidate")
STAGES = ("ready_ms", "before_send_ms", "first_send_ms", "first_echo_ms", "launch_to_echo_ms", "second_echo_ms")


class Relay:
    """保留关联两端的地址，两次回显之间的控制报文也按原路径转发。"""

    def __init__(self, sock, upstream):
        self.socket = sock
        self.upstream = upstream
        self.peer = None

    def forward(self, data, source):
        if source == self.upstream:
            if self.peer is None:
                raise ValueError("unexpected server packet before first datagram")
            self.socket.sendto(data, self.peer)
            return False
        self.peer = source
        self.socket.sendto(data, self.upstream)
        return True


def exchange(client, header, origin, relay, payload, timeout=3):
    """无隧道的 DIRECT 对照组以到达回显端的时间为首次发包时间。"""
    sockets = [origin, client] if relay is None else [origin, client, relay.socket]
    first = echoed = None
    started = time.monotonic_ns()
    client.send(header + payload)
    deadline = started + timeout * 1e9
    while (remaining := deadline - time.monotonic_ns()) > 0:
        ready, _, _ = select.select(sockets, [], [], remaining / 1e9)
        for sock in ready:
            data, source = sock.recvfrom(65535)
            now = time.monotonic_ns()
            if sock is client:
                if first is None or echoed is None or data != header + payload:
                    raise ValueError("incorrect UDP echo or address")
                return started, first, now
            if sock is origin:
                if data != payload or echoed is not None:
                    raise ValueError("unexpected data at UDP origin")
                if relay is None:
                    first = now
                echoed = now
                origin.sendto(data, source)
            elif relay.forward(data, source) and first is None:
                first = now
    stage = "client send" if first is None else "origin" if echoed is None else "reply"
    raise TimeoutError(f"UDP timeout waiting for {stage}")


def measure(root, reference, binary, credentials, protocol, pause):
    with udp_socket() as origin, udp_socket() as bridge:
        proxy, ready, port = available_ports(3, udp=True)
        if protocol == "direct":
            service = nullcontext()
            relay = None
            config = {"mixed-port": proxy, "rules": ["MATCH,DIRECT"]}
        else:
            inbound, outbound = tunnel_options(protocol, credentials)
            relay = Relay(bridge, (LOOPBACK, port))
            listener = inbound | {"name": "upstream", "listen": LOOPBACK, "port": port, "udp": True}
            server = {"mixed-port": ready, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
            service = running_process(reference, json.dumps(server), ready)
            node = outbound | {"name": "Node", "server": LOOPBACK, "port": bridge.getsockname()[1], "udp": True}
            config = {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,Node"]}
        with service, listening(root, binary, proxy, json.dumps(config)) as (process, started, bound):
            if pause:
                time.sleep(pause / 1000)
            with udp_client(proxy, origin.getsockname()[1]) as (client, header):
                sent, first, done = exchange(client, header, origin, relay, b"a" * 80)
                try:
                    again, _, end = exchange(client, header, origin, relay, b"b" * 80)
                except TimeoutError as error:
                    raise TimeoutError(f"second datagram: {error}") from error
            return {
                "ready_ms": (bound - started) / 1e6,
                "before_send_ms": (sent - bound) / 1e6,
                "first_send_ms": (first - sent) / 1e6,
                "first_echo_ms": (done - sent) / 1e6,
                "launch_to_echo_ms": (done - started) / 1e6,
                "second_echo_ms": (end - again) / 1e6,
                "after": memory(process.pid),
            }


def summarize(report):
    """失败参与计数，耗时只比较同一轮里两个程序都完成收发的样本。"""
    rounds = report["rounds"]
    groups = {(p, ms): {name: {} for name in PROGRAMS} for p in report["protocols"] for ms in report["pause_ms"]}
    if (not groups or type(rounds) is not int or rounds < 1 or set(report["binaries"]) != set(PROGRAMS)
            or len(groups) != len(report["protocols"]) * len(report["pause_ms"])
            or any(p not in PROTOCOLS or type(ms) is not int or ms < 0 for p, ms in groups)):
        raise ValueError("invalid measurement plan")
    for row in report["runs"]:
        key = row["protocol"], row["pause_ms"]
        name, number = row["program"], row["round"]
        if (key not in groups or type(key[1]) is not int or name not in PROGRAMS
                or type(number) is not int or not 1 <= number <= rounds):
            raise ValueError(f"unexpected measurement {key} {name} {number}")
        samples = groups[key][name]
        if number in samples:
            raise ValueError(f"duplicate measurement {key} {name} {number}")
        if "error" not in row:
            total = row["ready_ms"] + row["before_send_ms"] + row["first_echo_ms"]
            if (not all(type(row[k]) in (int, float) and math.isfinite(row[k]) and row[k] >= 0 for k in STAGES)
                    or row["before_send_ms"] < key[1]
                    or row["first_send_ms"] > row["first_echo_ms"]
                    or not math.isclose(total, row["launch_to_echo_ms"], abs_tol=1e-6)):
                raise ValueError(f"inconsistent timings {key} {name} {number}")
        samples[number] = row

    lines = [" / ".join(STAGES)]
    for (protocol, pause), programs in groups.items():
        success = {}
        for name, samples in programs.items():
            if len(samples) != rounds:
                raise ValueError(f"missing measurement {protocol} {pause} {name}")
            valid = {i: row for i, row in samples.items() if "error" not in row}
            success[name] = valid
            values = " / ".join(f"{median(r[k] for r in valid.values()):.2f}" for k in STAGES) if valid else "—"
            lines.append(f"{protocol} {pause}ms {name} ok={len(valid)}/{rounds} {values}")
        current, previous = success["candidate"], success["baseline"]
        paired = current.keys() & previous.keys()
        values = " / ".join(
            f"{median(current[i][k] - previous[i][k] for i in paired):+.2f}" for k in STAGES
        ) if paired else "—"
        lines.append(f"{protocol} {pause}ms candidate-baseline paired={len(paired)}/{rounds} {values}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summarize", type=Path, metavar="FILE", help="Print medians and paired differences.")
    parser.add_argument("--meow", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--pause-ms", type=int, nargs="+", default=[0, 250])
    parser.add_argument("--protocol", choices=PROTOCOLS, nargs="+", default=DEFAULT_PROTOCOLS)
    args = parser.parse_args()
    if args.summarize:
        try:
            print(summarize(json.loads(args.summarize.read_text())))
        except (OSError, ValueError, KeyError, TypeError) as error:
            parser.error(f"invalid report: {error}")
        return
    if not (args.meow and args.baseline and args.candidate):
        parser.error("--meow, --baseline and --candidate are required for measurement")
    if args.rounds < 1 or min(args.pause_ms) < 0:
        parser.error("expected positive rounds and non-negative delays")
    if len(set(args.protocol)) != len(args.protocol) or len(set(args.pause_ms)) != len(args.pause_ms):
        parser.error("duplicate protocol or delay")
    with TemporaryDirectory() as directory:
        root = Path(directory)
        reference = install_reference(args.reference_archive, root)
        credentials = server_credentials(root)
        programs = {
            "mihomo": reference, "meow": args.meow.resolve(strict=True),
            "baseline": args.baseline.resolve(strict=True), "candidate": args.candidate.resolve(strict=True),
        }
        rows = []
        report = {
            "machine": platform.machine(), "binaries": {k: describe(v) for k, v in programs.items()},
            "protocols": args.protocol, "pause_ms": args.pause_ms,
            "rounds": args.rounds, "runs": rows,
        }
        order = list(programs.items())
        for number in range(1, args.rounds + 1):
            for protocol in args.protocol:
                for pause in args.pause_ms:
                    for program, path in order:
                        row = {"round": number, "protocol": protocol, "pause_ms": pause, "program": program}
                        try:
                            row.update(measure(root, reference, path, credentials, protocol, pause))
                        except (OSError, ValueError, EOFError, RuntimeError) as error:
                            message = str(error).partition("\n")[0]
                            row["error"] = f"{type(error).__name__}: {message[:160]}"
                        rows.append(row)
            order = order[1:] + order[:1]
    summarize(report)
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
