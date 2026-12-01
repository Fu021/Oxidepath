import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import select
import socket
import socketserver
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

from reload_cases import available_ports
from run import LOOPBACK, ROOT, TIMEOUT, install_reference, running_process, socks_address, socks_request


CONFIG = """\
mixed-port: {port}
allow-lan: false
log-level: silent
mode: rule
rules: ['MATCH,DIRECT']
"""
BLOCK = b"\x5a" * (256 * 1024)
UDP_HEADER = b"\0\0\0"
SAMPLE_INTERVAL = 0.1
UDP_DRAIN_SECONDS = 0.25
TCP_LATENCY_REQUESTS = 200


class TcpOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            command = self.request.recv(1)
            if command == b"D":
                while True:
                    self.request.sendall(BLOCK)
            elif command == b"E":
                while payload := self.request.recv(len(BLOCK)):
                    self.request.sendall(payload)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass


class UdpOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        payload, datagrams = self.request
        datagrams.sendto(payload, self.client_address)


class UdpEchoServer(socketserver.UDPServer):
    max_packet_size = 65_507


@contextmanager
def origin(server_type, handler):
    with server_type((LOOPBACK, 0), handler) as server:
        if isinstance(server, socketserver.ThreadingTCPServer):
            server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def tcp_client(proxy, target):
    with socket.create_connection((LOOPBACK, proxy or target), timeout=TIMEOUT) as client:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with client.makefile("rb") as stream:
            if proxy is not None:
                reply = socks_request(client, stream, 1, LOOPBACK, target)
                if reply.get("header") != "05000001":
                    raise OSError(f"SOCKS5 CONNECT failed: {reply}")
            yield client, stream


def tcp_download(proxy, target, seconds, streams):
    def download(deadline):
        count = 0
        try:
            with tcp_client(proxy, target) as (client, _):
                client.sendall(b"D")
                buffer = bytearray(len(BLOCK))
                while time.monotonic() < deadline:
                    size = client.recv_into(buffer)
                    if not size or buffer[0] != BLOCK[0] or buffer[size - 1] != BLOCK[0]:
                        return count, True
                    count += size
        except OSError:
            return count, True
        return count, False

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=streams) as pool:
        workers = [pool.submit(download, start + seconds) for _ in range(streams)]
        results = [worker.result() for worker in workers]
    duration = time.monotonic() - start
    received = sum(count for count, _ in results)
    return {
        "seconds": duration, "received_bytes": received,
        "goodput_mbps": received * 8 / duration / 1e6,
        "failed_streams": sum(failed for _, failed in results),
        "streams": streams,
    }


def percentiles(samples):
    samples.sort()
    return {
        f"p{percentile}": samples[math.ceil(len(samples) * percentile / 100) - 1]
        if samples else None
        for percentile in (50, 95, 99)
    }


def tcp_latency(proxy, target, requests):
    samples = []
    try:
        with tcp_client(proxy, target) as (client, stream):
            client.sendall(b"E")
            for _ in range(requests):
                start = time.monotonic()
                client.sendall(b"latency")
                if stream.read(7) != b"latency":
                    break
                samples.append((time.monotonic() - start) * 1e3)
    except OSError:
        pass
    return {"completed": len(samples), "requested": requests, "rtt_ms": percentiles(samples)}


@contextmanager
def udp_client(proxy, target):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.connect((LOOPBACK, target if proxy is None else proxy))
        client.setblocking(False)
        if proxy is None:
            yield client, b""
            return

        with socket.create_connection((LOOPBACK, proxy), timeout=TIMEOUT) as control:
            with control.makefile("rb") as stream:
                reply = socks_request(control, stream, 3, *client.getsockname())
            if (
                reply.get("header") != "05000001"
                or reply.get("bound-ip") not in {"00000000", "7f000001"}
                or not reply["bound-port-matches-listener"]
            ):
                raise OSError(f"SOCKS5 UDP ASSOCIATE failed: {reply}")
            yield client, UDP_HEADER + socks_address(LOOPBACK, target)


def udp_echo(client, header, seconds, rate, payload_size):
    padding = b"\xa5" * (payload_size - 8)
    scheduled = max(1, round(seconds * rate))
    attempts = sent = send_errors = timely = invalid_replies = 0
    pending = {}
    samples = []
    first_sequence = time.monotonic_ns()
    start = time.monotonic()
    deadline = start + seconds
    drain = deadline + UDP_DRAIN_SECONDS
    sequence = 0
    while (now := time.monotonic()) < drain:
        if now < deadline:
            due = min(scheduled, int((now - start) * rate) + 1)
            sequence = max(sequence, due - 16)
            while sequence < due and (timestamp := time.monotonic()) < deadline:
                attempts += 1
                packet_id = first_sequence + sequence
                try:
                    client.send(header + struct.pack("!Q", packet_id) + padding)
                except OSError:
                    send_errors += 1
                else:
                    pending[packet_id] = timestamp
                    sent += 1
                sequence += 1
        next_event = start + sequence / rate if sequence < scheduled and now < deadline else drain
        if not select.select([client], [], [], max(0, next_event - time.monotonic()))[0]:
            continue
        for _ in range(64):
            try:
                payload = client.recv(65535)
            except BlockingIOError:
                break
            received = time.monotonic()
            if received >= drain:
                break
            if len(payload) != len(header) + payload_size or not payload.startswith(header):
                invalid_replies += 1
                continue
            if payload[len(header) + 8:] != padding:
                invalid_replies += 1
                continue
            reply_sequence, = struct.unpack_from("!Q", payload, len(header))
            if reply_sequence < first_sequence:
                continue
            timestamp = pending.pop(reply_sequence, None)
            if timestamp is None:
                invalid_replies += 1
                continue
            timely += received < deadline
            samples.append((received - timestamp) * 1e3)
    return {
        "seconds": seconds, "received_bytes": timely * payload_size,
        "offered_mbps": sent * payload_size * 8 / seconds / 1e6,
        "goodput_mbps": timely * payload_size * 8 / seconds / 1e6,
        "scheduled": scheduled, "missed_schedule": scheduled - attempts,
        "sent": sent, "timely": timely, "late": len(samples) - timely, "lost": len(pending),
        "loss_pct": 100 * len(pending) / sent if sent else None,
        "send_errors": send_errors, "invalid_replies": invalid_replies,
        "rtt_ms": percentiles(samples),
    }


def cpu_seconds(pid):
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")


def memory_kib(pid):
    values = {}
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in {"Rss", "Pss"}:
            values[name.lower() + "_kib"] = int(value.split()[0])
    return values


def measure(process, work):
    if process is None:
        return work()

    samples = [memory_kib(process.pid)]
    stop = threading.Event()

    def sample():
        while not stop.wait(SAMPLE_INTERVAL):
            samples.append(memory_kib(process.pid))

    with ThreadPoolExecutor(max_workers=1) as pool:
        sampler = pool.submit(sample)
        before = cpu_seconds(process.pid)
        start = time.monotonic()
        try:
            result = work()
            elapsed = time.monotonic() - start
            cpu = cpu_seconds(process.pid) - before
        finally:
            stop.set()
        sampler.result()
    samples.append(memory_kib(process.pid))
    return result | {
        "cpu_seconds": cpu, "process_sample_seconds": elapsed, "cpu_cores": cpu / elapsed,
        "cpu_seconds_per_gib": cpu * 2**30 / result["received_bytes"] if result.get("received_bytes") else None,
        "memory_samples": len(samples),
        "memory_kib": {
            name: {"median": statistics.median(sample[name] for sample in samples),
                   "peak": max(sample[name] for sample in samples)}
            for name in samples[0]
        },
    }


def trial(binary, target, args, udp_rate=None):
    proxy = available_ports(1)[0] if binary else None
    service = running_process(binary, CONFIG.format(port=proxy), proxy) if binary else nullcontext((None, None))
    with service as (_, process):
        result = {}
        if process:
            def idle():
                time.sleep(args.warmup)
                return {}

            result["idle"] = measure(process, idle)

        if udp_rate is None:
            warmup = tcp_download(proxy, target, args.warmup, args.tcp_streams)
            if not warmup["received_bytes"] or warmup["failed_streams"]:
                raise RuntimeError(f"TCP warm-up failed: {warmup}")
            result["load"] = measure(process, lambda: tcp_download(proxy, target, args.seconds, args.tcp_streams))
            result["latency"] = tcp_latency(proxy, target, TCP_LATENCY_REQUESTS)
        else:
            with udp_client(proxy, target) as (client, header):
                warmup = udp_echo(client, header, args.warmup, udp_rate, args.udp_payload)
                if not warmup["received_bytes"]:
                    raise RuntimeError(f"UDP warm-up received no payload: {warmup}")
                result["load"] = measure(process, lambda: udp_echo(
                    client, header, args.seconds, udp_rate, args.udp_payload,
                ))
        return result


def binary_info(path):
    with path.open("rb") as source:
        sha256 = hashlib.file_digest(source, "sha256").hexdigest()
    version = subprocess.check_output([path, "-v"], text=True, timeout=TIMEOUT).strip()
    return {"version": version, "sha256": sha256}


def summarize(runs):
    summary = {}
    for run in runs:
        key = f'{run["scenario"]}/{run["binary"]}'
        load = run["load"]
        metrics = {"goodput_mbps": load["goodput_mbps"]}
        if run["workload"] == "udp":
            for name in ("offered_mbps", "loss_pct", "missed_schedule", "send_errors", "invalid_replies", "late"):
                metrics[name] = load[name]
            latency = load["rtt_ms"]
        else:
            metrics["failed_streams"] = load["failed_streams"]
            metrics["incomplete_latency_requests"] = run["latency"]["requested"] - run["latency"]["completed"]
            latency = run["latency"]["rtt_ms"]
        metrics.update({f"rtt_{name}_ms": value for name, value in latency.items()})
        if run["binary"] != "direct":
            metrics |= {
                "cpu_cores": load["cpu_cores"],
                "cpu_seconds_per_gib": load["cpu_seconds_per_gib"],
            }
            for memory in ("rss", "pss"):
                key_kib = f"{memory}_kib"
                metrics[f"idle_{key_kib}"] = run["idle"]["memory_kib"][key_kib]["median"]
                metrics[f"load_{key_kib}"] = load["memory_kib"][key_kib]["median"]
                metrics[f"load_{memory}_peak_kib"] = load["memory_kib"][key_kib]["peak"]
        for name, value in metrics.items():
            if value is not None:
                summary.setdefault(key, {}).setdefault(name, []).append(value)
    return {
        key: {name: {"median": statistics.median(values), "min": min(values), "max": max(values)}
              for name, values in metrics.items()}
        for key, metrics in summary.items()
    }


def main():
    parser = argparse.ArgumentParser(description="Compare loopback proxy performance against the locked reference.")
    parser.add_argument("--candidate", type=Path, default=Path("target/release/oxidepath"))
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--seconds", type=float, default=4)
    parser.add_argument("--warmup", type=float, default=1)
    parser.add_argument("--tcp-streams", type=int, default=4)
    parser.add_argument("--udp-rate", type=int, action="append", metavar="PACKETS/S",
                        help="target request rate (repeatable, default: 10000)")
    parser.add_argument("--udp-payload", type=int, default=1200,
                        help="application payload bytes per request, excluding SOCKS5 headers")
    args = parser.parse_args()
    args.udp_rate = list(dict.fromkeys(args.udp_rate or [10_000]))
    if platform.system() != "Linux":
        parser.error("process measurements require Linux /proc")
    if not args.candidate.is_file():
        parser.error("build the candidate with cargo build --release --locked")
    for name in ("seconds", "warmup"):
        if not math.isfinite(getattr(args, name)) or getattr(args, name) <= 0:
            parser.error(f"--{name} must be finite and positive")
    if min(args.rounds, args.tcp_streams, *args.udp_rate) < 1 or not 8 <= args.udp_payload <= 65_497:
        parser.error("use positive counts and a UDP payload between 8 and 65497 bytes")
    with tempfile.TemporaryDirectory(prefix="oxidepath-bench-") as temporary:
        candidate = args.candidate.resolve()
        reference = install_reference(args.reference_archive, Path(temporary))
        binaries = {"direct": None, "mihomo": reference, "oxidepath": candidate}
        reference_lock = json.loads((ROOT / "reference.json").read_text(encoding="utf-8"))
        machine = f"linux-{platform.machine().lower()}"
        cpu_info = Path("/proc/cpuinfo").read_text().split("\n\n", 1)[0].splitlines()
        cpu_fields = (line.partition(":")[::2] for line in cpu_info)
        report = {
            "schema_version": 1,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "environment": {
                "architecture": platform.machine(), "kernel": platform.release(),
                "cpu_affinity": sorted(os.sched_getaffinity(0)), "python": platform.python_version(),
                "cpu": {key.strip(): value.strip() for key, value in cpu_fields
                        if key.strip() in {"model name", "CPU implementer", "CPU part"}},
                "initial_load_average": os.getloadavg(),
                "runtime_workers": {name: os.environ.get(name) for name in ("GOMAXPROCS", "TOKIO_WORKER_THREADS")},
            },
            "parameters": {
                "rounds": args.rounds, "seconds": args.seconds, "warmup": args.warmup,
                "tcp_streams": args.tcp_streams, "udp_rates": args.udp_rate, "udp_payload": args.udp_payload,
                "tcp_latency_requests": TCP_LATENCY_REQUESTS,
                "memory_sample_seconds": SAMPLE_INTERVAL, "udp_drain_seconds": UDP_DRAIN_SECONDS,
            },
            "proxy_config": CONFIG,
            "reference": {
                "version": reference_lock["version"], "commit": reference_lock["commit"],
                "archive": reference_lock["assets"][machine],
            },
            "binaries": {name: binary_info(path) for name, path in binaries.items() if path},
            "runs": [],
        }
        scenarios = [("tcp", None, socketserver.ThreadingTCPServer, TcpOrigin)]
        scenarios.extend(("udp", rate, UdpEchoServer, UdpOrigin) for rate in args.udp_rate)
        for workload, udp_rate, server_type, handler in scenarios:
            scenario = "tcp" if udp_rate is None else f"udp-{udp_rate}"
            with origin(server_type, handler) as target:
                for index in range(args.rounds):
                    order = ("direct", "mihomo", "oxidepath") if index % 2 == 0 else ("direct", "oxidepath", "mihomo")
                    for name in order:
                        result = trial(binaries[name], target, args, udp_rate)
                        print(f"{scenario} {index + 1}/{args.rounds} {name}: "
                              f'{result["load"]["goodput_mbps"]:.1f} Mbit/s', file=sys.stderr, flush=True)
                        report["runs"].append({
                            "round": index + 1, "scenario": scenario,
                            "workload": workload, "binary": name,
                        } | result)
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        report["summary"] = summarize(report["runs"])
        print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
