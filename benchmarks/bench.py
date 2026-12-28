import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from datetime import datetime, timezone
from functools import partial
import gzip
import hashlib
from http.client import HTTPConnection
from itertools import permutations
import json
import math
import multiprocessing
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

COMPAT_DIR = Path(__file__).resolve().parents[1] / "compat"
sys.path.insert(0, str(COMPAT_DIR))

import bench_classic
import bench_hysteria2
import bench_vless
from bench_udp import add_udp_routes, drop_delta, udp_hop_counts, udp_route, udp_socket_drops, udp_socket_limits
from bench_dns import CACHE_TTL, QUERY_TIMEOUT, DnsOrigin, DnsServer, burst_load, dns_load
from dns_cases import dns_config
from reload_cases import available_ports
from run import LOOPBACK, TIMEOUT, http_connect, install_reference, running_process, socks_address, socks_request
from bench_anytls import NAME, PADDING, REUSE_RATE, SESSION_OPTIONS, anytls_server, client_config, upstream_sockets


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
ECHO_CONNECT_PHASES = ("tcp_connect_ms", "proxy_setup_ms", "socks_method_ms", "socks_request_ms")
TCP_LATENCY_REQUESTS = 200
SNAPSHOT_INTERVAL = 0.1
TCP_TRANSFERS = {
    "tcp-64m": (64 * 1024 * 1024, 1),
    "tcp-1m": (1024 * 1024, 10),
    "tcp-4k": (4096, 10_000),
}
TCP_UPLOADS = ("anytls-upload", "classic-upload")
TCP_DOWNLOADS = (
    "tcp", "anytls-tcp", "hysteria2-tcp", "vision-tcp", "vision-tls13",
    "reality-tcp", "reality-tls13", "classic-tcp",
)
TCP_STREAM_WORKLOADS = (*TCP_DOWNLOADS, *TCP_UPLOADS)
UDP_WORKLOADS = ("udp", "anytls-udp", "hysteria2-udp", "classic-udp")
DNS_SETTINGS = {
    "dns": "  enhanced-mode: normal\n",
    "dns-burst": "  enhanced-mode: normal\n",
    "dns-cached": "  enhanced-mode: normal\n",
    "dns-fake-ip": "  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n  fake-ip-filter: []\n",
}
RULE_WORKLOADS = {"rules-domain": "domain", "rules-cidr": "ipcidr"}
RULE_TARGET = "benchmark-target.invalid"


class TcpOrigin(socketserver.BaseRequestHandler):
    timeout = TIMEOUT

    def handle(self):
        self.request.settimeout(self.timeout)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            command = self.request.recv(1)
            if command == b"D":
                while True:
                    self.request.sendall(BLOCK)
            elif command == b"U":
                buffer = memoryview(bytearray(len(BLOCK)))
                while True:
                    received = 0
                    while received < len(buffer):
                        count = self.request.recv_into(buffer[received:])
                        if not count:
                            return
                        received += count
                    self.request.sendall(b"A" if buffer == BLOCK else b"X")
            elif command == b"E":
                while payload := self.request.recv(len(BLOCK)):
                    self.request.sendall(payload)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass


class TcpServer(socketserver.ThreadingTCPServer):
    request_queue_size = 128


class IPv6TcpServer(TcpServer):
    address_family = socket.AF_INET6


class TlsTcpOrigin(TcpOrigin):
    def handle(self):
        try:
            self.request.settimeout(self.timeout)
            with self.server.tls.wrap_socket(self.request, server_side=True) as connection:
                self.request = connection
                super().handle()
        except OSError:
            pass


class HeldTcpOrigin(TcpOrigin):
    timeout = None


class UdpOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        payload, datagrams = self.request
        datagrams.sendto(payload, self.client_address)


class UdpEchoServer(socketserver.UDPServer):
    max_packet_size = 65_507


def udp_cpu_sets(available):
    """为发包和回显各留一个 CPU，代理使用当前允许的其余 CPU。"""
    cpus = sorted(available)
    if len(cpus) < 4:
        raise ValueError("--udp-isolate requires at least four available CPUs")
    return {"proxy": cpus[:-2], "origin": [cpus[-2]], "client": [cpus[-1]]}


@contextmanager
def use_cpus(cpus):
    """只约束当前线程。子进程在启动时继承该集合，退出上下文即恢复启动线程。"""
    if cpus is None:
        yield
        return
    previous = os.sched_getaffinity(0)
    try:
        os.sched_setaffinity(0, cpus)
        yield
    finally:
        os.sched_setaffinity(0, previous)


@contextmanager
def origin(server_type, handler, tls=None, *, separate_process=False):
    host = "::1" if server_type.address_family == socket.AF_INET6 else LOOPBACK
    with server_type((host, 0), handler) as server:
        server.tls = tls
        if isinstance(server, socketserver.ThreadingTCPServer):
            server.daemon_threads = True
        if separate_process:
            worker = multiprocessing.get_context("fork").Process(target=server.serve_forever)
            worker.start()
            try:
                yield server
            finally:
                worker.terminate()
                worker.join()
            return
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def tcp_client(proxy, target, source_address=None, tls=None, inbound="socks5", host=LOOPBACK, *, connect_timing=None):
    with ExitStack() as stack:
        if connect_timing is not None:
            socket_start = time.monotonic()
        client = stack.enter_context(socket.create_connection(
            (LOOPBACK, proxy) if proxy is not None else (host, target),
            timeout=TIMEOUT, source_address=source_address,
        ))
        if connect_timing is not None:
            socket_ready = time.monotonic()
            connect_timing["tcp_connect_ms"] = (socket_ready - socket_start) * 1e3
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        stream = stack.enter_context(client.makefile("rb"))
        if proxy is not None:
            if inbound == "http-connect":
                reply = http_connect(client, stream, host, target, "1.1", payload=b"")
                if not reply or reply[0].split()[1:2] != ["200"]:
                    raise OSError(f"HTTP CONNECT failed: {reply}")
            else:
                reply = socks_request(client, stream, 1, host, target, connect_timing=connect_timing)
                if reply.get("header") != "05000001":
                    raise OSError(f"SOCKS5 CONNECT failed: {reply}")
            if connect_timing is not None:
                connect_timing["proxy_setup_ms"] = (time.monotonic() - socket_ready) * 1e3
        if tls:
            stream.close()
            client = stack.enter_context(tls.wrap_socket(client, server_hostname=bench_vless.SERVER_NAME))
            stream = stack.enter_context(client.makefile("rb"))
        yield client, stream


def tcp_streams(proxy, target, seconds, streams, tls=None, upload=False, *, host=LOOPBACK):
    def failure(count, error, deadline):
        return count, error, round((time.monotonic() - deadline) * 1e3, 3)

    def transfer(deadline):
        count = 0
        try:
            with tcp_client(proxy, target, tls=tls, host=host) as (client, stream):
                if upload:
                    client.sendall(b"U")
                    while time.monotonic() < deadline:
                        client.sendall(BLOCK)
                        if stream.read(1) != b"A":
                            return failure(count, "invalid or missing upload acknowledgment", deadline)
                        count += len(BLOCK)
                    return count, None, None
                client.sendall(b"D")
                buffer = bytearray(len(BLOCK))
                while time.monotonic() < deadline:
                    size = client.recv_into(buffer)
                    if not size:
                        return failure(count, "unexpected download EOF", deadline)
                    if buffer[0] != BLOCK[0] or buffer[size - 1] != BLOCK[0]:
                        return failure(count, "invalid download payload", deadline)
                    count += size
        except OSError as error:
            return failure(count, f"{type(error).__name__}: {error}", deadline)
        return count, None, None

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=streams) as pool:
        workers = [pool.submit(transfer, start + seconds) for _ in range(streams)]
        results = [worker.result() for worker in workers]
    duration = time.monotonic() - start
    received = sum(count for count, _, _ in results)
    errors = Counter(error for _, error, _ in results if error)
    return {
        "seconds": duration, "received_bytes": received,
        "goodput_mbps": received * 8 / duration / 1e6,
        "failed_streams": sum(errors.values()), "stream_errors": dict(errors),
        "stream_failure_samples": [
            {"received_bytes": count, "error": error, "ms_from_deadline": when}
            for count, error, when in results if error
        ],
        "streams": streams,
    }


def percentiles(samples):
    samples.sort()
    return {
        f"p{percentile}": samples[math.ceil(len(samples) * percentile / 100) - 1]
        if samples else None
        for percentile in (50, 95, 99)
    }


def tcp_latency(proxy, target, requests, tls=None, *, host=LOOPBACK, record_samples=False):
    samples = []
    connect_ms = None
    connect_timing = {} if record_samples else None
    connect_start = time.monotonic()
    try:
        with tcp_client(proxy, target, tls=tls, host=host, connect_timing=connect_timing) as (client, stream):
            connect_ms = (time.monotonic() - connect_start) * 1e3
            client.sendall(b"E")
            for _ in range(requests):
                start = time.monotonic()
                client.sendall(b"latency")
                if stream.read(7) != b"latency":
                    break
                samples.append((time.monotonic() - start) * 1e3)
    except OSError:
        pass
    result = {"completed": len(samples), "requested": requests}
    if record_samples:
        result.update(connect_ms=connect_ms, samples_ms=samples.copy())
        result.update(connect_timing)
    result["rtt_ms"] = percentiles(samples)
    return result


def anytls_tail_controls(proxy, target, host, upstream_port):
    controls = {}
    before, observed = upstream_sockets(upstream_port)
    for phase in ("cold", "reuse"):
        echo = tcp_latency(proxy, target, TCP_LATENCY_REQUESTS, host=host, record_samples=True)
        after, current = upstream_sockets(upstream_port)
        new = current - observed
        if phase == "cold":
            verified = not before and len(new) == 1 and after == new
            cold_session = after
        else:
            verified = len(before) == 1 and cold_session == before == after and not new
        controls[phase] = echo | {
            "established_before": len(before), "established_after": len(after),
            "retained": len(before & after), "new_observed": len(new),
            "verified": verified and echo["completed"] == echo["requested"],
        }
        if phase == "cold":
            time.sleep(0.05)
            before, observed = upstream_sockets(upstream_port)
    return controls


def tcp_transfers(proxy, target, payload_size, requests, inbound="socks5"):
    chunk = BLOCK[:min(payload_size, len(BLOCK))]
    received = bytearray(len(chunk))

    def send(client):
        for _ in range(payload_size // len(chunk)):
            client.sendall(chunk)

    def receive(stream):
        for _ in range(payload_size // len(chunk)):
            if stream.readinto(received) != len(chunk) or received != chunk:
                raise OSError("incomplete or invalid TCP echo")

    elapsed = 0.0
    timings = {}
    if payload_size == 4096:
        with tcp_client(proxy, target, inbound=inbound) as (client, stream):
            client.sendall(b"E")
            samples = []
            started = time.monotonic()
            for _ in range(requests):
                before = time.monotonic()
                send(client)
                receive(stream)
                samples.append((time.monotonic() - before) * 1e3)
            elapsed = time.monotonic() - started
            timings["rtt_ms"] = percentiles(samples)
    else:
        with ThreadPoolExecutor(max_workers=1) as pool:
            for _ in range(requests):
                with tcp_client(proxy, target, inbound=inbound) as (client, stream):
                    client.sendall(b"E")
                    started = time.monotonic()
                    sender = pool.submit(send, client)
                    receive(stream)
                    sender.result()
                    elapsed += time.monotonic() - started
    total = payload_size * requests
    return {"seconds": elapsed, "received_bytes": total, "completed": requests,
            "goodput_mbps": total * 8 / elapsed / 1e6, **timings}


def tcp_connections(proxy, target, seconds, workers, tls=None, host=LOOPBACK):
    def connect(deadline):
        samples = []
        failures = 0
        while (started := time.monotonic()) < deadline:
            try:
                with tcp_client(proxy, target, tls=tls, host=host) as (client, stream):
                    client.sendall(b"E\x5a")
                    if stream.read(1) != b"\x5a":
                        raise OSError("invalid TCP connect+echo response")
            except OSError:
                failures += 1
            else:
                samples.append((time.monotonic() - started) * 1e3)
        return samples, failures

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(connect, start + seconds) for _ in range(workers)]
        results = [future.result() for future in futures]
    duration = time.monotonic() - start
    samples = [sample for worker_samples, _ in results for sample in worker_samples]
    return {"seconds": duration, "completed": len(samples),
            "failed_connections": sum(failures for _, failures in results),
            "connections_per_second": len(samples) / duration, "rtt_ms": percentiles(samples)}


def tcp_reuse(proxy, target, seconds, *, host=LOOPBACK):
    scheduled = round(seconds * REUSE_RATE)
    start = time.monotonic()
    samples = []
    attempts = failures = 0
    for index in range(scheduled):
        due = start + index / REUSE_RATE
        time.sleep(max(0, due - time.monotonic()))
        if time.monotonic() >= due + 1 / REUSE_RATE:
            continue
        attempts += 1
        try:
            started = time.monotonic()
            with tcp_client(proxy, target, ("127.0.0.2", 0), host=host) as (client, stream):
                client.sendall(b"E\x5a")
                if stream.read(1) != b"\x5a":
                    raise OSError("invalid AnyTLS TCP echo")
                elapsed = time.monotonic() - started
                client.shutdown(socket.SHUT_WR)
                if stream.read(1):
                    raise OSError("extra data after AnyTLS TCP echo")
        except OSError:
            failures += 1
        else:
            samples.append(elapsed * 1e3)
    time.sleep(max(0, start + seconds - time.monotonic()))
    duration = time.monotonic() - start
    return {
        "seconds": duration, "completed": len(samples), "scheduled": scheduled,
        "failed_connections": failures, "missed_schedule": scheduled - attempts,
        "connections_per_second": len(samples) / duration, "rtt_ms": percentiles(samples),
    }


@contextmanager
def held_connections(proxy, target, count):
    ports = set()
    with ExitStack() as clients:
        for index in range(count):
            client, stream = clients.enter_context(tcp_client(proxy, target, ("127.0.0.2", 0)))
            client.sendall(b"E\x5a")
            reply = stream.read(1)
            if reply != b"\x5a":
                raise OSError(f"invalid echo on held connection {index + 1}/{count}: {reply!r}")
            ports.add(str(client.getsockname()[1]))
        if len(ports) != count:
            raise OSError("duplicate port on active connection")
        yield ports


class SnapshotCheck:
    """每次快照都核对端口、计数、链路和连接标识，不要求相同的遍历顺序。"""

    def __init__(self, ports, groups, meow):
        self.ports = ports
        self.chains = ["DIRECT", "Inner", "Outer"] if groups else ["DIRECT"]
        self.providers = [""] * len(self.chains)
        self.meow = meow
        self.identities = None

    def verify(self, data):
        n = len(self.ports)
        records = data["connections"] or []
        if (len(records) != n or data["uploadTotal"] != 2 * n or data["downloadTotal"] != n):
            raise OSError("incorrect number of active connections or total traffic")
        identities = {}
        for row in records:
            meta = row["metadata"]
            providers = row.get("providerChains")
            if (row["chains"] != self.chains or (providers != self.providers and not (self.meow and providers is None))
                    or meta["network"] != "tcp" or meta["type"] != "Socks5" or row["rule"] != "Match"
                    or row["upload"] != 2 or row["download"] != 1 or not row["id"] or not row["start"]):
                raise OSError("invalid active connection")
            identities[str(meta["sourcePort"])] = (row["id"], row["start"])
        if self.identities is None:
            if self.ports != identities.keys() or len({key for key, _ in identities.values()}) != n:
                raise OSError("invalid source port or connection ID")
            self.identities = identities
        elif self.identities != identities:
            raise OSError("active connection identity changed")


def check_disconnected(controller):
    connection = HTTPConnection(LOOPBACK, controller, timeout=TIMEOUT)
    try:
        connection.request("GET", "/connections")
        response = connection.getresponse()
        if response.status != 200 or json.loads(response.read())["connections"]:
            raise OSError("active connections remained after closing clients")
    finally:
        connection.close()


def tcp_snapshots(controller, seconds, snapshot, interval):
    samples = []
    total = 0
    connection = HTTPConnection(LOOPBACK, controller, timeout=TIMEOUT)
    start = time.monotonic()
    deadline = start + seconds
    try:
        while (started := time.monotonic()) < deadline:
            connection.request("GET", "/connections")
            response = connection.getresponse()
            payload = response.read()
            elapsed = time.monotonic() - started
            if response.status != 200:
                raise OSError(f"unexpected HTTP status {response.status}")
            snapshot.verify(json.loads(payload))
            total += len(payload)
            samples.append(elapsed * 1e3)
            if interval:
                time.sleep(max(0, min(started + interval, deadline) - time.monotonic()))
    finally:
        connection.close()
    duration = time.monotonic() - start
    if not samples:
        raise OSError("no active connection snapshot")
    return {"seconds": duration, "completed": len(samples), "active_connections": len(snapshot.ports),
            "snapshots_per_second": len(samples) / duration, "rtt_ms": percentiles(samples),
            "first_rtt_ms": samples[0], "response_bytes": total}


@contextmanager
def udp_client(proxy, target):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.setblocking(False)
        if proxy is None:
            client.connect((LOOPBACK, target))
            yield client, b""
            return

        client.bind((LOOPBACK, 0))
        with socket.create_connection((LOOPBACK, proxy), timeout=TIMEOUT) as control:
            with control.makefile("rb") as stream:
                reply = socks_request(control, stream, 3, *client.getsockname(), include_bound_port=True)
            if (
                reply.get("header") != "05000001"
                or reply.get("bound-ip") not in {"00000000", "7f000001"}
                or not reply.get("bound-port")
            ):
                raise OSError(f"SOCKS5 UDP ASSOCIATE failed: {reply}")
            client.connect((LOOPBACK, reply["bound-port"]))
            yield client, UDP_HEADER + socks_address(LOOPBACK, target)


def udp_echo(client, header, seconds, rate, payload_size):
    padding = b"\xa5" * (payload_size - 8)
    datagram = bytearray(header + b"\0" * 8 + padding)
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
                struct.pack_into("!Q", datagram, len(header), packet_id)
                try:
                    client.send(datagram)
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
                payload = client.recv(len(datagram) + 1)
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
    ticks = os.sysconf("SC_CLK_TCK")
    return int(stat[11]) / ticks, int(stat[12]) / ticks


def memory_kib(pid):
    values = {}
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in {"Rss", "Pss"}:
            values[name.lower() + "_kib"] = int(value.split()[0])
    return values


def measure(process, work, upstream=None):
    if process is None:
        return work()

    samples = [memory_kib(process.pid)]
    stop = threading.Event()

    def sample():
        while not stop.wait(SAMPLE_INTERVAL):
            samples.append(memory_kib(process.pid))

    with ThreadPoolExecutor(max_workers=1) as pool:
        sampler = pool.submit(sample)
        upstream_before = sum(cpu_seconds(upstream.pid)) if upstream else None
        user_before, system_before = cpu_seconds(process.pid)
        start = time.monotonic()
        try:
            result = work()
            elapsed = time.monotonic() - start
            user_after, system_after = cpu_seconds(process.pid)
            if upstream:
                result["server_cpu_cores"] = (sum(cpu_seconds(upstream.pid)) - upstream_before) / elapsed
        finally:
            stop.set()
        sampler.result()
    samples.append(memory_kib(process.pid))
    user = user_after - user_before
    system = system_after - system_before
    cpu = user + system
    active_cpu = bool(result.get("received_bytes") or result.get("completed"))
    return result | {
        "cpu_seconds": cpu, "process_sample_seconds": elapsed, "cpu_cores": cpu / elapsed,
        "cpu_user_seconds": user, "cpu_system_seconds": system,
        "cpu_counter_resolution_seconds": 1 / os.sysconf("SC_CLK_TCK"),
        "cpu_quantized": active_cpu and cpu < 20 / os.sysconf("SC_CLK_TCK"),
        "cpu_seconds_per_gib": cpu * 2**30 / result["received_bytes"]
        if result.get("received_bytes") and cpu >= 20 / os.sysconf("SC_CLK_TCK") else None,
        "cpu_us_per_operation": cpu * 1e6 / result["completed"]
        if result.get("completed") and cpu >= 20 / os.sysconf("SC_CLK_TCK") else None,
        "memory_samples": len(samples),
        "memory_kib": {
            name: {"median": statistics.median(sample[name] for sample in samples),
                   "peak": max(sample[name] for sample in samples)}
            for name in samples[0]
        },
    }


def rule_config(proxy, scenario, count):
    if scenario == "rules-domain":
        payload = [f"rule-{index}.invalid" for index in range(count - 1)] + [RULE_TARGET]
    else:
        payload = [f"10.{index // 256}.{index % 256}.1/32" for index in range(count - 1)] + [f"{LOOPBACK}/32"]
    return json.dumps({
        "mixed-port": proxy, "log-level": "silent", "allow-lan": False,
        "hosts": {RULE_TARGET: LOOPBACK},
        "rule-providers": {"bench": {
            "type": "inline", "behavior": RULE_WORKLOADS[scenario], "payload": payload,
        }},
        "rules": ["RULE-SET,bench,DIRECT", "MATCH,REJECT"],
    })


def trial(binary, server, args, scenario, udp_rate, fixture, *, relay_size=None, meow=False, tls=None,
          echo_target=None, udp_path=None):
    host, target = server.server_address[:2]
    controller = None
    upstream = None
    seconds = args.seconds
    if fixture:
        upstream_port, authority, upstream, fingerprint = fixture
        proxy, = available_ports(1, udp=True)
        if args.suite == "anytls":
            seconds = args.anytls_seconds
        pin = fingerprint if meow else None
        if args.suite == "classic":
            config = bench_classic.client_config(proxy, upstream_port, args.classic_profile)
        elif args.suite in {"vision", "reality"}:
            flow = bench_vless.FLOW if args.suite == "vision" or args.reality_vision else ""
            config = bench_vless.client_config(proxy, upstream_port, public_key=fingerprint, flow=flow)
        else:
            make_config = bench_hysteria2.client_config if args.suite == "hysteria2" else client_config
            config = make_config(proxy, upstream_port, pin)
        if args.debug_client_logs or args.anytls_echo_origin_process:
            settings = json.loads(config)
            if args.debug_client_logs:
                settings["log-level"] = "debug"
            if args.anytls_echo_origin_process:
                settings["ipv6"] = True
            if args.anytls_post_load_direct:
                settings["rules"].insert(0, f"DST-PORT,{echo_target},DIRECT")
            config = json.dumps(settings)
        environment = {"SSL_CERT_FILE": str(authority)} if authority else {}
        if relay_size is not None:
            environment["OXIDEPATH_BENCH_ANYTLS_DOWNLOAD_KIB"] = str(relay_size)
        service = running_process(
            binary, config, proxy, environment=environment,
        )
    elif not binary:
        proxy = None
        service = nullcontext((None, None))
    elif udp_path is not None:
        proxy, = available_ports(1, udp=True)
        route, hops = udp_path
        settings = {"mixed-port": proxy, "log-level": "silent", "allow-lan": False} | route
        if meow:
            settings["max-connections"] = 0
        service = running_process(binary, json.dumps(settings), proxy)
    elif scenario in DNS_SETTINGS:
        with dns_config(server, False, settings=DNS_SETTINGS[scenario]) as (config, proxy):
            service = running_process(binary, "log-level: silent\n" + config, proxy)
    elif scenario in RULE_WORKLOADS:
        proxy, = available_ports(1)
        service = running_process(binary, rule_config(proxy, scenario, args.rule_count), proxy)
    else:
        ports = available_ports(2 if scenario == "tcp-active" else 1)
        proxy = ports[0]
        config = CONFIG.format(port=proxy)
        if scenario == "tcp-active":
            controller = ports[1]
            config += f"external-controller: '{LOOPBACK}:{controller}'\n"
            if args.snapshot_groups:
                config = config.replace("MATCH,DIRECT", "MATCH,Outer")
                config += "proxy-groups:\n"
                config += "  - {name: Inner, type: select, proxies: [DIRECT]}\n"
                config += "  - {name: Outer, type: select, proxies: [Inner]}\n"
        if meow:
            # meow-rs 默认只接受 256 条并发连接。
            config += "max-connections: 0\n"
        service = running_process(binary, config, proxy)

    with ExitStack() as services:
        with use_cpus(args.udp_cpus.get("proxy")):
            service_directory, process = services.enter_context(service)
        result = {}
        if process:
            def idle():
                time.sleep(args.warmup)
                return {}

            result["idle"] = measure(process, idle)

        if scenario in TCP_STREAM_WORKLOADS:
            upload = scenario in TCP_UPLOADS
            warmup = tcp_streams(proxy, target, args.warmup, args.tcp_streams, tls, upload, host=host)
            retry_warmup = args.suite in {"hysteria2", "vision", "reality", "classic"} or args.anytls_relay_size
            if retry_warmup and (not warmup["received_bytes"] or warmup["failed_streams"]):
                result["failed_warmup"] = warmup
                if args.debug_client_logs:
                    result["failed_warmup_log"] = (service_directory / "proxy.log").read_text(errors="replace")
                warmup = tcp_streams(proxy, target, args.warmup, args.tcp_streams, tls, upload, host=host)
            if not warmup["received_bytes"] or warmup["failed_streams"]:
                raise RuntimeError(f"TCP warm-up failed: {warmup}; first attempt: {result.get('failed_warmup')}")
            result["load"] = measure(
                process, lambda: tcp_streams(proxy, target, seconds, args.tcp_streams, tls, upload, host=host),
                upstream,
            )
            probe_delay = args.anytls_echo_probe_delay_ms
            if probe_delay is not None:
                load_end = time.monotonic()
                before, observed = upstream_sockets(upstream_port)
                snapshot_end = time.monotonic()
                remaining = load_end + probe_delay / 1000 - snapshot_end
                if remaining > 0:
                    time.sleep(remaining)
                echo_start = time.monotonic()
            result["latency"] = tcp_latency(
                None if args.anytls_post_load_native else proxy,
                echo_target or target, TCP_LATENCY_REQUESTS, tls,
                host=host, record_samples=args.suite == "anytls",
            )
            if probe_delay is not None:
                after, current = upstream_sockets(upstream_port)
                result["latency"]["upstream_probe"] = {
                    "snapshot_ms": (snapshot_end - load_end) * 1000,
                    "load_to_echo_ms": (echo_start - load_end) * 1000,
                    "established_before": len(before),
                    "established_after": len(after),
                    "retained": len(before & after),
                    "new_observed": len(current - observed),
                }
            if args.debug_client_logs and (result["load"]["failed_streams"] or "failed_warmup" in result):
                result["client_log"] = (service_directory / "proxy.log").read_text(errors="replace")
        elif scenario == "anytls-reuse":
            warmup = tcp_reuse(proxy, target, args.warmup, host=host)
            if not warmup["completed"] or warmup["failed_connections"]:
                raise RuntimeError(f"AnyTLS short-stream warm-up failed: {warmup}")
            before, observed = upstream_sockets(upstream_port)
            result["load"] = measure(process, lambda: tcp_reuse(proxy, target, seconds, host=host), upstream)
            after, current = upstream_sockets(upstream_port)
            new = current - observed
            result["load"]["reuse"] = {
                "established_before": len(before), "established_after": len(after),
                "retained": len(before & after), "new_observed": len(new),
                "verified": len(before) == 1 and before == after and not new and result["load"]["completed"] > 1,
            }
        elif udp_rate is not None:
            with udp_client(proxy, target) as (client, header):
                def echo(duration):
                    with use_cpus(args.udp_cpus.get("client")):
                        return udp_echo(client, header, duration, udp_rate, args.udp_payload)

                warmup = echo(args.warmup)
                if not warmup["received_bytes"]:
                    raise RuntimeError(f"UDP warm-up received no payload: {warmup}")
                if udp_path is not None:
                    result["hops_before"] = udp_hop_counts(hops, target, 1)
                if args.udp_socket_drops:
                    before = udp_socket_drops(client, server.socket, process)
                result["load"] = measure(process, lambda: echo(seconds), upstream)
                if args.udp_socket_drops:
                    after = udp_socket_drops(client, server.socket, process)
                    result["load"]["udp_socket_drops"] = drop_delta(before, after)
                    if args.udp_socket_limits:
                        result["load"]["udp_socket_limits"] = udp_socket_limits(after)
                if args.udp_socket_drops or args.udp_echo_rcvbuf:
                    result["load"]["udp_echo_rcvbuf"] = server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                if udp_path is not None:
                    result["hops_after"] = udp_hop_counts(hops, target, 1)
        elif scenario in DNS_SETTINGS:
            port = proxy or target

            def query(seconds, phase):
                if scenario == "dns-burst":
                    return burst_load(port, seconds, args.dns_workers, phase)
                return dns_load(port, seconds, args.dns_workers, phase, scenario == "dns-fake-ip",
                                cache_only=scenario == "dns-cached")

            warmup, _ = query(args.warmup, "warmup")
            if not warmup["completed"]:
                raise RuntimeError(f"DNS warm-up received no valid replies: {warmup}")

            def dns_measurement():
                before = server.queries
                load, samples = query(args.seconds, "sample")
                timing = "burst_ms" if scenario == "dns-burst" else "rtt_ms"
                return load | {timing: percentiles(samples), "upstream_queries": server.queries - before}

            result["load"] = measure(process, dns_measurement)
        elif scenario in TCP_TRANSFERS:
            payload, requests = TCP_TRANSFERS[scenario]
            tcp_transfers(proxy, target, payload, requests, args.tcp_inbound)
            result["load"] = measure(
                process, lambda: tcp_transfers(proxy, target, payload, requests, args.tcp_inbound),
            )
        elif scenario == "tcp-active":
            with held_connections(proxy, target, args.active_connections) as ports:
                result["connected_kib"] = memory_kib(process.pid)
                snapshot = SnapshotCheck(ports, args.snapshot_groups, meow)
                result["snapshot_warmup"] = tcp_snapshots(
                    controller, args.warmup, snapshot, args.snapshot_interval,
                )
                result["load"] = measure(process, lambda: tcp_snapshots(
                    controller, args.seconds, snapshot, args.snapshot_interval,
                ))
                if args.snapshot_cooldown:
                    time.sleep(args.snapshot_cooldown)
                    result["settled_kib"] = memory_kib(process.pid)
            if args.snapshot_cooldown:
                time.sleep(args.snapshot_cooldown)
                check_disconnected(controller)
                result["disconnected_kib"] = memory_kib(process.pid)
        else:
            workers = 1 if scenario == "tcp-connect" else args.connection_workers
            host = RULE_TARGET if scenario == "rules-domain" else LOOPBACK
            warmup = tcp_connections(proxy, target, args.warmup, workers, tls, host)
            if not warmup["completed"]:
                raise RuntimeError(f"TCP connect warm-up received no valid replies: {warmup}")
            result["load"] = measure(
                process, lambda: tcp_connections(proxy, target, seconds, workers, tls, host), upstream,
            )
    if args.anytls_tail_controls:
        try:
            with running_process(binary, config, proxy, environment=environment):
                time.sleep(args.warmup)
                result["echo_controls"] = anytls_tail_controls(proxy, echo_target or target, host, upstream_port)
        except (OSError, RuntimeError) as error:
            result["echo_control_error"] = str(error)
    return result


def binary_info(path, temporary):
    with path.open("rb") as source:
        sha256 = hashlib.file_digest(source, "sha256").hexdigest()
    version = subprocess.check_output([path, "-v"], text=True, timeout=TIMEOUT).strip()
    stripped = temporary / "stripped"
    subprocess.run(["strip", "--strip-all", "-o", stripped, path], check=True)
    data = stripped.read_bytes()
    return {"version": version, "sha256": sha256, "artifact_bytes": path.stat().st_size,
            "stripped_bytes": len(data), "stripped_gzip_bytes": len(gzip.compress(data, mtime=0))}


def cpu_affinity_load():
    entries = {}
    for line in Path("/proc/stat").read_text().splitlines():
        fields = line.split()
        if not fields[0].startswith("cpu") or not fields[0][3:].isdigit():
            continue
        cpu = int(fields[0][3:])
        if cpu in os.sched_getaffinity(0):
            ticks = [int(value) for value in fields[1:9]]
            entries[cpu] = (sum(ticks), ticks[3] + ticks[4])
    return entries


def cpu_busy_fraction(before, after):
    total = sum(after[cpu][0] - previous[0] for cpu, previous in before.items())
    idle = sum(after[cpu][1] - previous[1] for cpu, previous in before.items())
    return (total - idle) / total if total else None


def metric_summary(values):
    iqr = 0
    if len(values) > 1:
        lower, _, upper = statistics.quantiles(values, n=4, method="inclusive")
        iqr = upper - lower
    return {"n": len(values), "median": statistics.median(values), "min": min(values),
            "max": max(values), "iqr": iqr}


def summarize(runs):
    summary = {}
    for run in runs:
        key = f'{run["scenario"]}/{run["binary"]}'
        load = run["load"]
        metrics = {"host_cpu_busy_fraction": run["host_cpu_busy_fraction"]}
        metrics |= {
            name: load[name]
            for name in ("goodput_mbps", "connections_per_second", "queries_per_second", "snapshots_per_second")
            if name in load
        }
        latency = load.get("rtt_ms", {})
        if run["workload"] in UDP_WORKLOADS:
            for name in ("offered_mbps", "loss_pct", "missed_schedule", "send_errors", "invalid_replies", "late"):
                metrics[name] = load[name]
        elif run["workload"] in TCP_STREAM_WORKLOADS:
            metrics["failed_streams"] = load["failed_streams"]
            echo = run["latency"]
            metrics["incomplete_latency_requests"] = echo["requested"] - echo["completed"]
            latency = echo["rtt_ms"]
            if echo.get("connect_ms") is not None:
                metrics["echo_connect_ms"] = echo["connect_ms"]
                for phase in ECHO_CONNECT_PHASES:
                    if phase in echo:
                        metrics[f"echo_{phase}"] = echo[phase]
                if len(echo["samples_ms"]) >= 3:
                    metrics["echo_third_reply_ms"] = echo["connect_ms"] + sum(echo["samples_ms"][:3])
                if len(echo["samples_ms"]) > 12:
                    metrics["echo_twelfth_reply_ms"] = echo["connect_ms"] + sum(echo["samples_ms"][:12])
                    metrics["echo_after_first_12_p99_ms"] = percentiles(echo["samples_ms"][12:])["p99"]
            for phase, control in run.get("echo_controls", {}).items():
                if control["verified"]:
                    metrics[f"echo_{phase}_connect_ms"] = control["connect_ms"]
                    metrics[f"echo_{phase}_third_reply_ms"] = control["connect_ms"] + sum(control["samples_ms"][:3])
        elif run["workload"] in DNS_SETTINGS:
            metrics |= {name: load[name] for name in ("errors", "timeouts", "upstream_queries")}
            if run["workload"] == "dns-burst":
                metrics["upstream_per_burst"] = load["upstream_queries"] / load["bursts"]
                metrics.update({f"burst_{name}_ms": value for name, value in load["burst_ms"].items()})
        elif "failed_connections" in load:
            metrics["failed_connections"] = load["failed_connections"]
        if "reuse" in load:
            metrics["reuse_verified"] = int(load["reuse"]["verified"])
            metrics["missed_schedule"] = load["missed_schedule"]
        if "server_cpu_cores" in load:
            metrics["server_cpu_cores"] = load["server_cpu_cores"]
        metrics.update({f"rtt_{name}_ms": value for name, value in latency.items()})
        if run["binary"] != "direct":
            metrics |= {
                "cpu_cores": load["cpu_cores"],
                "cpu_user_seconds": load["cpu_user_seconds"],
                "cpu_system_seconds": load["cpu_system_seconds"],
                "cpu_seconds_per_gib": load["cpu_seconds_per_gib"],
                "cpu_us_per_operation": load["cpu_us_per_operation"],
                "cpu_quantized": int(load["cpu_quantized"]),
                "idle_cpu_cores": run["idle"]["cpu_cores"],
            }
            if load["cpu_seconds_per_gib"] is not None:
                for phase in ("user", "system"):
                    metrics[f"cpu_{phase}_seconds_per_gib"] = (
                        load[f"cpu_{phase}_seconds"] * 2**30 / load["received_bytes"]
                    )
            for memory in ("rss", "pss"):
                key_kib = f"{memory}_kib"
                metrics[f"idle_{key_kib}"] = run["idle"]["memory_kib"][key_kib]["median"]
                metrics[f"load_{key_kib}"] = load["memory_kib"][key_kib]["median"]
                metrics[f"load_{memory}_peak_kib"] = load["memory_kib"][key_kib]["peak"]
        for name, value in metrics.items():
            if value is not None:
                summary.setdefault(key, {}).setdefault(name, []).append(value)
    return {
        key: {name: metric_summary(values) for name, values in metrics.items()}
        for key, metrics in summary.items()
    }


def balanced_orders(names):
    size = len(names)
    offsets = [0, *(offset for pair in zip(range(1, size), range(size - 1, 0, -1))
                    for offset in pair)][:size]
    orders = [tuple(names[(first + offset) % size] for offset in offsets) for first in range(size)]
    if size % 2:
        orders.extend(order[::-1] for order in orders[:])
    return orders


def verify_vision(binaries, directory, contexts, start_server):
    directory.mkdir()
    probe_tls, server_tls = contexts
    checks = {}
    with start_server(directory, debug=True) as ((upstream, authority, _, public_key), log):
        with origin(TcpServer, TlsTcpOrigin, server_tls) as target:
            for name, binary in binaries.items():
                if binary is None:
                    continue
                proxy, = available_ports(1)
                offset = log.stat().st_size
                error = None
                try:
                    with running_process(
                        binary, bench_vless.client_config(proxy, upstream, public_key=public_key), proxy,
                        environment={"SSL_CERT_FILE": str(authority)} if public_key else None,
                    ):
                        if public_key:
                            time.sleep(0.2)
                        result = tcp_latency(proxy, target.server_address[1], 40, probe_tls)
                        if result["completed"] != result["requested"]:
                            result = tcp_latency(proxy, target.server_address[1], 40, probe_tls)
                        if result["completed"] != result["requested"]:
                            error = result
                except (OSError, RuntimeError) as failure:
                    error = str(failure)
                with log.open("rb") as reader:
                    reader.seek(offset)
                    trace = reader.read()
                checks[name] = {
                    direction: f"XTLS Vision direct {direction} start".encode() in trace
                    for direction in ("read", "write")
                }
                checks[name]["error"] = error
    return checks


def main():
    parser = argparse.ArgumentParser(description="Compare loopback proxy performance against the locked reference.")
    parser.add_argument("--candidate", type=Path, default=Path("target/release/oxidepath"))
    parser.add_argument("--baseline", type=Path, help="optional unchanged Oxidepath release for interleaved comparison")
    parser.add_argument("--meow", type=Path, help="optional meow-rs release")
    parser.add_argument("--anytls-relay-size", type=int, choices=(8, 32, 64), action="append",
                        help="candidate download buffer in KiB, requires the bench-anytls-relay feature")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--suite", choices=("direct", "anytls", "hysteria2", "vision", "reality", "classic"),
                        default="direct")
    parser.add_argument("--reality-vision", action="store_true", help="enable Vision flow for the Reality suite")
    parser.add_argument("--classic-profile", choices=bench_classic.PROFILES)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--seconds", type=float, default=4)
    parser.add_argument("--warmup", type=float, default=1)
    parser.add_argument("--scenario", action="append",
                        choices=(*TCP_STREAM_WORKLOADS, *UDP_WORKLOADS, *TCP_TRANSFERS, "tcp-connect",
                                 "tcp-connection-rate", "tcp-active", *DNS_SETTINGS, "anytls-reuse",
                                 "vision-short", "reality-short", "classic-short", *RULE_WORKLOADS),
                        help="workload to run (repeatable, default: all in the chosen suite)")
    parser.add_argument("--tcp-streams", type=int, default=4)
    parser.add_argument("--tcp-inbound", choices=("socks5", "http-connect"), default="socks5",
                        help="inbound protocol for fixed-size TCP transfer workloads")
    parser.add_argument("--keep-going", action="store_true", help="archive failed trials and complete the remaining rounds")
    parser.add_argument("--debug-anytls-logs", "--debug-client-logs", dest="debug_client_logs",
                        action="store_true", help="record AnyTLS, Reality or VMess client logs for diagnosis")
    parser.add_argument("--connection-workers", type=int, default=64)
    parser.add_argument("--active-connections", type=int, default=256)
    parser.add_argument("--snapshot-groups", action="store_true", help="route tcp-active via two nested selectors")
    parser.add_argument("--snapshot-interval", type=float, default=SNAPSHOT_INTERVAL,
                        help="seconds between GET /connections requests, zero for back-to-back reads")
    parser.add_argument("--snapshot-cooldown", type=float, default=0,
                        help="wait this many seconds to sample memory after polling and after closing clients")
    parser.add_argument("--dns-workers", type=int, default=8)
    parser.add_argument("--rule-count", type=int, default=10_000)
    parser.add_argument("--udp-rate", type=int, action="append", metavar="PACKETS/S",
                        help="target request rate (repeatable, default: 10000)")
    parser.add_argument("--udp-payload", type=int, default=1200,
                        help="application payload bytes per request, excluding SOCKS5 headers")
    add_udp_routes(parser)
    parser.add_argument("--udp-origin-process", action="store_true",
                        help="run the UDP echo server in its own process")
    parser.add_argument("--udp-isolate", action="store_true",
                        help="reserve distinct CPUs for the sender and the echo process in direct UDP tests")
    parser.add_argument("--udp-socket-drops", action="store_true",
                        help="count kernel drops on the test sockets before and after the timed UDP workload")
    parser.add_argument("--udp-socket-limits", action="store_true",
                        help="also read per-socket receive limits using ss after the timed UDP workload")
    parser.add_argument("--udp-echo-rcvbuf", type=int, metavar="BYTES",
                        help="request SO_RCVBUF on the UDP echo socket only (default: leave unchanged)")
    parser.add_argument("--anytls-seconds", type=float, default=4)
    parser.add_argument("--anytls-echo-probe-delay-ms", type=int, metavar="MSEC",
                        help="snapshot AnyTLS upstream sockets around the short echo and wait at least this long after load")
    parser.add_argument("--anytls-tail-controls", action="store_true",
                        help="measure fresh and reused AnyTLS short echoes on an isolated idle proxy")
    parser.add_argument("--anytls-echo-origin-process", action="store_true",
                        help="run the AnyTLS short echo origin separately from the download origin")
    echo_route = parser.add_mutually_exclusive_group()
    echo_route.add_argument("--anytls-post-load-direct", action="store_true",
                            help="use the existing client process but route the post-load short echo directly")
    echo_route.add_argument("--anytls-post-load-native", action="store_true",
                            help="connect the benchmark directly to the post-load short echo origin")
    parser.add_argument("--anytls-udp-rate", type=int, action="append", metavar="PACKETS/S",
                        help="AnyTLS UDP load (repeatable, default: 1000, 5000, 10000)")
    args = parser.parse_args()
    args.udp_rate = list(dict.fromkeys(args.udp_rate or [10_000]))
    args.anytls_udp_rate = list(dict.fromkeys(args.anytls_udp_rate or [1_000, 5_000, 10_000]))
    sizes = dict.fromkeys(args.anytls_relay_size or ())
    if args.suite != "anytls" and sizes:
        parser.error("--anytls-relay-size requires the AnyTLS suite")
    if args.debug_client_logs and not (
        args.suite in {"anytls", "reality"} or (args.suite == "classic" and args.classic_profile == "vmess-aead")
    ):
        parser.error("--debug-client-logs requires an AnyTLS, Reality or VMess AEAD workload")
    if args.udp_origin_process and not set(args.scenario or ()).intersection(UDP_WORKLOADS):
        parser.error("--udp-origin-process requires an explicit UDP workload")
    via = args.udp_socks5_via or args.udp_ss_via
    destination = "ss" if args.udp_ss_via else "socks5"
    if args.udp_socket_limits:
        args.udp_socket_drops = True
    if args.udp_echo_rcvbuf is not None and not 0 < args.udp_echo_rcvbuf <= 2**31 - 1:
        parser.error("--udp-echo-rcvbuf expects a positive signed 32-bit integer")
    if args.udp_socket_drops or args.udp_echo_rcvbuf:
        if via or args.suite != "direct" or args.scenario != ["udp"] or not args.udp_origin_process:
            parser.error("UDP drop diagnostics require --scenario udp --udp-origin-process with only a direct proxy")
    if via and (args.suite != "direct" or args.scenario != ["udp"]):
        parser.error(f"--udp-{destination}-via requires --suite direct --scenario udp")
    args.udp_cpus = {}
    if args.udp_isolate:
        if args.suite != "direct" or args.scenario != ["udp"] or not args.udp_origin_process:
            parser.error("--udp-isolate requires --suite direct --scenario udp --udp-origin-process")
        try:
            args.udp_cpus = udp_cpu_sets(os.sched_getaffinity(0))
        except ValueError as error:
            parser.error(str(error))
    if args.anytls_echo_probe_delay_ms is not None and (
        args.anytls_echo_probe_delay_ms < 0 or args.suite != "anytls"
        or not args.scenario or not set(args.scenario) <= {"anytls-tcp", "anytls-upload"}
    ):
        parser.error("--anytls-echo-probe-delay-ms requires a nonnegative delay and an explicit AnyTLS TCP workload")
    if (args.anytls_tail_controls or args.anytls_echo_origin_process) and (
        args.suite != "anytls" or args.scenario != ["anytls-tcp"]
    ):
        parser.error("AnyTLS echo controls and separate origin require --suite anytls --scenario anytls-tcp")
    if (args.anytls_post_load_direct or args.anytls_post_load_native) and (
        not args.anytls_echo_origin_process or args.anytls_tail_controls
    ):
        parser.error("Post-load echo routing requires a separate origin and excludes idle session controls")
    if args.tcp_inbound == "http-connect" and (
        not args.scenario or any(name not in TCP_TRANSFERS for name in args.scenario)
    ):
        parser.error("HTTP CONNECT requires explicitly selected fixed-size TCP workloads")
    if bool(args.classic_profile) != (args.suite == "classic"):
        parser.error("--classic-profile is required for the classic suite")
    if args.reality_vision and args.suite != "reality":
        parser.error("--reality-vision requires --suite reality")
    suite_prefixes = ("anytls-", "hysteria2-", "vision-", "reality-", "classic-")
    if args.suite == "direct":
        invalid_scenario = any(name.startswith(suite_prefixes) for name in args.scenario or [])
    else:
        invalid_scenario = any(not name.startswith(f"{args.suite}-") for name in args.scenario or [])
    if invalid_scenario:
        parser.error("each --scenario must belong to the chosen --suite")
    if platform.system() != "Linux":
        parser.error("process measurements require Linux /proc")
    for path in (args.candidate, args.baseline, args.meow):
        if path is not None and not path.is_file():
            parser.error(f"missing release binary: {path}")
    for name in ("seconds", "warmup", "anytls_seconds"):
        if not math.isfinite(getattr(args, name)) or getattr(args, name) <= 0:
            parser.error(f"--{name} must be finite and positive")
    if not all(math.isfinite(t) and t >= 0 for t in (args.snapshot_interval, args.snapshot_cooldown)):
        parser.error("snapshot waits must be non-negative and finite")
    counts = (args.rounds, args.tcp_streams, args.connection_workers, args.active_connections,
              args.dns_workers, *args.udp_rate, *args.anytls_udp_rate)
    if min(counts) < 1 or not 8 <= args.udp_payload <= 65_497:
        parser.error("use positive counts and a UDP payload between 8 and 65497 bytes")
    if not 1 <= args.rule_count <= 65_536:
        parser.error("--rule-count must be between 1 and 65536")
    with tempfile.TemporaryDirectory(prefix="oxidepath-bench-") as temporary, ExitStack() as services:
        temporary = Path(temporary)
        candidate = args.candidate.resolve()
        reference = install_reference(args.reference_archive, temporary)
        binaries = {"direct": None, "mihomo": reference, "oxidepath": candidate}
        if args.baseline is not None:
            binaries["baseline"] = args.baseline.resolve()
        relay_sizes = {f"relay-{size}": size for size in sizes}
        if relay_sizes:
            del binaries["oxidepath"]
            binaries.update(dict.fromkeys(relay_sizes, candidate))
        if args.meow is not None:
            binaries["meow"] = args.meow.resolve()
        names = tuple(name for name, path in binaries.items() if path is not None)
        orders = balanced_orders(names) if relay_sizes or args.meow else list(permutations(names))
        binary_details = {path: binary_info(path, temporary) for path in set(binaries.values()) if path}
        reference_lock = json.loads((COMPAT_DIR / "reference.json").read_text(encoding="utf-8"))
        machine = f"linux-{platform.machine().lower()}"
        cpu_info = Path("/proc/cpuinfo").read_text().split("\n\n", 1)[0].splitlines()
        cpu_fields = (line.partition(":")[::2] for line in cpu_info)
        report = {
            "schema_version": 3,
            "suite": args.suite,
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
                "debug_client_logs": args.debug_client_logs,
                "tcp_streams": args.tcp_streams, "tcp_inbound": args.tcp_inbound,
                "udp_rates": args.udp_rate, "udp_payload": args.udp_payload,
                "connection_workers": args.connection_workers, "dns_workers": args.dns_workers,
                "rule_count": args.rule_count,
                "active_connections": args.active_connections, "snapshot_interval_seconds": args.snapshot_interval,
                "snapshot_groups": args.snapshot_groups, "snapshot_cooldown_seconds": args.snapshot_cooldown,
                "dns_timeout_seconds": QUERY_TIMEOUT, "dns_origin_ttl_seconds": CACHE_TTL,
                "tcp_transfers": TCP_TRANSFERS,
                "tcp_latency_requests": TCP_LATENCY_REQUESTS,
                "memory_sample_seconds": SAMPLE_INTERVAL, "udp_drain_seconds": UDP_DRAIN_SECONDS,
                "anytls_seconds": args.anytls_seconds, "anytls_udp_rates": args.anytls_udp_rate,
                "anytls_echo_probe_delay_ms": args.anytls_echo_probe_delay_ms,
                "anytls_tail_controls": args.anytls_tail_controls,
                "anytls_echo_origin_process": args.anytls_echo_origin_process,
                "anytls_post_load_direct": args.anytls_post_load_direct,
                "anytls_post_load_native": args.anytls_post_load_native,
                "udp_origin_process": args.udp_origin_process,
                "udp_cpu_sets": args.udp_cpus,
                "udp_socket_drops": args.udp_socket_drops,
                "udp_socket_limits": args.udp_socket_limits,
                "udp_echo_rcvbuf": args.udp_echo_rcvbuf,
                "anytls_reuse_connections_per_second": REUSE_RATE,
                "anytls_relay_download_kib": relay_sizes,
                "proxy_run_orders": orders if relay_sizes or args.meow else None,
            },
            "proxy_config": CONFIG,
            "dns_config": {"ipv6": False, "use-system-hosts": False, "settings": DNS_SETTINGS,
                           "listen": f"{LOOPBACK}:<dns-port>", "nameserver": f"udp://{LOOPBACK}:<origin-port>"},
            "reference": {
                "version": reference_lock["version"], "commit": reference_lock["commit"],
                "archive": reference_lock["assets"][machine],
            },
            "binaries": {name: binary_details[path] for name, path in binaries.items() if path},
            "runs": [],
        }
        scenarios = [("tcp", "tcp", None, TcpServer, TcpOrigin)]
        udp_label = "udp"
        if via:
            udp_label = f"udp-{destination}-via-{via}"
            report["parameters"][f"udp_{destination}_via"] = via
            report["proxy_config"] = {"udp_outbound": destination, "via": via, "server": "mihomo"}
        scenarios.extend((f"{udp_label}-{rate}", "udp", rate, UdpEchoServer, UdpOrigin) for rate in args.udp_rate)
        scenarios.extend((name, name, None, TcpServer, TcpOrigin)
                         for name in (*TCP_TRANSFERS, "tcp-connect", "tcp-connection-rate"))
        scenarios.extend((name, name, None, DnsServer, DnsOrigin) for name in DNS_SETTINGS
                         if name not in ("dns-cached", "dns-burst") or name in (args.scenario or ()))
        scenarios.extend((name, name, None, TcpServer, TcpOrigin)
                         for name in RULE_WORKLOADS if args.scenario and name in args.scenario)
        scenarios.append(("tcp-active", "tcp-active", None, TcpServer, HeldTcpOrigin))
        fixture = None
        tls_contexts = None
        upstream_log = None
        trial_info = {}
        try:
            if args.suite == "anytls":
                report["anytls"] = {
                    "server": "mihomo", "sni": NAME, "session": SESSION_OPTIONS,
                    "server_padding": PADDING.decode(),
                    "tcp_target_address": "::1",
                }
                log_directory = temporary / "anytls-upstream" if args.debug_client_logs else None
                if log_directory is not None:
                    upstream_log = log_directory / "proxy.log"
                fixture = services.enter_context(anytls_server(
                    reference, temporary, log_directory=log_directory,
                ))
                scenarios = [
                    ("anytls-tcp", "anytls-tcp", None, IPv6TcpServer, TcpOrigin),
                    ("anytls-reuse", "anytls-reuse", None, IPv6TcpServer, TcpOrigin),
                    *((f"anytls-udp-{rate}", "anytls-udp", rate, UdpEchoServer, UdpOrigin)
                      for rate in args.anytls_udp_rate),
                ]
                if args.scenario and "anytls-upload" in args.scenario:
                    scenarios.append(("anytls-upload", "anytls-upload", None, IPv6TcpServer, TcpOrigin))
            elif args.suite == "hysteria2":
                report["hysteria2"] = {"server": "mihomo", "sni": bench_hysteria2.NAME}
                fixture = services.enter_context(bench_hysteria2.hysteria2_server(reference, temporary))
                scenarios = [("hysteria2-tcp", "hysteria2-tcp", None, TcpServer, TcpOrigin)]
                scenarios.extend((f"hysteria2-udp-{rate}", "hysteria2-udp", rate, UdpEchoServer, UdpOrigin)
                                 for rate in args.udp_rate)
            elif args.suite in {"vision", "reality"}:
                flow = bench_vless.FLOW if args.suite == "vision" or args.reality_vision else ""
                if args.suite == "reality":
                    start_server = partial(bench_vless.reality_server, reference, flow=flow,
                                           debug=args.debug_client_logs)
                    report["reality"] = {
                        "server": "mihomo", "flow": flow, "sni": bench_vless.COVER_NAME,
                        "client_fingerprint": "chrome",
                    }
                else:
                    start_server = partial(bench_vless.vision_server, reference)
                    report["vision"] = {
                        "server": "mihomo", "outer_tls": True, "outer_tls_cert_verification": False,
                        "flow": flow,
                    }
                fixture, server_log = services.enter_context(start_server(temporary))
                if args.debug_client_logs:
                    upstream_log = server_log
                inner = temporary / "vless-target-ca"
                inner.mkdir()
                tls_contexts = bench_vless.target_tls(inner)
                if flow:
                    report[args.suite]["direct_probe"] = verify_vision(
                        binaries, temporary / "vision-direct-probe", tls_contexts, start_server,
                    )
                scenarios = [
                    (f"{args.suite}-{workload}", f"{args.suite}-{workload}", None, TcpServer, handler)
                    for workload, handler in (
                        ("tcp", TcpOrigin), ("tls13", TlsTcpOrigin), ("short", TlsTcpOrigin),
                    )
                ]
            elif args.suite == "classic":
                report["classic"] = {"server": "mihomo", "profile": args.classic_profile}
                if args.classic_profile in bench_classic.TLS_PROFILES:
                    report["classic"]["tls_cert_verification"] = False
                fixture = services.enter_context(bench_classic.classic_server(
                    reference, temporary, args.classic_profile,
                ))
                scenarios = [(name, name, None, TcpServer, TcpOrigin)
                             for name in ("classic-tcp", "classic-upload", "classic-short")]
                scenarios.extend((f"classic-udp-{rate}", "classic-udp", rate, UdpEchoServer, UdpOrigin)
                                 for rate in args.udp_rate)
            for scenario, workload, udp_rate, server_type, handler in scenarios:
                if args.scenario and workload not in args.scenario:
                    continue
                client_tls, server_tls = tls_contexts if handler is TlsTcpOrigin else (None, None)
                with ExitStack() as workload_services:
                    echo_target = None
                    if args.anytls_echo_origin_process:
                        echo_server = workload_services.enter_context(
                            origin(IPv6TcpServer, TcpOrigin, separate_process=True)
                        )
                        echo_target = echo_server.server_address[1]
                    with use_cpus(args.udp_cpus.get("origin")):
                        server = workload_services.enter_context(origin(
                            server_type, handler, server_tls,
                            separate_process=args.udp_origin_process and workload in UDP_WORKLOADS,
                        ))
                    if args.udp_echo_rcvbuf:
                        server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.udp_echo_rcvbuf)
                    for index in range(args.rounds):
                        order = orders[index % len(orders)]
                        for name in order if fixture else ("direct", *order):
                            if name == "direct" and scenario in {"dns-cached", "dns-fake-ip", "tcp-active", *RULE_WORKLOADS}:
                                continue
                            trial_info = {"round": index + 1, "scenario": scenario,
                                          "workload": workload, "binary": name}
                            if upstream_log is not None:
                                trial_info["upstream_log_offset"] = upstream_log.stat().st_size
                            before = cpu_affinity_load()
                            try:
                                route = udp_route(reference, via, destination) if via and name != "direct" else nullcontext()
                                with route as udp_path:
                                    result = trial(
                                        binaries[name], server, args, scenario, udp_rate, fixture,
                                        relay_size=relay_sizes.get(name), meow=name == "meow", tls=client_tls,
                                        echo_target=echo_target, udp_path=udp_path,
                                    )
                            except (OSError, RuntimeError) as error:
                                if not args.keep_going:
                                    raise
                                report.setdefault("trial_failures", []).append(trial_info | {
                                    "type": type(error).__name__, "message": str(error),
                                    "notes": getattr(error, "__notes__", []),
                                })
                                print(f"{trial_info}: {error}", file=sys.stderr, flush=True)
                                continue
                            result["host_cpu_busy_fraction"] = cpu_busy_fraction(before, cpu_affinity_load())
                            report["runs"].append(trial_info | result)
                            load = result["load"]
                            if "goodput_mbps" in load:
                                speed = f'{load["goodput_mbps"]:.1f} Mbit/s'
                            elif workload in DNS_SETTINGS:
                                speed = f'{load["queries_per_second"]:.1f} replies/s'
                            elif workload == "tcp-active":
                                speed = f'{load["rtt_ms"]["p99"]:.2f} ms snapshot P99'
                            else:
                                speed = f'{load["connections_per_second"]:.1f} completed connections/s'
                            print(f"{scenario} {index + 1}/{args.rounds} {name}: {speed}", file=sys.stderr, flush=True)
            if report.get("trial_failures"):
                raise SystemExit(1)
        except (Exception, KeyboardInterrupt) as error:
            report["failure"] = trial_info | {"type": type(error).__name__, "message": str(error)}
            raise
        finally:
            if upstream_log is not None and upstream_log.is_file():
                report[args.suite]["upstream_log"] = upstream_log.read_text(errors="replace")
            report["finished_at"] = datetime.now(timezone.utc).isoformat()
            report["summary"] = summarize(report["runs"])
            print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
