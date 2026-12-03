"""Trace the socket and certificate I/O before the first AnyTLS echo."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from os import fsencode
from pathlib import Path
import platform
import re
import shlex
from shutil import which
from tempfile import TemporaryDirectory
import time

from bench import IPv6TcpServer, TcpOrigin, available_ports, install_reference, origin, running_process, tcp_latency
from bench_anytls import anytls_server, client_config, upstream_sockets


TCP_PORTS = re.compile(r"<TCP:\[127\.0\.0\.1:(\d+)->127\.0\.0\.1:(\d+)\]>")
CALL = re.compile(r"^(\d+\.\d+) (\w+)\((.*) = (.*) <(\d+\.\d+)>$")
HEX_STRING = re.compile(r'"((?:\\x[0-9a-f]{2})+)"')
READS = {"recvfrom", "recvmsg", "read", "readv"}
TRACE_STRING_BYTES = 48
TLS_RETRY_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
)


def trace_events(directory, setup_start, after, proxy, upstream, authority):
    events = []
    reads = {}
    escaped_authority = "".join(f"\\x{octet:02x}" for octet in fsencode(authority))
    for log in directory.glob("trace.*"):
        for line in log.read_text(errors="replace").splitlines():
            event = CALL.fullmatch(line)
            if not event:
                continue
            start, call, arguments, result, duration = event.groups()
            start = float(start)
            if not setup_start <= start <= after:
                continue
            ports = TCP_PORTS.search(arguments)
            if call == "connect" and f"htons({upstream})" in arguments:
                side = "upstream"
            elif ports and int(ports[2]) == upstream:
                side = "upstream"
            elif ports and int(ports[1]) == proxy:
                side = "socks5"
            elif call == "openat" and result.endswith(f"<{escaped_authority}>"):
                side = "trusted_ca"
                result = result.replace(escaped_authority, str(authority))
            else:
                continue
            entry = {
                "start": start, "duration_ms": 1000 * float(duration), "side": side,
                "call": call, "result": result, "thread": log.suffix[1:],
            }
            if ports and side == "upstream":
                port = int(ports[1])
                entry["local_port"] = port
                if call in READS and result.isdigit() and int(result):
                    payload = "".join(HEX_STRING.findall(arguments)).replace("\\x", "")
                    reads.setdefault(port, []).append((start, bytes.fromhex(payload), int(result)))
            events.append(entry)
    return sorted(events, key=lambda event: event["start"]), reads


def hello_retry(reads, ports):
    if len(ports) != 1:
        return None
    prefix = bytearray()
    for _, data, size in sorted(reads.get(ports[0], ())):
        prefix.extend(data)
        if len(prefix) >= 43:
            if prefix[0] != 22 or prefix[5] != 2 or int.from_bytes(prefix[3:5]) < 38:
                return None
            return prefix[11:43] == TLS_RETRY_RANDOM
        if len(data) != size:
            return None
    return None


def probe(root, binary, fixture, targets, *, pinned=False):
    upstream, authority, _, fingerprint = fixture
    proxy, = available_ports(1)
    config = json.loads(client_config(proxy, upstream, fingerprint if pinned else None))
    if len(targets) > 1:
        outbound = config["proxies"][0]
        config["proxies"] = [outbound | {"name": f"Relay-{index}"} for index in range(len(targets))]
        config["rules"] = [f"DST-PORT,{target},Relay-{index}" for index, target in enumerate(targets)]
    with TemporaryDirectory(dir=root) as temporary:
        directory = Path(temporary)
        wrapper = directory / "trace-client"
        command = [
            "strace", "-D", "-ff", "-ttt", "-T", "-yy", "-qq", "-xx", "-s", str(TRACE_STRING_BYTES),
            "-e", "trace=connect,getsockopt,sendto,sendmsg,recvfrom,recvmsg,read,readv,write,writev,openat",
            "-o", str(directory / "trace"), str(binary),
        ]
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.join(command)} "$@"\n')
        wrapper.chmod(0o700)
        started = time.time()
        samples = []
        with running_process(
            wrapper, json.dumps(config), proxy,
            environment={"SSL_CERT_FILE": str(authority)},
        ):
            for session, target in enumerate(targets, 1):
                time.sleep(0.75 if session == 1 else 0.05)
                before, observed = upstream_sockets(upstream)
                echo_start = time.time()
                echo = tcp_latency(proxy, target, 3, host="::1", record_samples=True)
                echo_end = time.time()
                after, current = upstream_sockets(upstream)
                new = current - observed
                samples.append({
                    "session": session, "process_start": started, "echo_start": echo_start, "echo_end": echo_end,
                    "echo": echo, "established_before": len(before),
                    "established_after": len(after), "new_observed": len(new),
                    "upstream_local_ports": sorted({port for _, port in new}),
                })
        events, reads = trace_events(directory, started, samples[-1]["echo_end"], proxy, upstream, authority)
    for sample in samples:
        start = started if sample["session"] == 1 else sample["echo_start"]
        sample["events"] = [event for event in events if start <= event["start"] <= sample["echo_end"]]
        sample["hello_retry_request"] = hello_retry(reads, sample["upstream_local_ports"])
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--meow", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--sessions", type=int, choices=(1, 3), default=1)
    args = parser.parse_args()
    if not which("strace") or args.rounds <= 0:
        parser.error("strace and a positive round count are required")
    result = {"architecture": platform.machine(), "sessions_per_process": args.sessions, "binaries": {}, "runs": []}
    with TemporaryDirectory(prefix="oxidepath-anytls-first-echo-") as temporary:
        root = Path(temporary)
        reference = install_reference(args.reference_archive, root)
        binaries = {"mihomo": reference}
        if args.meow:
            binaries["meow"] = args.meow.resolve(strict=True)
        if args.baseline:
            binaries["baseline"] = args.baseline.resolve(strict=True)
        binaries["oxidepath"] = args.candidate.resolve(strict=True)
        for name, binary in binaries.items():
            with binary.open("rb") as source:
                result["binaries"][name] = hashlib.file_digest(source, "sha256").hexdigest()
        with ExitStack() as services:
            fixture = services.enter_context(anytls_server(reference, root))
            targets = [services.enter_context(origin(IPv6TcpServer, TcpOrigin)).server_address[1]
                       for _ in range(args.sessions)]
            entries = list(binaries.items())
            for number in range(args.rounds):
                start = number % len(entries)
                for name, binary in entries[start:] + entries[:start]:
                    samples = probe(root, binary, fixture, targets, pinned=name == "meow")
                    result["runs"].extend({"round": number + 1, "binary": name, **sample} for sample in samples)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
