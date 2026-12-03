"""Trace the socket and certificate I/O before the first AnyTLS echo."""

import argparse
import hashlib
import json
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


def trace_events(directory, setup_start, after, proxy, upstream, authority):
    events = []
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
            elif call == "openat" and str(authority) in arguments:
                side = "trusted_ca"
            else:
                continue
            events.append({
                "start": start, "duration_ms": 1000 * float(duration), "side": side,
                "call": call, "result": result, "thread": log.suffix[1:],
            })
    return sorted(events, key=lambda event: event["start"])


def probe(root, binary, fixture, target, *, pinned=False):
    upstream, authority, _, fingerprint = fixture
    proxy, = available_ports(1)
    with TemporaryDirectory(dir=root) as temporary:
        directory = Path(temporary)
        wrapper = directory / "trace-client"
        command = [
            "strace", "-D", "-ff", "-ttt", "-T", "-yy", "-qq", "-s", "0",
            "-e", "trace=connect,getsockopt,sendto,sendmsg,recvfrom,recvmsg,read,readv,write,writev,openat",
            "-o", str(directory / "trace"), str(binary),
        ]
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.join(command)} "$@"\n')
        wrapper.chmod(0o700)
        started = time.time()
        with running_process(
            wrapper, client_config(proxy, upstream, fingerprint if pinned else None), proxy,
            environment={"SSL_CERT_FILE": str(authority)},
        ):
            time.sleep(0.75)
            before, observed = upstream_sockets(upstream)
            echo_start = time.time()
            echo = tcp_latency(proxy, target, 3, host="::1", record_samples=True)
            echo_end = time.time()
            after, current = upstream_sockets(upstream)
        events = trace_events(directory, started, echo_end, proxy, upstream, authority)
    return {
        "process_start": started, "echo_start": echo_start, "echo_end": echo_end,
        "echo": echo, "established_before": len(before),
        "established_after": len(after), "new_observed": len(current - observed),
        "events": events,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--meow", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--rounds", type=int, default=4)
    args = parser.parse_args()
    if not which("strace") or args.rounds <= 0:
        parser.error("strace and a positive round count are required")
    result = {"architecture": platform.machine(), "binaries": {}, "runs": []}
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
        with anytls_server(reference, root) as fixture, origin(IPv6TcpServer, TcpOrigin) as server:
            entries = list(binaries.items())
            for number in range(args.rounds):
                start = number % len(entries)
                for name, binary in entries[start:] + entries[:start]:
                    sample = probe(root, binary, fixture, server.server_address[1], pinned=name == "meow")
                    result["runs"].append({"round": number + 1, "binary": name, **sample})
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
