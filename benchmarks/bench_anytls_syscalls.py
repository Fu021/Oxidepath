"""Measure AnyTLS socket syscall sizes separately from the throughput benchmark."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
from shutil import which
from tempfile import TemporaryDirectory

from bench import (
    COMPAT_DIR, IPv6TcpServer, TcpOrigin, TcpServer, available_ports, install_reference, origin,
    running_process, tcp_streams,
)
from bench_anytls import anytls_server, client_config


SYSCALLS = ("sendto", "sendmsg", "write", "writev", "recvfrom", "recvmsg", "read", "readv")
SOCKET_CALL = re.compile(
    r"^(\w+)\(\d+<TCP:\[127\.0\.0\.1:(\d+)->127\.0\.0\.1:(\d+)\]>,.* = (.*)$"
)


def summarize_trace(directory, proxy, upstream):
    sizes = {"client_socket_write": Counter(), "upstream_socket_read": Counter()}
    retries = Counter()
    files = sorted(directory.glob("trace.*"))
    if not files:
        raise RuntimeError("strace produced no thread logs")
    for path in files:
        for line in path.open():
            event = SOCKET_CALL.match(line)
            if event is None:
                continue
            call, local, remote, result = event.groups()
            if int(local) == proxy and call in SYSCALLS[:4]:
                direction = "client_socket_write"
            elif int(remote) == upstream and call in SYSCALLS[4:]:
                direction = "upstream_socket_read"
            else:
                continue
            if result.startswith("-1 EAGAIN"):
                retries[direction] += 1
            elif result.isdecimal() and int(result) > 0:
                sizes[direction][int(result)] += 1
    result = {}
    for direction, counts in sizes.items():
        successful = sum(counts.values())
        total = sum(size * count for size, count in counts.items())
        if not successful:
            raise RuntimeError(f"no successful {direction} syscalls matched the trace")
        result[direction] = {
            "successful_calls": successful,
            "eagain": retries[direction],
            "bytes": total,
            "bytes_per_call": total / successful,
            "calls_per_gib": successful * 2**30 / total,
            "sizes": dict(sorted(counts.items())),
        }
    return result


def probe(binary, root, anytls, target, seconds, *, streams=1, relay_size=None, pinned=False):
    upstream, authority, _, fingerprint = anytls
    proxy, = available_ports(1)
    with TemporaryDirectory(dir=root) as temporary:
        directory = Path(temporary)
        wrapper = directory / "trace-client"
        command = [
            "strace", "-D", "-ff", "-qq", "-yy", "-s", "0",
            "-e", f"trace={','.join(SYSCALLS)}", "-o", str(directory / "trace"), str(binary),
        ]
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.join(command)} "$@"\n')
        wrapper.chmod(0o700)
        environment = {"SSL_CERT_FILE": str(authority)}
        if relay_size is not None:
            environment["OXIDEPATH_BENCH_ANYTLS_DOWNLOAD_KIB"] = str(relay_size)
        config = client_config(proxy, upstream, fingerprint if pinned else None)
        with running_process(wrapper, config, proxy, environment=environment):
            download = tcp_streams(
                proxy, target, seconds, streams, host="::1" if relay_size is None else "127.0.0.1",
            )
        if download["failed_streams"] or not download["received_bytes"]:
            return {"download": download, "error": "traced download failed"}
        try:
            traced = summarize_trace(directory, proxy, upstream)
        except RuntimeError as error:
            return {"download": download, "error": str(error)}
        return {"download": download, **traced}


def comparison(args, root, reference, candidate):
    binaries = {
        "mihomo": reference, "meow": args.meow.resolve(strict=True),
        "baseline": args.baseline.resolve(strict=True), "oxidepath": candidate,
    }
    reference_lock = json.loads((COMPAT_DIR / "reference.json").read_text(encoding="utf-8"))
    results = {
        "binaries": {}, "runs": [], "rounds": args.rounds, "streams": args.streams or [4, 64],
        "reference": {
            "version": reference_lock["version"], "commit": reference_lock["commit"],
            "archive": reference_lock["assets"][f"linux-{platform.machine()}"],
        },
    }
    for name, binary in binaries.items():
        with binary.open("rb") as source:
            results["binaries"][name] = hashlib.file_digest(source, "sha256").hexdigest()
    with anytls_server(reference, root) as anytls, origin(IPv6TcpServer, TcpOrigin) as server:
        entries = list(binaries.items())
        for streams in results["streams"]:
            for index in range(args.rounds):
                start = index % len(entries)
                for name, binary in entries[start:] + entries[:start]:
                    try:
                        sample = probe(
                            binary, root, anytls, server.server_address[1], args.seconds,
                            streams=streams, pinned=name == "meow",
                        )
                    except (OSError, RuntimeError) as error:
                        sample = {"error": str(error), "details": getattr(error, "__notes__", [])}
                    results["runs"].append({
                        "round": index + 1, "binary": name, "streams": streams, **sample,
                    })
    return results


def buffer_sizes(root, reference, binary, seconds):
    runs = []
    with anytls_server(reference, root) as anytls, origin(TcpServer, TcpOrigin) as server:
        for order in ((8, 32, 64), (32, 64, 8), (64, 8, 32)):
            for size in order:
                sample = probe(binary, root, anytls, server.server_address[1], seconds, relay_size=size)
                if "error" in sample:
                    raise RuntimeError(f"{sample['error']}: {sample['download']}")
                download = sample.pop("download")
                runs.append({"size_kib": size, "received_bytes": download["received_bytes"], **sample})
    with binary.open("rb") as source:
        sha256 = hashlib.file_digest(source, "sha256").hexdigest()
    return {"candidate_sha256": sha256, "streams": 1, "runs": runs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Oxidepath (enable bench-anytls-relay for buffer sizes)")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--baseline", type=Path, help="use four-way mode with --meow")
    parser.add_argument("--meow", type=Path, help="locked meow-rs binary")
    parser.add_argument("--streams", type=int, nargs="+")
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--seconds", type=float, default=1)
    args = parser.parse_args()
    if not which("strace"):
        parser.error("strace is required")
    if bool(args.baseline) != bool(args.meow) or (args.streams and not args.baseline):
        parser.error("four-way mode requires --baseline and --meow")
    if args.seconds <= 0 or args.rounds <= 0 or any(count <= 0 for count in args.streams or ()):
        parser.error("seconds, rounds and stream counts must be positive")
    binary = args.binary.resolve(strict=True)
    with TemporaryDirectory(prefix="oxidepath-anytls-probe-") as temporary:
        root = Path(temporary)
        reference = install_reference(args.reference_archive, root)
        results = (comparison(args, root, reference, binary) if args.baseline
                   else buffer_sizes(root, reference, binary, args.seconds))
    print(json.dumps({
        "architecture": platform.machine(), "kernel": platform.release(),
        "strace_seconds": args.seconds,
        "runtime_workers": {name: os.environ.get(name) for name in ("GOMAXPROCS", "TOKIO_WORKER_THREADS")},
        **results,
    }, indent=2, allow_nan=False))
    return int(any("error" in sample for sample in results["runs"]))


if __name__ == "__main__":
    raise SystemExit(main())
