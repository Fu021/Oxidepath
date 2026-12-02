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
    TcpOrigin, TcpServer, available_ports, install_reference, origin, running_process, tcp_download,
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


def probe(binary, root, relay_size, anytls, target, seconds):
    upstream, authority, _, _ = anytls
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
        environment = {
            "SSL_CERT_FILE": str(authority),
            "OXIDEPATH_BENCH_ANYTLS_DOWNLOAD_KIB": str(relay_size),
        }
        with running_process(wrapper, client_config(proxy, upstream), proxy, environment=environment):
            download = tcp_download(proxy, target, seconds, 1)
        if download["failed_streams"] or not download["received_bytes"]:
            raise RuntimeError(f"traced download failed: {download}")
        return {"size_kib": relay_size, "received_bytes": download["received_bytes"],
                **summarize_trace(directory, proxy, upstream)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Oxidepath with bench-anytls-relay enabled")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--seconds", type=float, default=1)
    args = parser.parse_args()
    if not which("strace"):
        parser.error("strace is required")
    binary = args.binary.resolve(strict=True)
    with binary.open("rb") as source:
        sha256 = hashlib.file_digest(source, "sha256").hexdigest()
    runs = []
    with TemporaryDirectory(prefix="oxidepath-anytls-probe-") as temporary:
        root = Path(temporary)
        reference = install_reference(args.reference_archive, root)
        with anytls_server(reference, root) as anytls, origin(TcpServer, TcpOrigin) as server:
            for order in ((8, 32, 64), (32, 64, 8), (64, 8, 32)):
                for size in order:
                    runs.append(probe(binary, root, size, anytls,
                                      server.server_address[1], args.seconds))
    print(json.dumps({
        "architecture": platform.machine(), "kernel": platform.release(),
        "candidate_sha256": sha256, "strace_seconds": args.seconds, "streams": 1,
        "runtime_workers": {name: os.environ.get(name) for name in ("GOMAXPROCS", "TOKIO_WORKER_THREADS")},
        "runs": runs,
    }, indent=2))


if __name__ == "__main__":
    main()
