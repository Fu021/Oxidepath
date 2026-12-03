"""Trace socket call sizes for a verified VLESS Reality TCP download."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
from shutil import which
from socketserver import BaseRequestHandler
from tempfile import TemporaryDirectory
from time import sleep

from bench import (
    BLOCK, TIMEOUT, TcpServer, available_ports, install_reference, origin, running_process, tcp_client,
)
from bench_anytls_syscalls import SYSCALLS, summarize_trace
from bench_vless import client_config, reality_server


BLOCKS = 256


class Download(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        if self.request.recv(1) != b"D":
            return
        for _ in range(BLOCKS):
            self.request.sendall(BLOCK)


def trace_download(binary, fixture, target, root):
    upstream, authority, _, public_key = fixture
    proxy, = available_ports(1)
    with TemporaryDirectory(prefix="trace-", dir=root) as temporary:
        directory = Path(temporary)
        wrapper = directory / "client"
        command = [
            "strace", "-D", "-ff", "-qq", "-yy", "-s", "0",
            "-e", f"trace={','.join(SYSCALLS)}", "-o", str(directory / "trace"), str(binary),
        ]
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.join(command)} "$@"\n')
        wrapper.chmod(0o700)
        config = client_config(proxy, upstream, flow="", public_key=public_key)
        expected = hashlib.sha256()
        for _ in range(BLOCKS):
            expected.update(BLOCK)
        observed = hashlib.sha256()
        received = 0
        with running_process(wrapper, config, proxy, environment={"SSL_CERT_FILE": str(authority)}):
            sleep(0.2)
            with tcp_client(proxy, target) as (client, _):
                client.sendall(b"D")
                while payload := client.recv(len(BLOCK)):
                    received += len(payload)
                    observed.update(payload)
        if received != BLOCKS * len(BLOCK) or observed.digest() != expected.digest():
            raise RuntimeError(f"invalid fixed download of {received} bytes")
        return {"verified_bytes": received, **summarize_trace(directory, proxy, upstream)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-ref", required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--baseline-ref")
    parser.add_argument("--meow", type=Path, required=True)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not which("strace"):
        parser.error("strace is required")
    if bool(args.baseline) != bool(args.baseline_ref):
        parser.error("supply both --baseline and --baseline-ref")
    runs = []
    failures = []
    with TemporaryDirectory(prefix="oxidepath-reality-probe-") as temporary:
        root = Path(temporary)
        reference = install_reference(args.reference_archive, root)
        binaries = {"mihomo": reference, "meow": args.meow.resolve(strict=True)}
        if args.baseline:
            binaries["baseline"] = args.baseline.resolve(strict=True)
        binaries["oxidepath"] = args.candidate.resolve(strict=True)
        hashes = {}
        for name, binary in binaries.items():
            with binary.open("rb") as source:
                hashes[name] = hashlib.file_digest(source, "sha256").hexdigest()
        names = tuple(binaries)
        with reality_server(reference, root, flow="") as (fixture, _), origin(TcpServer, Download) as server:
            for index in range(len(names)):
                for name in names[index:] + names[:index]:
                    identity = {"round": index + 1, "binary": name}
                    try:
                        result = trace_download(binaries[name], fixture, server.server_address[1], root)
                    except (OSError, RuntimeError) as error:
                        failures.append({**identity, "error": f"{type(error).__name__}: {error}"})
                    else:
                        runs.append({**identity, **result})
    print(json.dumps({
        "architecture": platform.machine(), "kernel": platform.release(),
        "candidate": args.candidate_ref, "baseline": args.baseline_ref,
        "binary_sha256": hashes, "runtime_workers": {
            name: os.environ.get(name) for name in ("GOMAXPROCS", "TOKIO_WORKER_THREADS")
        },
        "runs": runs, "failures": failures,
    }, indent=2))
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
