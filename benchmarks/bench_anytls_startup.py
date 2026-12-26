"""Measure fresh-process AnyTLS listener readiness with a monotonic clock."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import platform
import socket
import subprocess
from tempfile import TemporaryDirectory
import time

from bench import TIMEOUT, available_ports, install_reference
from bench_anytls import anytls_server, client_config
from run import binary_env


@contextmanager
def listening(root, binary, proxy, contents, environment=None):
    """记录进程启动和首次连上监听端口的时刻，允许继续测第一条会话。"""
    with TemporaryDirectory(dir=root) as temporary:
        directory = Path(temporary)
        config = directory / "config.json"
        config.write_text(contents)
        environment = binary_env(directory) | (environment or {})
        started = time.monotonic_ns()
        process = subprocess.Popen(
            [binary, "-d", directory, "-f", config], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=environment,
        )
        try:
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                status = process.poll()
                if status is not None:
                    raise RuntimeError(f"{binary} exited {status}: {process.stderr.read().decode(errors='replace')}")
                try:
                    with socket.create_connection(("127.0.0.1", proxy), timeout=0.25):
                        ready = time.monotonic_ns()
                        break
                except (ConnectionRefusedError, TimeoutError):
                    time.sleep(0.001)
            else:
                raise TimeoutError(f"{binary} did not start within {TIMEOUT} seconds")
            yield process, started, ready
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()

def probe(root, binary, fixture, *, pinned=False):
    upstream, authority, _, fingerprint = fixture
    proxy, = available_ports(1)
    contents = client_config(proxy, upstream, fingerprint if pinned else None)
    with listening(root, binary, proxy, contents, {"SSL_CERT_FILE": str(authority)}) as (_, started, ready):
        return (ready - started) / 1e6


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--meow", type=Path, required=True)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--rounds", type=int, default=8)
    args = parser.parse_args()
    if args.rounds <= 0:
        parser.error("--rounds must be positive")
    report = {"architecture": platform.machine(), "binaries": {}, "runs": [], "rounds": args.rounds}
    with TemporaryDirectory(prefix="oxidepath-anytls-startup-") as temporary, ExitStack() as services:
        root = Path(temporary)
        reference = install_reference(args.reference_archive, root)
        binaries = {
            "mihomo": reference, "meow": args.meow.resolve(strict=True),
            "baseline": args.baseline.resolve(strict=True), "oxidepath": args.candidate.resolve(strict=True),
        }
        for name, binary in binaries.items():
            with binary.open("rb") as source:
                report["binaries"][name] = hashlib.file_digest(source, "sha256").hexdigest()
        fixture = services.enter_context(anytls_server(reference, root))
        entries = list(binaries.items())
        for number in range(args.rounds):
            start = number % len(entries)
            for name, binary in entries[start:] + entries[:start]:
                elapsed = probe(root, binary, fixture, pinned=name == "meow")
                report["runs"].append({"round": number + 1, "binary": name, "startup_ms": elapsed})
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
