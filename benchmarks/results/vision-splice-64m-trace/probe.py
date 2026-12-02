import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import platform
import re
import shlex
import socketserver
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from bench import (
    BLOCK, TIMEOUT, TcpServer, available_ports, install_reference, origin,
    running_process, tcp_client,
)
from bench_vless import client_config, target_tls, vision_probe_server


BLOCKS = 256
RESULT = re.compile(r"\s=\s(-?\d+)(?:\s|$)")


class Download(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        with self.server.tls.wrap_socket(self.request, server_side=True) as connection:
            if connection.recv(1) != b"D":
                raise RuntimeError("missing download request")
            for _ in range(BLOCKS):
                connection.sendall(BLOCK)


def summarize(trace, proxy_port, upstream_port):
    sizes = {"upstream_to_pipe": Counter(), "pipe_to_client": Counter()}
    eagain = Counter()
    capacity = Counter()
    socket_calls = Counter()
    for path in trace.glob("trace.*"):
        with path.open() as lines:
            for line in lines:
                result = RESULT.search(line)
                if not result:
                    continue
                count = int(result[1])
                if line.startswith("fcntl(") and "F_SETPIPE_SZ" in line:
                    capacity[str(count) if count >= 0 else line.split(" = ")[-1].split()[1]] += 1
                direction = None
                if f"->127.0.0.1:{upstream_port}]" in line:
                    direction = "upstream_to_pipe"
                elif f"[127.0.0.1:{proxy_port}->" in line:
                    direction = "pipe_to_client"
                if direction is None:
                    continue
                call = line.split("(", 1)[0]
                if call != "splice":
                    if count > 0:
                        socket_calls[f"{direction}/{call}"] += 1
                    continue
                if count > 0:
                    sizes[direction][count] += 1
                elif " EAGAIN " in line:
                    eagain[direction] += 1
    result = {"set_pipe_size": dict(capacity), "other_socket_calls": dict(socket_calls)}
    for direction, counts in sizes.items():
        total = sum(size * calls for size, calls in counts.items())
        calls = sum(counts.values())
        result[direction] = {
            "bytes": total, "calls": calls, "eagain": eagain[direction],
            "bytes_per_call": total / calls if calls else None,
            "calls_per_gib": calls * 2**30 / total if calls else None,
            "sizes": dict(sorted(counts.items())),
        }
    return result


def trace_download(binary, upstream, server_port, tls, root):
    proxy_port, = available_ports(1)
    with TemporaryDirectory(prefix="trace-", dir=root) as temporary:
        directory = Path(temporary)
        command = [
            "strace", "-D", "-ff", "-qq", "-yy", "-s", "0",
            "-e", "trace=splice,fcntl,pipe2,recvfrom,read,readv,sendto,write,writev",
            "-o", str(directory / "trace"), str(binary),
        ]
        wrapper = directory / "client"
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.join(command)} "$@"\n')
        wrapper.chmod(0o700)
        expected = hashlib.sha256()
        for _ in range(BLOCKS):
            expected.update(BLOCK)
        digest = hashlib.sha256()
        received = 0
        config = json.loads(client_config(proxy_port, upstream, None))
        config["log-level"] = "debug"
        with running_process(wrapper, json.dumps(config), proxy_port):
            sleep(0.2)
            start = monotonic()
            with tcp_client(proxy_port, server_port, tls=tls) as (client, _):
                client.sendall(b"D")
                while payload := client.recv(len(BLOCK)):
                    received += len(payload)
                    digest.update(payload)
        assert received == BLOCKS * len(BLOCK)
        assert digest.digest() == expected.digest()
        elapsed = monotonic() - start
        return {
            "verified_bytes": received, "trace_seconds": elapsed,
            **summarize(directory, proxy_port, upstream),
        }


def main():
    parser = argparse.ArgumentParser(description="Trace a single Vision TLS 1.3 download per client")
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-ref", required=True)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="oxidepath-vision-splice-probe-") as temporary:
        root = Path(temporary)
        mihomo = install_reference(args.reference_archive, root)
        target = root / "target-ca"
        target.mkdir()
        client_tls, server_tls = target_tls(target)
        binaries = {"mihomo": mihomo, "oxidepath": args.candidate.resolve(strict=True)}
        runs = []
        failures = []
        with (
            vision_probe_server(mihomo, root) as (upstream, upstream_log, _),
            origin(TcpServer, Download, server_tls) as server,
        ):
            for round_number, order in enumerate((binaries, reversed(binaries), binaries), start=1):
                for name in order:
                    print(f"trace {round_number} {name}", file=sys.stderr)
                    identity = {"round": round_number, "binary": name}
                    log_offset = upstream_log.stat().st_size
                    try:
                        outcome = trace_download(binaries[name], upstream, server.server_address[1], client_tls, root)
                    except (OSError, RuntimeError, AssertionError) as error:
                        failures.append({**identity, "error": f"{type(error).__name__}: {error}"})
                    else:
                        with upstream_log.open() as source:
                            source.seek(log_offset)
                            log = source.read()
                        outcome["vision_direct"] = {
                            direction: f"direct {direction} start" in log for direction in ("read", "write")
                        }
                        runs.append({**identity, **outcome})
        hashes = {}
        for name, binary in binaries.items():
            with binary.open("rb") as source:
                hashes[name] = hashlib.file_digest(source, "sha256").hexdigest()
        print(json.dumps({
            "architecture": platform.machine(), "kernel": platform.release(),
            "candidate": args.candidate_ref, "binary_sha256": hashes, "runs": runs, "failures": failures,
        }, indent=2))


if __name__ == "__main__":
    main()
