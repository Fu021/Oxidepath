"""Exercise an installed Linux client with recurring probes and upstream restarts."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import sys
import tempfile
import time

from linux_daily_cases import exercise_linux_daily
from run import install_reference, running_process, socks_address, socks_request


def resources(pid):
    process = Path(f"/proc/{pid}")
    status = dict(line.split(":", 1) for line in (process / "status").read_text().splitlines())
    return {
        "rss_kib": int(status["VmRSS"].split()[0]),
        "peak_rss_kib": int(status["VmHWM"].split()[0]),
        "open_fds": len(list((process / "fd").iterdir())),
        "threads": int(status["Threads"]),
    }


def positive_integer(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--restarts", type=positive_integer, default=12)
    parser.add_argument("--hold-seconds", type=positive_integer, default=300)
    parser.add_argument("--probe-seconds", type=positive_integer, default=10)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("resource sampling requires Linux /proc")
    if args.probe_seconds > args.hold_seconds:
        parser.error("--probe-seconds must be no greater than --hold-seconds")
    binary = args.candidate.resolve(strict=True)
    client_pid = None
    started = time.monotonic()
    samples = []

    @contextmanager
    def monitored_service(executable, *service_args, **kwargs):
        nonlocal client_pid
        with running_process(executable, *service_args, **kwargs) as (directory, process):
            if executable == binary:
                client_pid = process.pid
            yield directory

    def sample(stage):
        record = {
            "stage": stage, "elapsed_seconds": round(time.monotonic() - started, 2),
            **resources(client_pid),
        }
        samples.append(record)
        print(json.dumps(record), flush=True)

    def hold(stage, verify):
        sample(stage)
        if not stage.startswith("restart-"):
            return
        deadline = time.monotonic() + args.hold_seconds
        probe = 0
        while time.monotonic() < deadline:
            time.sleep(max(0, min(args.probe_seconds, deadline - time.monotonic())))
            probe += 1
            label = f"{stage}-probe-{probe}"
            verify(label)
            sample(label)

    with tempfile.TemporaryDirectory(prefix="oxidepath-linux-soak-") as directory:
        reference = install_reference(args.reference_archive, Path(directory), loopback_fixture=True)
        observed = exercise_linux_daily(
            binary, reference, monitored_service, socks_address, socks_request,
            restarts=args.restarts, on_forwarding=hold,
        )
    report = {
        **observed,
        "sample_count": len(samples),
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "resources": {
            key: {
                "first": samples[0][key], "last": samples[-1][key],
                "min": min(item[key] for item in samples), "max": max(item[key] for item in samples),
            }
            for key in ("rss_kib", "peak_rss_kib", "open_fds", "threads")
        },
    }
    print(json.dumps(report))


if __name__ == "__main__":
    main()
