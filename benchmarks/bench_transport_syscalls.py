"""用独立回环传输统计代理进程的系统调用，不与吞吐、耗时或内存测量混用。

每次新起一对服务，只跟踪被测一侧的全部线程。计数包含启动、预热和结束。
默认测 VMess 和 Shadowsocks 2022 的接收方，传入 --point 可改测其他协议。
"""

import argparse
import json
from pathlib import Path
import shutil
import tempfile
import time
from unittest.mock import patch

import bench_transports as bench
from bench_transports import cases
import run

CALLS = (
    "read", "readv", "recvfrom", "recvmsg", "recvmmsg",
    "write", "writev", "sendto", "sendmsg", "sendmmsg",
    "splice", "epoll_wait", "epoll_pwait",
)
DEFAULT = [
    (proto, role, direction)
    for proto in ("vmess", "ss2022-aes-128")
    for role, direction in (("client", "download"), ("server", "upload"))
]


def point(value):
    fields = value.split(":")
    if len(fields) == 3:
        proto, role, direction = fields
        if (proto in cases.transfer_protocols("", "") and role in ("client", "server")
                and direction in ("download", "upload")):
            return proto, role, direction
    raise argparse.ArgumentTypeError("expected PROTOCOL:client|server:download|upload")


def counts(text):
    """strace -c：末列是调用名，没有失败时省略 errors 列。"""
    data = {}
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[-1] in CALLS:
            data[fields[-1]] = {
                "calls": int(fields[3]),
                "errors": int(fields[4]) if len(fields) == 6 else 0,
            }
    return data


def trace(path, binary, reference, proto, role, direction):
    server, client = (binary, reference) if role == "server" else (reference, binary)
    original, transfer = run.running_service, cases.transfer

    def service(program, *args, **kwargs):
        if program == binary:
            kwargs["command_prefix"] = (
                "strace", "-D", "-qq", "-c", "-f", "-e", "trace=" + ",".join(CALLS), "-o", str(path),
            )
        return original(program, *args, **kwargs)

    def selected(proxy, origin, current):
        return transfer(proxy, origin, current) if current == direction else cases.SENT

    with patch.object(run, "running_service", service), patch.object(cases, "transfer", selected):
        result = cases.observe(server, client, [proto])[f"{proto}-{direction}"]
    if result != "ok":
        raise RuntimeError(f"{proto} {role} {direction}: {result}")
    # -D 让代理本身仍是子进程，等待分离的统计进程完成写入。
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if path.exists():
            text = path.read_text()
            if text.rstrip().endswith("total") and (data := counts(text)):
                return data
        time.sleep(0.02)
    raise RuntimeError("missing strace summary")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--mib", type=int, default=128)
    parser.add_argument("--point", type=point, action="append", metavar="PROTO:ROLE:DIRECTION")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("programs", nargs="+", metavar="NAME=PATH")
    args = parser.parse_args()
    if not shutil.which("strace"):
        parser.error("strace is required")
    if args.rounds < 1 or args.mib < 1:
        parser.error("expected positive rounds and MiB")
    points = args.point or DEFAULT
    if len(points) != len(set(points)):
        parser.error("repeated measurement point")
    extra = {}
    for program in args.programs:
        name, _, binary = program.partition("=")
        if not name or not binary or name == "mihomo" or name in extra:
            parser.error(f"expected unique NAME=PATH, got {program!r}")
        extra[name] = Path(binary).resolve(strict=True)

    bench.TOTAL = args.mib * 2**20
    cases.send_in_pieces, cases.receive_slowly = bench.send, bench.receive
    cases.DEADLINE = 180
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        reference = bench.install_reference(args.reference_archive, root)
        programs = [("mihomo", Path(shutil.copy(reference, root / "tested"))), *extra.items()]
        for number, order in bench.schedule(programs, 1, args.rounds):
            for proto, role, direction in points:
                for name, binary in order:
                    with tempfile.TemporaryDirectory(dir=root) as tmp:
                        result = trace(Path(tmp) / "summary", binary, reference, proto, role, direction)
                    print(json.dumps({
                        "prog": name, "proto": proto, "role": role, "dir": direction,
                        "mib": args.mib, "round": number, "counts": result,
                    }), flush=True)


if __name__ == "__main__":
    main()
