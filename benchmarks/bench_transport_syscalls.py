"""用独立回环传输统计代理进程的系统调用，不与吞吐、耗时或内存测量混用。

每次新起一对服务，只跟踪被测一侧的全部线程。计数包含启动、预热和结束。
默认测 VMess 和 Shadowsocks 2022 的接收方，传入 --point 可改测其他协议。
用 --udp-passes 改测同一个 SOCKS5 UDP 关联上的逐包回显。
"""

import argparse
import json
from pathlib import Path
import shutil
import tempfile
import time
from unittest.mock import patch

from bench_memory import UDP_PAYLOAD, available_ports, udp_client, udp_pass, udp_socket
import bench_transports as bench
from bench_transports import cases
import run

CALLS = (
    "read", "readv", "recvfrom", "recvmsg", "recvmmsg",
    "write", "writev", "sendto", "sendmsg", "sendmmsg",
    "splice", "epoll_wait", "epoll_pwait",
)
UDP_CALLS = ("getsockname", "recvfrom", "recvmsg", "recvmmsg", "sendto", "sendmsg", "sendmmsg")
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


def counts(text, calls=CALLS):
    """strace -c：末列是调用名，没有失败时省略 errors 列。"""
    data = {}
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[-1] in calls:
            data[fields[-1]] = {
                "calls": int(fields[3]),
                "errors": int(fields[4]) if len(fields) == 6 else 0,
            }
    return data


def command(path, calls):
    return "strace", "-D", "-qq", "-c", "-f", "-e", "trace=" + ",".join(calls), "-o", str(path)


def trace(path, binary, reference, proto, role, direction):
    server, client = (binary, reference) if role == "server" else (reference, binary)
    original, transfer = run.running_service, cases.transfer

    def service(program, *args, **kwargs):
        if program == binary:
            kwargs["command_prefix"] = command(path, CALLS)
        return original(program, *args, **kwargs)

    def selected(proxy, origin, current):
        return transfer(proxy, origin, current) if current == direction else cases.SENT

    with patch.object(run, "running_service", service), patch.object(cases, "transfer", selected):
        result = cases.observe(server, client, [proto])[f"{proto}-{direction}"]
    if result != "ok":
        raise RuntimeError(f"{proto} {role} {direction}: {result}")
    return read_counts(path, CALLS)


def udp_echo(client, origin, passes):
    first = None
    for step in range(passes):
        source, = udp_pass([client], origin, step)
        if first is None:
            first = source
        elif first != source:
            raise RuntimeError("UDP source changed during measurement")


def trace_udp(path, binary, passes):
    proxy, = available_ports(1, udp=True)
    config = json.dumps({"mixed-port": proxy, "rules": ["MATCH,DIRECT"], "log-level": "silent"})
    with run.running_process(binary, config, proxy, command_prefix=command(path, UDP_CALLS)):
        with udp_socket(timeout=3) as origin, udp_client(proxy, origin.getsockname()[1]) as client:
            client[0].settimeout(3)
            udp_echo(client, origin, passes)
    return read_counts(path, UDP_CALLS)


def read_counts(path, calls):
    # -D 让代理本身仍是子进程，等待分离的统计进程完成写入。
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if path.exists():
            text = path.read_text()
            if text.rstrip().endswith("total") and (data := counts(text, calls)):
                return data
        time.sleep(0.02)
    raise RuntimeError("missing strace summary")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--mib", type=int)
    parser.add_argument("--point", type=point, action="append", metavar="PROTO:ROLE:DIRECTION")
    parser.add_argument("--udp-passes", type=int, action="append", metavar="COUNT")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("programs", nargs="+", metavar="NAME=PATH")
    args = parser.parse_args()
    if not shutil.which("strace"):
        parser.error("strace is required")
    if args.udp_passes and (args.point or args.mib is not None):
        parser.error("--udp-passes is incompatible with --point and --mib")
    if args.udp_passes and (
        any(not 1 <= n <= 2**32 for n in args.udp_passes) or len(set(args.udp_passes)) != len(args.udp_passes)
    ):
        parser.error("expected distinct positive UDP pass counts up to 2**32")
    if args.mib is None:
        args.mib = 128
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

    if not args.udp_passes:
        bench.configure_payload(args.mib)
    cases.DEADLINE = 180
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        reference = bench.install_reference(args.reference_archive, root)
        programs = [("mihomo", Path(shutil.copy(reference, root / "tested"))), *extra.items()]
        digests = bench.program_digests(programs)
        for number, order in bench.schedule(programs, 1, args.rounds):
            for item in args.udp_passes or points:
                for name, binary in order:
                    row = {"prog": name, "sha256": digests[name], "round": number}
                    with tempfile.TemporaryDirectory(dir=root) as tmp:
                        path = Path(tmp) / "summary"
                        if args.udp_passes:
                            row.update(proto="socks5-udp", passes=item, payload=UDP_PAYLOAD)
                            row["counts"] = trace_udp(path, binary, item)
                        else:
                            proto, role, direction = item
                            row.update(proto=proto, role=role, dir=direction, mib=args.mib)
                            row["counts"] = trace(path, binary, reference, proto, role, direction)
                    print(json.dumps(row), flush=True)


if __name__ == "__main__":
    main()
