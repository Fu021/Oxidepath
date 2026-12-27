"""在一次性 Linux 网络命名空间内，仅给本机 QUIC 链路增加往返时延。"""

from dataclasses import dataclass
import json
import math
import os
import socket
from statistics import median
import subprocess
import sys
import time


PROTOCOLS = {"hysteria2"} | {
    name + suffix for name in ("tuic", "shadowquic") for suffix in ("", "-bbr", "-cubic", "-new_reno")
}
_INSIDE = "OXIDEPATH_BENCH_NETNS"

# 修改网络的命令只在 unshare 成功后执行。默认所有包走第一条队列，
# 只有测试机之间的 IPv4 UDP 进入第二条队列，本地 TCP 不加延迟。
_SETUP = """
ip link set lo up
tc qdisc add dev lo root handle 1: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
tc qdisc add dev lo parent 1:2 handle 20: netem limit 32768 delay "$1"
tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff flowid 1:2
shift
exec "$@"
"""


def counters():
    status = subprocess.check_output(["tc", "-s", "-j", "qdisc", "show", "dev", "lo"])
    queue, = [q for q in json.loads(status) if q["kind"] == "netem" and q["handle"] == "20:"]
    return queue["packets"], queue["drops"]


def check_rtt(requested, measured):
    if (type(requested) is not int or not 0 <= requested <= 500
            or type(measured) not in (int, float) or not math.isfinite(measured)
            or not max(0, requested - 1) <= measured <= requested + 3):
        raise ValueError(f"expected UDP RTT {requested} ms, measured {measured} ms")


def probe():
    """同一套接字接收两次自发数据报，分别经过一个单程延迟。"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(2)
        times = []
        for i in range(3):
            start = time.monotonic_ns()
            for j in range(2):
                payload = bytes([i, j])
                udp.sendto(payload, udp.getsockname())
                if udp.recv(16) != payload:
                    raise RuntimeError("incorrect UDP echo")
            times.append((time.monotonic_ns() - start) / 1e6)
    return round(median(times), 3)


@dataclass(frozen=True)
class Delay:
    requested: int
    measured: float

    @classmethod
    def setup(cls, ms):
        namespace = str(os.stat("/proc/self/ns/net").st_ino)
        original = os.environ.pop(_INSIDE, None)
        if original is None:
            os.execvpe("unshare", [
                "unshare", "-rn", "--", "sh", "-ec", _SETUP, "oxidepath-netem", f"{ms * 500}us",
                sys.executable, "-B", *sys.argv,
            ], os.environ | {_INSIDE: namespace})
        if original == namespace or [name for _, name in socket.if_nameindex()] != ["lo"]:
            raise RuntimeError("expected an isolated loopback network")
        measured = probe()
        check_rtt(ms, measured)
        return cls(ms, measured)
