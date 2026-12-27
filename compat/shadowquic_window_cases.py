"""用有固定时延的回环中继检查 ShadowQUIC 首个发送窗口。"""

from contextlib import closing
import json
from select import select

from quic_loss_cases import FULL_DATAGRAM, Line, origin, transfer
from reload_cases import LOOPBACK, available_ports
from transport_fixtures import shadowquic_pair
from udp_cases import udp_socket


class InitialWindow(Line):
    """继承双向延迟中继，单独累计正文首个往返内到达的大数据报。"""

    def __init__(self, upstream, upload):
        self.initial_bytes = 0
        self.until = None
        super().__init__(upstream, {"delay": 0.05}, upload)

    def due(self, now, size, shaped):
        if self.armed and shaped and size >= FULL_DATAGRAM:
            if self.until is None:
                self.until = now + 2 * self.shape["delay"]
            if now < self.until:
                self.initial_bytes += size
        return super().due(now, size, shaped)


def cases():
    yield "default", {}
    for count in (8, 32, 64):
        yield f"default-{count}", {"cwnd": count}
    for name, value in (
        ("null", None), ("empty", ""), ("bbr", "bbr"), ("meta-v2", "bbr_meta_v2"),
        ("cubic", "cubic"), ("new-reno", "new_reno"), ("uppercase", "BBR"), ("unknown", "other"),
    ):
        yield f"{name}-8", {"congestion-controller": value, "cwnd": 8}
    for algorithm in ("bbr", "cubic"):
        yield f"{algorithm}-64", {"congestion-controller": algorithm, "cwnd": 64}


def exercise_shadowquic_windows(binary, reference, running_service):
    results = {}
    with origin() as port, udp_socket(timeout=0) as fallback:
        inbound, outbound = shadowquic_pair(fallback.getsockname()[1])
        for role, upload in (("server", False), ("client", True)):
            server, client = (reference, binary) if upload else (binary, reference)
            for label, options in cases():
                listen, ready, proxy = available_ports(3)
                with closing(InitialWindow(listen, upload)) as line:
                    listener = inbound | {
                        "name": "in", "listen": LOOPBACK, "port": listen, "disable-mtu-discovery": True,
                    }
                    node = outbound | {
                        "name": "out", "server": LOOPBACK, "port": line.port, "disable-mtu-discovery": True,
                    }
                    # 只改发送方。另一端保持固定版默认设置。
                    (node if upload else listener).update(options)
                    service = {"mixed-port": ready, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
                    config = {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,out"]}
                    with (
                        running_service(server, json.dumps(service), ready),
                        running_service(client, json.dumps(config), proxy),
                    ):
                        outcome = transfer(proxy, port, line, 128 * 1024, upload)
                # 包边界随控制帧合并和 ACK 时机不同。按总字节数分别检查是否跨过各档，
                # 使 8、32 和 64 包窗口的差别可见，同时核对全量正文摘要和发送量。
                outcome["first-rtt-kib"] = [k for k in (4, 20, 32, 56, 96) if line.initial_bytes >= k * 1024]
                outcome["fallback"] = bool(select([fallback], [], [], 0)[0])
                results[f"shadowquic-window-{role}-{label}"] = outcome
    return results
