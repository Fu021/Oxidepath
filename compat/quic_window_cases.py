"""用有固定时延的回环中继检查 ShadowQUIC、TUIC 和 TrustTunnel 首个发送窗口。"""

from contextlib import closing
import json
from pathlib import Path
from select import select
from tempfile import TemporaryDirectory

from quic_loss_cases import FULL_DATAGRAM, Line, origin, transfer
from reload_cases import LOOPBACK, available_ports
from tls_fixtures import certificate_authority, issue_certificate
from transport_fixtures import shadowquic_pair, transfer_protocols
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
        ("meta-v1", "bbr_meta_v1"), ("cubic", "cubic"), ("new-reno", "new_reno"), ("uppercase", "BBR"), ("unknown", "other"),
    ):
        yield f"{name}-8", {"congestion-controller": value, "cwnd": 8}
    for algorithm in ("bbr", "cubic"):
        yield f"{algorithm}-64", {"congestion-controller": algorithm, "cwnd": 64}


def measure(binary, reference, running_service, port, pair, upload, options, *, legacy=False):
    server, client = (reference, binary) if upload else (binary, reference)
    listen, ready, proxy = available_ports(3)
    with closing(InitialWindow(listen, upload)) as line:
        inbound, outbound = pair
        listener = inbound | {"name": "in", "listen": LOOPBACK, "port": listen, "disable-mtu-discovery": True}
        node = outbound | {"name": "out", "server": LOOPBACK, "port": line.port, "disable-mtu-discovery": True}
        # 只改发送方。另一端保持固定版默认设置。
        (node if upload else listener).update(options)
        service = {"mixed-port": ready, "rules": ["MATCH,DIRECT"]}
        if legacy:
            service["tuic-server"] = {
                k: v for k, v in listener.items() if k not in ("name", "type", "port", "listen", "disable-mtu-discovery")
            } | {"enable": True, "listen": f"{LOOPBACK}:{listen}"}
        else:
            service["listeners"] = [listener]
        config = {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,out"]}
        with (
            running_service(server, json.dumps(service), ready),
            running_service(client, json.dumps(config), proxy),
        ):
            outcome = transfer(proxy, port, line, 128 * 1024, upload)
    # 包边界随控制帧合并和 ACK 时机不同。按总字节数分别检查是否跨过各档，
    # 使 8、32 和 64 包窗口的差别可见，同时核对全量正文摘要和发送量。
    outcome["first-rtt-kib"] = [k for k in (4, 20, 32, 56, 96) if line.initial_bytes >= k * 1024]
    return outcome


def exercise_shadowquic_windows(binary, reference, running_service):
    results = {}
    with origin() as port, udp_socket(timeout=0) as fallback:
        pair = shadowquic_pair(fallback.getsockname()[1])
        for role, upload in (("server", False), ("client", True)):
            for label, options in cases():
                outcome = measure(binary, reference, running_service, port, pair, upload, options)
                outcome["fallback"] = bool(select([fallback], [], [], 0)[0])
                results[f"shadowquic-window-{role}-{label}"] = outcome
    return results


def exercise_tuic_windows(binary, reference, running_service):
    results = {}
    with TemporaryDirectory() as tmp, origin() as port:
        directory = Path(tmp)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "tuic-window",
            "subjectAltName=DNS:lab.test\nextendedKeyUsage=serverAuth\n",
        )
        v5 = transfer_protocols(certificate.read_text(), key.read_text())["tuic"]
        token = "tuic-window-loopback"
        v4 = v5[0] | {"token": [token]}, v5[1] | {"token": token}
        del v4[0]["users"], v4[1]["uuid"], v4[1]["password"]
        # v5 命名监听器和出站覆盖全部选项。其余入口另测默认值和显式指定的算法。
        for role, pair, upload, legacy in (
            ("server", v5, False, False), ("client", v5, True, False),
            ("legacy", v5, False, True), ("legacy-v4", v4, False, True),
            ("server-v4", v4, False, False), ("client-v4", v4, True, False),
        ):
            for label, options in cases():
                if role not in ("server", "client") and label not in (
                    "default-8", "default-64", "null-8", "empty-8", "bbr-8", "meta-v1-8", "cubic-8",
                ):
                    continue
                results[f"tuic-window-{role}-{label}"] = measure(
                    binary, reference, running_service, port, pair, upload, options, legacy=legacy,
                )
    return results


def exercise_trusttunnel_windows(binary, reference, running_service):
    results = {}
    with TemporaryDirectory() as tmp, origin() as port:
        directory = Path(tmp)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "trusttunnel-window",
            "subjectAltName=DNS:lab.test\nextendedKeyUsage=serverAuth\n",
        )
        inbound, outbound = transfer_protocols(certificate.read_text(), key.read_text())["trusttunnel"]
        pair = inbound | {"network": ["tcp", "udp"]}, outbound | {"quic": True}
        for role, upload in (("server", False), ("client", True)):
            for label, options in cases():
                if label not in ("default", "default-64", "bbr-8", "bbr-64", "meta-v1-8", "cubic-8"):
                    continue
                results[f"trusttunnel-window-{role}-{label}"] = measure(
                    binary, reference, running_service, port, pair, upload, options,
                )
    return results
