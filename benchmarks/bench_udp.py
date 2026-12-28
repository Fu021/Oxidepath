"""UDP 内存与包率基准共用的回环转发路径和逐跳检查。"""
from collections import Counter
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path

from backpressure_cases import transfer_protocols
from connection_cases import snapshot
from controller_cases import LOOPBACK, SECRET
from reload_cases import available_ports, wait_for_controller
from run import running_service


def add_udp_routes(parser):
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--udp-socks5-via", choices=("direct", "ss", "socks5"),
                       help="use a SOCKS5 outbound directly or via this dialer")
    route.add_argument("--udp-ss-via", choices=("direct", "ss", "socks5"),
                       help="use a Shadowsocks outbound directly or via this dialer")


@contextmanager
def udp_route(reference, via, destination="socks5"):
    """可选择一个固定版 SOCKS5 或 Shadowsocks 服务端，再用独立的固定版进程作它的前置代理。"""
    if via is None:
        yield {"rules": ["MATCH,DIRECT"]}, {}
        return
    relay, final_api, first, first_api, ready, check = available_ports(6, udp=True)
    server = {"secret": SECRET, "log-level": "silent", "rules": ["MATCH,DIRECT"]}
    last = {"name": "Last", "type": "socks5", "server": LOOPBACK, "port": relay, "udp": True}
    nodes = [last]
    hops = {"last": (final_api, None)}
    with ExitStack() as stack:
        config = server | {"mixed-port": relay, "external-controller": f"{LOOPBACK}:{final_api}"}
        if destination == "ss":
            inbound, outbound = transfer_protocols("", "")["ss"]
            config.update({
                "mixed-port": check,
                "listeners": [{"name": "Last", "listen": LOOPBACK, "port": relay, "udp": True, **inbound}],
            })
            last.update(outbound)
        stack.enter_context(running_service(reference, json.dumps(config), config["mixed-port"]))
        wait_for_controller(final_api)
        if via != "direct":
            inbound, outbound = transfer_protocols("", "")["socks" if via == "socks5" else via]
            config = server | {
                "mixed-port": ready, "external-controller": f"{LOOPBACK}:{first_api}",
                "listeners": [{"name": "First", "listen": LOOPBACK, "port": first, "udp": True, **inbound}],
            }
            stack.enter_context(running_service(reference, json.dumps(config), ready))
            wait_for_controller(first_api)
            last["dialer-proxy"] = "First"
            nodes.append({"name": "First", "server": LOOPBACK, "port": first, "udp": True, **outbound})
            hops["first"] = (first_api, relay)
        yield {"proxies": nodes, "rules": ["MATCH,Last"]}, hops


def udp_hop_counts(hops, target, sessions):
    """回显成功仍可能走了别的路径。逐跳核对 UDP 目标端口和会话数。"""
    counts = {}
    for name, (controller, destination) in hops.items():
        entries = snapshot(controller)["connections"] or []
        counts[name] = sum(
            row["metadata"]["network"] == "udp"
            and str(row["metadata"]["destinationPort"]) == str(destination or target)
            for row in entries
        )
        if counts[name] != sessions:
            raise RuntimeError(f"{name} has {counts[name]} UDP sessions, expected {sessions}")
    return counts


def udp_socket_drops(client, origin, process):
    """按套接字 inode 关联本次测试的端点和代理。只将每类计数差值写到报告。"""
    endpoints = {
        os.fstat(client.fileno()).st_ino: "client",
        os.fstat(origin.fileno()).st_ino: "echo",
    }
    proxy = set()
    if process is not None:
        for fd in Path(f"/proc/{process.pid}/fd").iterdir():
            try:
                target = os.readlink(fd)
            except FileNotFoundError:
                continue
            if target.startswith("socket:["):
                proxy.add(int(target[8:-1]))

    port = client.getpeername()[1]
    stats = {}
    for protocol in ("udp", "udp6"):
        with Path("/proc/self/net", protocol).open() as table:
            next(table)
            for line in table:
                fields = line.split()
                inode = int(fields[9])
                if inode in endpoints:
                    side = endpoints[inode]
                elif inode in proxy:
                    local_port = int(fields[1].split(":")[1], 16)
                    side = "listener" if local_port == port else "outbound"
                else:
                    continue
                if inode in stats:
                    raise ValueError("duplicate UDP socket inode")
                stats[inode] = side, int(fields[-1])
    expected = set(endpoints.values())
    if process is not None:
        expected.update(("listener", "outbound"))
    if expected != {side for side, _ in stats.values()}:
        raise ValueError("missing UDP socket")
    return stats


def drop_delta(before, after):
    """预热后采样。内核只保留存活套接字的累计值，不能跨套接字重建相减。"""
    if before.keys() != after.keys():
        raise ValueError("UDP socket set changed during measurement")
    changes = Counter()
    for inode, (side, value) in before.items():
        kind, latest = after[inode]
        if kind != side or latest < value:
            raise ValueError("changed UDP socket or reset drop count")
        changes[side] += latest - value
    return dict(changes)
