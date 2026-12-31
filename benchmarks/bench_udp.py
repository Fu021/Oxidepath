"""UDP 内存与包率基准共用的回环转发路径和逐跳检查。"""
from collections import Counter
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import subprocess

from backpressure_cases import transfer_protocols
from connection_cases import snapshot
from controller_cases import LOOPBACK, SECRET
from reload_cases import available_ports, wait_for_controller
from run import running_service
from transport_fixtures import UUID


def add_udp_routes(parser):
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--udp-socks5-via", choices=("direct", "ss", "socks5"),
                       help="use a SOCKS5 outbound directly or via this dialer")
    route.add_argument("--udp-ss-via", choices=("direct", "ss", "socks5"),
                       help="use a Shadowsocks outbound directly or via this dialer")
    route.add_argument("--udp-xudp", choices=("vless", "vmess"),
                       help="use one XUDP relay with a fixed reference server")


def udp_selection(args):
    if args.udp_xudp:
        return args.udp_xudp, "direct", "--udp-xudp"
    if args.udp_ss_via:
        return "ss", args.udp_ss_via, "--udp-ss-via"
    return "socks5", args.udp_socks5_via, "--udp-socks5-via"


@contextmanager
def udp_route(reference, via, destination="socks5"):
    """固定版服务端。SOCKS5 和 Shadowsocks 还可以加一跳 UDP 前置代理。"""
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
        if destination != "socks5":
            if destination == "vless":
                inbound = {"type": "vless", "users": [{"username": "u", "uuid": UUID}], "allow-insecure": True}
                outbound = {"type": "vless", "uuid": UUID}
            else:
                inbound, outbound = transfer_protocols("", "")[destination]
            if destination in ("vless", "vmess"):
                outbound = outbound | {"packet-encoding": "xudp"}
            config.update({
                "mixed-port": check,
                "listeners": [{"name": "Last", "listen": LOOPBACK, "port": relay, "udp": True, **inbound}],
            })
            last.update(outbound)
        # XUDP 的入站来源是 TCP 对端。它的临时端口可能恰好也是这个
        # 回环服务另一个会话的 UDP 出站端口，固定版因此误判成自环。
        # 仅调整专用回显中继，被测进程仍使用默认回环检测。
        environment = {"DISABLE_LOOPBACK_DETECTOR": "true"} if destination in ("vless", "vmess") else None
        stack.enter_context(running_service(
            reference, json.dumps(config), config["mixed-port"], environment=environment,
        ))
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
    """按套接字 inode 关联本次测试的端点和代理。端口与 inode 不写入报告。"""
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
                if inode not in endpoints and inode not in proxy:
                    continue
                local_port = int(fields[1].split(":")[1], 16)
                if inode in endpoints:
                    side = endpoints[inode]
                else:
                    side = "listener" if local_port == port else "outbound"
                if inode in stats:
                    raise ValueError("duplicate UDP socket inode")
                stats[inode] = side, local_port, int(fields[-1])
    expected = set(endpoints.values())
    if process is not None:
        expected.update(("listener", "outbound"))
    if expected != {side for side, _, _ in stats.values()}:
        raise ValueError("missing UDP socket")
    return stats


def drop_delta(before, after):
    """预热后采样。内核只保留存活套接字的累计值，不能跨套接字重建相减。"""
    if before.keys() != after.keys():
        raise ValueError("UDP socket set changed during measurement")
    changes = Counter()
    for inode, (side, port, value) in before.items():
        kind, current_port, latest = after[inode]
        if kind != side or current_port != port or latest < value:
            raise ValueError("changed UDP socket or reset drop count")
        changes[side] += latest - value
    return dict(changes)


def udp_socket_limits(sockets):
    """传输结束后用 iproute2 查看这些套接字的接收上限。rb 是上限，r 是当前占用。"""
    ports = sorted({port for _, port, _ in sockets.values()})
    query = "( " + " or ".join(f"sport = :{port}" for port in ports) + " )"
    listing = subprocess.check_output(["ss", "-HuanemO", query], text=True, timeout=5)
    seen, limits = set(), {}
    for line in listing.splitlines():
        inode = re.search(r"\bino:(\d+)\b", line)
        if not inode or (key := int(inode[1])) not in sockets:
            continue
        buffer = re.search(r"\brb(\d+)\b", line)
        if not buffer or key in seen or not int(buffer[1]):
            raise ValueError("invalid UDP socket buffer")
        seen.add(key)
        side = sockets[key][0]
        limits.setdefault(side, []).append(int(buffer[1]))
    if sockets.keys() != seen:
        raise ValueError("missing UDP socket buffer")
    return {side: sorted(values) for side, values in limits.items()}
