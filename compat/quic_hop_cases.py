"""两个回环接收端分别检查 port 和 ports，另测 Hysteria2 建连后换端口。"""
from contextlib import ExitStack, contextmanager, nullcontext
import json
from pathlib import Path
import select
import socket
from tempfile import TemporaryDirectory

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT
from hysteria2_cases import PASSWORD
from hysteria2_hop_cases import port_relay, probe_hop
from hysteria2_obfs_cases import OBFS_PASSWORD
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from socks5_dialer_cases import dialer_nodes
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def dialers():
    nodes = dialer_nodes()
    incoming, outgoing = nodes["vmess"]
    for codec in ("packet", "xudp"):
        nodes["vmess-" + codec] = incoming, outgoing | {"packet-encoding": codec}
    return nodes


def first_hop(nodes, via):
    incoming, outgoing = nodes[via]
    first, check, api = available_ports(3, udp=True)
    config = {
        "mixed-port": check, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
        "listeners": [{"name": "hop", "listen": LOOPBACK, "port": first, **incoming, "udp": True}],
        "rules": ["MATCH,DIRECT"],
    }
    proxy = {"name": "First", **outgoing, "server": LOOPBACK, "port": first, "udp": True}
    return config, proxy, check, api


def observed_ports(api):
    def forwarded(state):
        return {
            int(item["metadata"]["destinationPort"])
            for item in state["connections"] or []
            if item["metadata"]["network"] == "udp" and item["metadata"]["inboundName"] == "hop"
        }

    return forwarded(wait_snapshot(api, forwarded))


def exercise_quic_hop_ports(binary, reference, running_service, socks_address):
    nodes = dialers()
    return {
        f"quic-hop-{proto}-{via}-{mode}": initial_port(
            binary, reference, running_service, socks_address, nodes, proto, via, mode,
        )
        for proto in ("hysteria", "hysteria2")
        for via in ("direct", "socks", "ss", "vmess", "vmess-ws", "vmess-packet", "vmess-xudp", "vless-vision")
        for mode in ("both", "only-ports")
    }


def initial_port(binary, reference, running_service, socks_address, nodes, protocol, via, mode):
    with (
        stream_origin() as ready, udp_socket() as one, udp_socket() as two,
        udp_socket() as client, udp_socket() as target,
    ):
        proxy, = available_ports(1, udp=True)
        p1, p2 = one.getsockname()[1], two.getsockname()[1]
        relay = {
            "name": "Relay", "type": protocol, "server": LOOPBACK, "sni": "local.test",
            "skip-cert-verify": True, "udp": True, "up": 30, "down": 30, "ports": str(p2),
            "auth-str" if protocol == "hysteria" else "password": "loopback",
        }
        if mode == "both":
            relay["port"] = p1
        hop = via != "direct"
        if hop:
            config, node, check, api = first_hop(nodes, via)
            relay["dialer-proxy"] = "First"
        settings = {
            "mixed-port": proxy, "proxies": [node, relay] if hop else [relay],
            "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
        }
        with (
            running_service(reference, json.dumps(config), check) if hop else nullcontext(),
            running_service(binary, json.dumps(settings), proxy),
        ):
            if hop:
                wait_for_controller(api)
                wait_for_stream(check, ready)
            wait_for_stream(proxy, ready)
            client.sendto(bytes(3) + socks_address(*target.getsockname()) + b"probe", (LOOPBACK, proxy))
            ports = observed_ports(api) if hop else set()
            # 端口 0 的判断以首跳控制器实际记录为准。不能把接收超时当成端口 0。
            readable, _, _ = select.select([one, two], [], [], 0.2 if ports == {0} else TIMEOUT)
            names = {p1: "port", p2: "ports", 0: "zero"}
            return {
                "route": sorted(names[p] for p in ports),
                "received": sorted(names[s.getsockname()[1]] for s in readable if s.recv(65535)),
            }


@contextmanager
def session_route(via, nodes, reference, running_service, ping):
    if via == "direct":
        yield [{"name": "First", "type": "direct", "udp": True}], None
        return
    with ExitStack() as stack:
        chain = []
        for index, key in enumerate(("socks", "ss") if via == "socks-ss" else (via,)):
            config, node, check, api = first_hop(nodes, key)
            stack.enter_context(running_service(reference, json.dumps(config), check))
            wait_for_controller(api)
            wait_for_stream(check, ping)
            if index == 0:
                closest = api
            else:
                node["name"] = "Outer"
                chain[0]["dialer-proxy"] = "Outer"
            chain.append(node)
        yield chain, closest


def exercise_quic_hop_sessions(binary, reference, running_service, socks_address):
    nodes = dialers()
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ping:
        root = Path(temporary)
        cert, key = issue_certificate(
            root, certificate_authority(root), "hysteria2-hop",
            "subjectAltName=DNS:hysteria2-hop.test\nextendedKeyUsage=serverAuth\n",
        )
        for via in ("ss", "socks", "vmess", "vmess-xudp", "trojan", "direct", "socks-ss", "vmess-packet"):
            prefix = "quic-hop-session-" + via
            obfs = {"obfs": "salamander", "obfs-password": OBFS_PASSWORD} if via == "socks" else {}
            # 用两个方向都能承载 QUIC 初始包的 1,350 字节 UDP 路径。
            # 不让额外封装后过大的路径探测包影响是否换端口的判断。
            with (
                port_relay(LOOPBACK, preserve_client_port=False, max_payload=1350) as relay,
                session_route(via, nodes, reference, running_service, ping) as (chain, api),
            ):
                upstream, ready, proxy, ports, changed, source_changed, _ = relay
                server = {
                    "mixed-port": ready,
                    "listeners": [{
                        "type": "hysteria2", "name": "Upstream", "listen": LOOPBACK, "port": upstream,
                        "users": {"fixture": PASSWORD}, "certificate": cert.read_text(), "private-key": key.read_text(),
                    } | obfs],
                    "rules": ["MATCH,DIRECT"],
                }
                outbound = {
                    "type": "hysteria2", "name": "Relay", "server": LOOPBACK, "password": PASSWORD,
                    "sni": "hysteria2-hop.test", "skip-cert-verify": True, "hop-interval": "1-2",
                    "ports": ",".join(map(str, ports)), "dialer-proxy": "First",
                } | obfs
                settings = {
                    "mixed-port": proxy, "proxies": [*chain, outbound],
                    "rules": [f"DST-PORT,{ping},DIRECT", "MATCH,Relay"],
                }
                with (
                    running_service(reference, json.dumps(server), ready),
                    running_service(binary, json.dumps(settings), proxy),
                    udp_socket(timeout=TIMEOUT) as client_udp, udp_socket(timeout=TIMEOUT) as origin_udp,
                ):
                    for listener in (ready, proxy):
                        wait_for_stream(listener, ping)
                    addr = socks_address(*origin_udp.getsockname())
                    peer = round_trip(client_udp, proxy, origin_udp, addr, addr)
                    if api is not None:
                        reached = observed_ports(api)
                        assert reached and reached.issubset(ports)
                    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client:
                        results |= probe_hop(client, origin, changed, prefix, wait=13 if via == "vmess" else 32)
                    results[prefix + "-udp"] = round_trip(
                        client_udp, proxy, origin_udp, addr, addr, b"same UDP association",
                    ) == peer
                    results[prefix + "-changed-source"] = source_changed.is_set()
    return results
