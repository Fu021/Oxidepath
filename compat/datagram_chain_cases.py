"""在回环上对照 UDP 节点的显式拨号链，分别核对首跳、中继、回包和流量记录。"""

from contextlib import nullcontext
import json

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from dialer_proxy_cases import ready_counters
from hysteria2_hop_cases import port_relay
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from socks5_dialer_cases import dialer_nodes, tracking
from udp_cases import round_trip, udp_socket


def cases():
    for via in (
        "ss", "socks", "ss-uot1", "ss-uot2", "ss2022-aes-128", "ss2022-aes-256", "ss2022-chacha20", "ssr",
        "vmess", "vmess-ws", "vless-vision", "vless-grpc", "vless-xhttp", "trojan",
        "anytls", "tuic", "hysteria2", "snell", "mieru", "trusttunnel",
    ):
        yield via, "ss", "relay"
    for via in ("ss", "socks"):
        for mode in ("disabled", "group", "group-disabled", "disabled-group", "host", "last-host", "middle", "deny"):
            yield via, "ss", mode
        for last in ("ss2022-aes-128", "ss2022-chacha20", "ss-stream", "ssr"):
            yield via, last, "relay"
    for via in ("ss", "socks", "ss-uot1", "vmess"):
        yield via, "ss", "ipv6"
    for via in ("vmess", "ss-uot1", "ssr"):
        yield via, "ssr", "middle"


def exercise_datagram_chain(binary, reference, running_service, socks_address):
    options = dialer_nodes()
    # origin + plain 的 UDP 载荷可由固定版的同方法 Shadowsocks 入站接收。
    incoming, outgoing = options["ss-stream"]
    options["ssr"] = incoming, outgoing | {"type": "ssr", "protocol": "origin", "obfs": "plain"}
    results = {}
    for via, last, mode in cases():
        label = f"datagram-chain-{last}-via-{via}-{mode}"
        results[label] = one_case(binary, reference, running_service, socks_address, options, via, last, mode)
    return results


QUIC_NODES = ("tuic", "hysteria2", "tuic-stream", "tuic-quic", "trusttunnel-h3", "shadowquic")


def quic_cases():
    for last in ("hysteria2", "tuic", "trusttunnel-h3", "shadowquic"):
        for first in (
            "ss", "ss2022-aes-128", "ss-uot2", "vmess", "vless-vision", "trojan",
            "anytls", "hysteria2", "tuic", "socks",
        ):
            yield first, last, "relay"
        for mode in ("middle", "disabled", "group", "group-disabled", "disabled-group", "host", "last-host", "ipv6"):
            yield "ss", last, mode
    for last in ("tuic-stream", "tuic-quic"):
        yield "ss", last, "relay"


def exercise_quic_chain(binary, reference, running_service, socks_address):
    options = dialer_nodes()
    incoming, outgoing = options["tuic"]
    options["tuic-stream"] = incoming, outgoing | {"udp-over-stream": True, "udp-over-stream-version": 2}
    options["tuic-quic"] = incoming, outgoing | {"udp-relay-mode": "quic"}
    incoming, outgoing = options["trusttunnel"]
    options["trusttunnel-h3"] = incoming | {"network": ["tcp", "udp"]}, outgoing | {"quic": True}
    results = {}
    # ShadowQUIC 的本机回退地址只为完成配置，在整组用例期间保留端口。
    with udp_socket() as fallback:
        user = {"username": "u", "password": "lab-password"}
        upstream = {"addr": f"{LOOPBACK}:{fallback.getsockname()[1]}", "sni": "lab.test"}
        options["shadowquic"] = (
            {"type": "shadowquic", "users": [user], "jls-upstream": upstream},
            {"type": "shadowquic", **user, "sni": "lab.test"},
        )
        for via, last, mode in quic_cases():
            label = f"quic-chain-{last}-via-{via}-{mode}"
            results[label] = one_case(binary, reference, running_service, socks_address, options, via, last, mode)
    return results


def quic_counters(controller, relay_port, mid):
    # QUIC 的握手、确认和传输字节数随时序变化。核验目的地址与是否已双向传输。
    state = request(controller, "/connections")["body"]
    rows = []
    for entry in state["connections"] or []:
        meta = entry["metadata"]
        if meta["network"] == "udp" and meta["type"] == "Inner":
            port = ("relay" if meta["destinationPort"] == str(relay_port)
                    else "middle" if meta["destinationPort"] == str(mid) else None)
            rows.append([entry["chains"], meta["destinationIP"], port, meta["remoteDestination"],
                         entry["upload"] > 0, entry["download"] > 0])
    return sorted(rows)


def one_case(binary, reference, running_service, socks_address, options, via, last, mode):
    relay_host = "::1" if mode == "ipv6" else LOOPBACK
    # 固定 QUIC 的双向可用包长。回环 MTU 很大，固定版在探测到 1,409 字节时，
    # 再套上 IPv6 目标和首跳封装可能让回包中断。路径探测另有独立用例。
    path = (port_relay(relay_host, max_payload=1350, single_port=True)
            if last in QUIC_NODES else nullcontext())
    with (
        stream_origin() as ready, stream_origin() if last in QUIC_NODES else nullcontext() as origin,
        udp_socket(timeout=2) as client,
        udp_socket(timeout=2) as target, udp_socket("::1", timeout=2) as target6,
        path as forwarding,
    ):
        first, mid, controller, local, first_check = available_ports(5, dualstack=mode == "ipv6")
        if forwarding is None:
            relay, proxy, relay_check = available_ports(3, dualstack=mode == "ipv6")
            upstream = relay
        else:
            upstream, relay_check, proxy, (relay,), *_ = forwarding
        first_in, first_out = options[via]
        last_in, last_out = options[last]
        forward = [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT"]
        routed = ["NETWORK,UDP,REJECT"] if mode == "deny" else []
        first_config = {
            "mixed-port": first_check, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "listeners": [{"name": "hop", "listen": LOOPBACK, "port": first, **first_in, "udp": True}],
            "rules": forward + routed + ["MATCH,DIRECT"],
        }
        relay_config = {
            "mixed-port": relay_check, "listeners": [
                {"name": "relay", "listen": relay_host, "port": upstream, **last_in, "udp": True},
            ], "rules": ["MATCH,DIRECT"],
        }
        middle = mode == "middle"
        group = mode in ("group", "group-disabled", "disabled-group")
        proxies = [
            {
                "name": "First", "server": "first.test" if mode == "host" else LOOPBACK,
                "port": first, **first_out, "udp": mode not in ("disabled", "group-disabled"),
            },
            {
                "name": "Last", "server": "last.test" if mode == "last-host" else relay_host,
                "port": relay, **last_out, "udp": True,
                "dialer-proxy": "Middle" if middle else "Choose" if group else "First",
            },
        ]
        hop = nullcontext()
        if middle:
            proxies.append({
                "name": "Middle", "type": "socks5", "server": LOOPBACK, "port": mid,
                "udp": True, "dialer-proxy": "First",
            })
            hop = running_service(reference, json.dumps({"mixed-port": mid, "rules": ["MATCH,DIRECT"]}), mid)
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{local}", "secret": SECRET,
            "proxies": proxies, "hosts": {"first.test": LOOPBACK, "last.test": LOOPBACK},
            "rules": forward + ["MATCH,Last"],
            "proxy-groups": [{
                "name": "Choose", "type": "select", "proxies": ["First"], "disable-udp": mode == "disabled-group",
            }] if group else [],
        }
        with (
            hop, running_service(reference, json.dumps(first_config), first_check),
            running_service(reference, json.dumps(relay_config), relay_check),
            running_service(binary, json.dumps(config), proxy),
        ):
            wait_for_controller(controller)
            wait_for_controller(local)
            for port in [first_check, relay_check, proxy]:
                wait_for_stream(port, ready)
            before = ready_counters(local)
            if origin:
                tcp = stream_probe(proxy, LOOPBACK, origin, b"tcp" * 480)
            address = socks_address(*target.getsockname())
            address6 = socks_address(*target6.getsockname()[:2])
            sent = []
            uploaded = downloaded = 0
            # 最后一包大于前三包连同封装的总长度。这样用已收发的明文长度
            # 检查每跳记账进度时，不能误把前三包的上传计数当作全部完成。
            for dst, addr, body in [
                (target, address, b"first"), (target6, address6, b"second"),
                (target, address, b""), (target, address, bytes(range(256)) * 3),
            ]:
                try:
                    src = round_trip(client, proxy, dst, addr, addr, body)
                except TimeoutError:
                    break
                uploaded += len(body)
                downloaded += len(b"echo\x00") + len(body)
                if not sent:
                    original = src
                sent.append(src == original if dst is target else src[0] == "::1")

            def via_expected(state):
                return any(
                    c["metadata"]["network"] == "udp"
                    and c["metadata"]["destinationPort"] == str(mid if middle else relay)
                    for c in state["connections"] or []
                )

            controller_state = (wait_snapshot(controller, via_expected) if sent
                                else request(controller, "/connections")["body"])
            result = {"echo": sent, "via": via_expected(controller_state)}
            if origin:
                result.update(tcp=tcp, inner=quic_counters(local, relay, mid))
            elif sent or mode == "deny":
                result.update(tracking(local, before, relay, mid, uploaded, reply_bytes=downloaded))
            return result
