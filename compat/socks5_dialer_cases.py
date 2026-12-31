"""SOCKS5 UDP 中继经不同拨号代理转发，服务端与各级代理都在回环。"""

from contextlib import nullcontext
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from dialer_proxy_cases import counted_echo, ready_counters, wait_association
from outbound_cases import socks_upstream
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from transport_fixtures import protocols
from udp_cases import udp_socket


def dialer_nodes():
    with TemporaryDirectory() as directory:
        root = Path(directory)
        cert, key = issue_certificate(
            root, certificate_authority(root), "lab",
            "subjectAltName=DNS:lab.test\nextendedKeyUsage=serverAuth\n",
        )
        nodes = protocols(cert.read_text(), key.read_text())
    inbound, outbound = nodes["ss"]
    for version in (1, 2):
        nodes[f"ss-uot{version}"] = inbound, outbound | {
            "udp-over-tcp": True, "udp-over-tcp-version": version,
        }
    return nodes


def exercise_socks5_dialer(binary, reference, running_service, socks_address):
    nodes = dialer_nodes()
    cases = [
        (name, "relay") for name in (
            "ss", "ss2022-aes-128", "ss2022-aes-256", "ss2022-chacha20", "ss-uot1", "ss-uot2",
            "vmess", "vmess-ws", "vless-vision", "vless-grpc", "vless-xhttp", "trojan",
            "anytls", "hysteria2", "tuic", "snell", "mieru", "trusttunnel",
        )
    ]
    cases.extend((name, mode) for name in ("ss", "socks") for mode in (
        "disabled", "group-disabled", "disabled-group", "host", "alternate", "middle",
    ))
    cases.extend([("ss", "group"), ("ss", "deny"), ("ss-uot1", "middle")])
    cases.extend((name, "ipv6") for name in ("ss", "ss-uot1", "ss-uot2", "socks", "vmess"))
    cases.extend((name, mode) for name in ("socks", "ss") for mode in ("burst", "middle-burst"))
    cases.extend((name, mode) for name in ("socks", "ss") for mode in (
        "uplink", "middle-uplink", "host-uplink", "middle-host-uplink",
    ))
    return {
        f"socks5-dialer-{name}-{mode}": relay_case(
            binary, reference, running_service, socks_address, *nodes[name], mode,
        )
        for name, mode in cases
    }


def burst_replies(relay, peer, client, proxy, socks_address):
    # 一次请求后可收到多条来自不同地址的回复。交替使用两种头长，跨过两个 16 包的批次。
    frames = []
    total = 0
    for index in range(37):
        payload = bytes([index]) * index
        host = "::1" if index % 2 else LOOPBACK
        frame = b"\0\0\0" + socks_address(host, 13000 + index) + payload
        relay.sendto(frame, peer)
        frames.append(frame)
        total += len(payload)
    received = []
    for _ in frames:
        try:
            received.append(client.recvfrom(65535))
        except TimeoutError:
            break
    expected = [(frame, (LOOPBACK, proxy)) for frame in frames]
    return {"received": len(received), "exact": sorted(received) == sorted(expected)}, total


def burst_requests(relay, peer, client, proxy, socks_address, mode):
    """在同一来源上反复换目标和端口，检查每一跳的地址、报文顺序和计数。"""
    expected = []
    total = 0
    for index in range(37):
        ip = "::1" if index % 2 else LOOPBACK
        host = ip
        if "host" in mode and index % 3:
            host = "six.test" if index % 2 else "four.test"
        port = 12000 + index
        payload = bytes([index]) * (index * 5)
        client.sendto(b"\0\0\0" + socks_address(host, port) + payload, (LOOPBACK, proxy))
        expected.append(b"\0\0\0" + socks_address(ip, port) + payload)
        total += len(payload)
    request, response = [], []
    for _ in expected:
        try:
            packet, source = relay.recvfrom(65535)
            request.append((packet, source == peer))
            relay.sendto(packet, source)
        except TimeoutError:
            break
    for _ in request:
        try:
            packet, source = client.recvfrom(65535)
            response.append((packet, source == (LOOPBACK, proxy)))
        except TimeoutError:
            break
    sent = [(packet, True) for packet in expected]
    return {
        "requests": len(request), "replies": len(response),
        "ordered": request == sent, "exact": sorted(request) == sorted(response) == sorted(sent),
    }, total


def relay_case(binary, reference, running_service, socks_address, inbound, outbound, mode):
    first, controller, proxy, local, ready_port, mid = available_ports(6, udp=True)
    relay_host = "::1" if mode == "ipv6" else "127.0.0.2"
    with (
        udp_socket(relay_host, timeout=2) as relay, socks_upstream(udp_relay=relay) as upstream,
        stream_origin() as ready, udp_socket(timeout=2) as client,
    ):
        upstream.relay_address = relay_host
        first_config = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "mixed-port": ready_port,
            "listeners": [
                {"name": "transport", "listen": LOOPBACK, "port": first, **inbound, "udp": True},
            ],
            "rules": (["NETWORK,UDP,REJECT"] if mode == "deny" else []) + ["MATCH,DIRECT"],
        }
        middle = mode == "middle" or mode.startswith("middle-")
        via_group = mode in ("group", "group-disabled", "disabled-group")
        proxies = [
            {
                "name": "First", "server": "first.test" if mode == "host" else LOOPBACK,
                "port": first, **outbound, "udp": mode not in ("disabled", "group-disabled"),
            },
            {
                "name": "Last", "type": "socks5", "server": LOOPBACK,
                "port": upstream.server_address[1], "udp": True,
                "dialer-proxy": "Middle" if middle else "Choose" if via_group else "First",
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
            "proxies": proxies, "hosts": {"first.test": LOOPBACK}, "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Last"],
            "proxy-groups": [{
                "name": "Choose", "type": "select", "proxies": ["First"], "disable-udp": mode == "disabled-group",
            }] if via_group else [],
        }
        if mode.endswith("host-uplink"):
            config["hosts"].update({"four.test": LOOPBACK, "six.test": "::1"})
        with (
            hop, running_service(reference, json.dumps(first_config), ready_port),
            running_service(binary, json.dumps(config), proxy),
        ):
            wait_for_controller(controller)
            wait_for_controller(local)
            wait_for_stream(ready_port, ready)
            wait_for_stream(proxy, ready)
            before = ready_counters(local)
            sent, peers, received = [], set(), 0
            for host, payload in ((LOOPBACK, b"first"), ("::1", b""), (LOOPBACK, b"again")):
                packet = b"\0\0\0" + socks_address(host, 12345) + payload
                client.sendto(packet, (LOOPBACK, proxy))
                try:
                    forwarded, peer = relay.recvfrom(65535)
                    peers.add(peer)
                    if mode == "alternate":
                        with udp_socket("127.0.0.3") as other:
                            other.sendto(forwarded, peer)
                    else:
                        relay.sendto(forwarded, peer)
                    returned, source = client.recvfrom(65535)
                except TimeoutError:
                    break
                received += len(payload)
                sent.append(forwarded == returned == packet and source == (LOOPBACK, proxy))
            extra, reply_bytes = {}, None
            if mode.endswith("burst") and sent:
                burst, size = burst_replies(relay, peer, client, proxy, socks_address)
                extra["burst"] = burst
                if burst["exact"]:
                    reply_bytes = received + size
            if mode.endswith("uplink") and sent:
                burst, size = burst_requests(relay, peer, client, proxy, socks_address, mode)
                extra["uplink"] = burst
                if burst["exact"]:
                    received += size
                    reply_bytes = received
            relay_port = relay.getsockname()[1]

            def forwarded_through_first(state):
                return any(
                    c["metadata"]["network"] == "udp"
                    and c["metadata"]["destinationPort"] == str(mid if middle else relay_port)
                    for c in state["connections"] or []
                )

            remote = (wait_snapshot(controller, forwarded_through_first) if sent
                      else request(controller, "/connections")["body"])
            return {
                "datagrams": sent, "control": wait_association(upstream),
                "via": forwarded_through_first(remote), "peers": len(peers),
                **extra, **tracking(local, before, relay_port, mid, received, reply_bytes=reply_bytes),
            }


def tracking(controller, before, relay_port, mid, received, *, reply_bytes=None):
    def udp(state):
        return [c for c in state["connections"] or [] if c["metadata"]["network"] == "udp"]

    def counted(state):
        entries = [c for c in udp(state) if c["metadata"]["type"] == "Inner"]
        if not entries or (received and not counted_echo(state, before, received)):
            return False
        if reply_bytes is None:
            return True
        return state["downloadTotal"] - before["downloadTotal"] >= reply_bytes and all(
            c["upload"] >= received and c["download"] >= reply_bytes for c in entries
        )

    state = wait_snapshot(controller, counted)
    entries = [c for c in udp(state) if c["metadata"]["type"] == "Inner"]
    rows = []
    for c in entries:
        meta = c["metadata"]
        port = ("relay" if meta["destinationPort"] == str(relay_port)
                else "middle" if meta["destinationPort"] == str(mid) else None)
        rows.append([c["chains"], meta["destinationIP"], port, meta["remoteDestination"], c["upload"], c["download"]])
    first = next(c for c in entries if c["chains"][0] == "First")
    close = request(controller, "/connections/" + first["id"], "DELETE")["status"]
    wait_snapshot(controller, lambda snapshot: not udp(snapshot))
    return {
        "inner": sorted(rows), "close": close, "upload": state["uploadTotal"] - before["uploadTotal"],
        "download": state["downloadTotal"] - before["downloadTotal"],
    }
