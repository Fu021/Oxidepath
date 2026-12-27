"""在回环上用透明中继记录 Shadowsocks 2022 UDP 收发长度。"""
import json

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from socks5_dialer_cases import dialer_nodes
from udp_cases import udp_socket


def exercise_ss2022_datagrams(binary, reference, running_service, socks_address):
    nodes = dialer_nodes()
    results = {}
    for name in ("ss2022-aes-128", "ss2022-aes-256", "ss2022-chacha20"):
        for role, client, server in (("client", binary, reference), ("server", reference, binary)):
            for family, host in (("ipv4", LOOPBACK), ("ipv6", "::1")):
                label = f"datagram-size-{name}-{role}-{family}"
                results[label] = measure(client, server, nodes[name], running_service, socks_address, host)
    return results


def measure(client, server, endpoints, running_service, socks_address, host):
    incoming, outgoing = endpoints
    with (
        stream_origin() as ready, udp_socket(timeout=2) as sender,
        udp_socket(timeout=2) as relay, udp_socket(host, timeout=2) as target,
    ):
        upstream, check, proxy = available_ports(3, udp=True)
        inbound = {
            "mixed-port": check, "listeners": [
                {"name": "In", "listen": LOOPBACK, "port": upstream, **incoming, "udp": True},
            ], "rules": ["MATCH,DIRECT"],
        }
        outbound = {
            "mixed-port": proxy, "proxies": [
                {"name": "Out", "server": LOOPBACK, "port": relay.getsockname()[1], **outgoing, "udp": True},
            ], "rules": ["NETWORK,TCP,DIRECT", "MATCH,Out"],
        }
        with (
            running_service(server, json.dumps(inbound), check),
            running_service(client, json.dumps(outbound), proxy),
        ):
            for port in (check, proxy):
                wait_for_stream(port, ready)
            header = b"\x00\x00\x00" + socks_address(*target.getsockname()[:2])
            sources = set()
            lengths = []
            # 源站原样回送空载荷，连续两个空包和后续普通包都必须送达。
            for body in (b"a", b"", b"", bytes(range(256)) * 3):
                sender.sendto(header + body, (LOOPBACK, proxy))
                packet, source = relay.recvfrom(65535)
                relay.sendto(packet, (LOOPBACK, upstream))
                data, peer = target.recvfrom(65535)
                assert data == body
                target.sendto(data, peer)
                reply, origin = relay.recvfrom(65535)
                assert origin == (LOOPBACK, upstream)
                relay.sendto(reply, source)
                response, via = sender.recvfrom(65535)
                assert via == (LOOPBACK, proxy) and response == header + body
                sources.add((source, peer))
                lengths.append([len(packet), len(reply)])
            return {"lengths": lengths, "same-association": len(sources) == 1}
