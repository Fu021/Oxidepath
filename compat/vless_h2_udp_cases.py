"""将 VLESS 的 HTTP/2 流分别转发到固定版入站，观察同一 UDP 会话的多目标回显。

固定版可能建立两条流，只在其中一条上传并收到数据，客户端仍等不到回包。
仅在 --observe-reference 下允许这种现象。候选端必须完整收发，不能绕过上游。
"""

import argparse
from itertools import product
import json
from pathlib import Path
from queue import Empty
import ssl
import tempfile
from threading import Event

from controller_cases import LOOPBACK, TIMEOUT
from health_cases import health_relay
from http_inbound_cases import forward_relay
from http_outbound_cases import definition
from reload_cases import available_ports
from run import install_reference, running_service, socks_address
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from v2ray_h2_cases import H2TransportRelay
from vmess_cases import UUID


def streams(events):
    opened = {}
    while True:
        try:
            connection, identity, event = events.get_nowait()
        except Empty:
            break
        opened.setdefault((connection, identity), set()).add(event)
    active = [s for s in opened.values() if "upload" in s]
    return {
        "connections": len({connection for connection, _ in opened}),
        "streams": len(opened),
        "both-ways": sum("download" in s for s in active),
    }


def exercise(client, port, tls, trust, encoding, chained, observe):
    proxy, = available_ports(1, udp=True)
    with (
        forward_relay(H2TransportRelay) as edge, health_relay(LOOPBACK) as relay,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as first, udp_socket(timeout=TIMEOUT) as second,
        udp_socket(timeout=1 if observe else TIMEOUT) as sender,
    ):
        edge.upstream, edge.tls = port, tls
        name = "h2.dialer.test" if chained else LOOPBACK
        node = {
            "name": "Last", "type": "vless", "server": name, "port": edge.server_address[1],
            "uuid": UUID, "network": "h2", "udp": True, "packet-encoding": encoding,
            "h2-opts": {"host": ["h2.test"], "path": "/relay"},
        }
        if tls:
            node.update({"tls": True, "servername": "h2.test"})
        nodes = [node]
        if chained:
            node["dialer-proxy"] = "First"
            nodes.append(definition(relay, "First"))
        config = {"mixed-port": proxy, "proxies": nodes, "rules": ["NETWORK,udp,Last", "MATCH,DIRECT"]}
        with running_service(client, json.dumps(config), proxy, environment=trust):
            wait_for_stream(proxy, ready)
            peers = []
            received = 0
            for index, origin in enumerate((first, second, first)):
                address = socks_address(*origin.getsockname())
                seen = Event()
                try:
                    peers.append(round_trip(
                        sender, proxy, origin, address, address, f"h2-{index}".encode(), origin_seen=seen,
                    ))
                except TimeoutError:
                    if not observe:
                        raise
                    break
                finally:
                    received += int(seen.is_set())
            if chained:
                assert relay.requests.get(timeout=TIMEOUT) == ("CONNECT", f"{name}:{edge.server_address[1]}")
            report = streams(edge.requests)
            report.update({"received": received, "replies": len(peers)})
            if not observe:
                assert peers[0] == peers[2], peers
                assert report == {
                    "connections": 1, "streams": 1, "both-ways": 1, "received": 3, "replies": 3,
                }, report
            return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--candidate", type=Path)
    mode.add_argument("--observe-reference", action="store_true")
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        reference = install_reference(args.reference_archive, root, loopback_fixture=True)
        client = root / "mihomo" if args.observe_reference else args.candidate.resolve(strict=True)
        ca = certificate_authority(root)
        cert, key = issue_certificate(root, ca, "h2", "subjectAltName=DNS:h2.test\nextendedKeyUsage=serverAuth\n")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        tls.set_alpn_protocols(["h2"])
        trust = {"SSL_CERT_FILE": str(ca[0])}
        ready, port = available_ports(2, udp=True)
        server = {
            "mixed-port": ready, "rules": ["MATCH,DIRECT"],
            "listeners": [{
                "name": "h2", "type": "vless", "listen": LOOPBACK, "port": port, "allow-insecure": True,
                "users": [{"username": "fixture", "uuid": UUID}],
            }],
        }
        with running_service(reference, json.dumps(server), ready):
            for context, encoding, chained in product((None, tls), ("xudp", "packetaddr"), (False, True)):
                data = exercise(client, port, context, trust, encoding, chained, args.observe_reference)
                print("tls" if context else "plain", encoding, "dialer" if chained else "direct", data, flush=True)


if __name__ == "__main__":
    main()
