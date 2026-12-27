"""Observation of the transport and payload through MASQUE dialer-proxy."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from masque_l4_cases import key_material
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from socks5_dialer_cases import dialer_nodes
from trusttunnel_wire_cases import recorder
from udp_cases import udp_socket


TARGET = "dialed.masque.invalid"
SERVER = "upstream.masque.invalid"


def exercise_masque_dialer(binary, reference, masque_ip_fixture, trusttunnel_fixture, running_service, socks_address):
    results = {}
    nodes = dialer_nodes()
    with TemporaryDirectory() as temp, stream_origin() as ready:
        cert, key, private, public, _, client_pub = key_material(Path(temp))
        for label, network, dialer, fixture, argument, inside, outer in (
            ("h2-http", "h2", "http", masque_ip_fixture, "192.0.2.2/24", "192.0.2.2", "tcp"),
            ("h2-socks", "h2", "socks5", masque_ip_fixture, "192.0.2.2/24", "192.0.2.2", "tcp"),
            ("h3-socks", "h3", "socks5", masque_ip_fixture, "192.0.2.2/24", "192.0.2.2", "udp"),
            ("l4-socks", "h3-l4proxy", "socks5", trusttunnel_fixture, client_pub, "127.0.0.8", "udp"),
            *((f"h3-{via}", "h3", via, masque_ip_fixture, "192.0.2.2/24", "192.0.2.2", "udp")
              for via in ("ss-uot2", "trojan", "anytls", "tuic", "hysteria2")),
            *((f"l4-{via}", "h3-l4proxy", via, trusttunnel_fixture, client_pub, "127.0.0.8", "udp")
              for via in ("ss-uot2", "trojan", "anytls", "tuic", "hysteria2")),
        ):
            with recorder(fixture, cert, key, argument) as (endpoint, _), udp_socket(timeout=3) as udp:
                check, first, first_api, proxy, api = available_ports(5, udp=True)
                first_config = {
                    "mixed-port": first, "external-controller": f"{LOOPBACK}:{first_api}",
                    "secret": SECRET, "hosts": {SERVER: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                if dialer in ("http", "socks5"):
                    check = first
                    node = {"type": dialer}
                else:
                    incoming, node = nodes[dialer]
                    first_config["mixed-port"] = check
                    first_config["listeners"] = [
                        {"name": "hop", "listen": LOOPBACK, "port": first, **incoming, "udp": True},
                    ]
                client = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                    "hosts": {SERVER: LOOPBACK, TARGET: inside},
                    "proxies": [
                        {"name": "First", **node, "server": LOOPBACK, "port": first, "udp": True},
                        {
                            "name": "Masque", "type": "masque", "network": network,
                            "server": SERVER, "port": endpoint, "udp": True, "ip": "192.0.2.1/24",
                            "private-key": private, "public-key": public, "dialer-proxy": "Hop",
                        },
                    ],
                    "proxy-groups": [{"name": "Hop", "type": "select", "proxies": ["First"]}],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Masque"],
                }
                case = f"masque-dialer-{label}"
                with (
                    running_service(reference, json.dumps(first_config), check),
                    running_service(binary, json.dumps(client), proxy),
                ):
                    wait_for_controller(first_api)
                    wait_for_controller(api)
                    wait_for_stream(check, ready)
                    wait_for_stream(proxy, ready)
                    l4 = network == "h3-l4proxy"
                    greeting = b"" if l4 else b"connect-ip"
                    results[case + "-tcp"] = stream_probe(proxy, TARGET, 8766, b"chained-transport", greeting=greeting)
                    if not l4:
                        address = socks_address(inside, 8767)
                        udp.sendto(b"\0\0\0" + address + b"chained-udp", (LOOPBACK, proxy))
                        try:
                            results[case + "-udp"] = udp.recvfrom(65535) == (
                                b"\0\0\0" + address + b"echochained-udp", (LOOPBACK, proxy),
                            )
                        except TimeoutError:
                            results[case + "-udp"] = False

                    def uses_dialer(state):
                        return any(
                            entry["metadata"]["network"] == outer
                            and entry["metadata"]["destinationPort"] == str(endpoint)
                            and (check == first or entry["metadata"]["inboundName"] == "hop")
                            for entry in state["connections"] or []
                        )

                    wait_snapshot(first_api, uses_dialer)
                    results[case + "-outer"] = outer
                    results[case + "-controller"] = request(api, "/proxies/Masque")["body"].get("dialer-proxy")
    return results
