"""Loopback MASQUE CONNECT-IP carried by HTTP/3 datagrams."""

import json
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, request
from masque_l4_cases import key_material
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from trusttunnel_wire_cases import collect, recorder
from udp_cases import udp_socket


TARGET = "ip-destination.masque.invalid"


def exercise_masque_quic(binary, masque_ip_fixture, running_service, check_config, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        cert, key, private, public, _, _ = key_material(Path(temp))

        def node(port, /, **options):
            return {
                "name": "IP", "type": "masque", "network": "h3",
                "server": LOOPBACK, "port": port, "ip": "192.0.2.1/24",
                "private-key": private, "public-key": public, "udp": True,
                "uri": "https://connect.masque.invalid/path?value=1",
            } | options

        for label, options in (
            ("h3", {}), ("default-network", {"network": ""}),
            ("missing-local", {"ip": ""}), ("bad-local", {"ip": "invalid"}),
            ("no-prefix", {"ip": "192.0.2.1"}), ("ipv6-only", {"ip": "", "ipv6": "2001:db8::1"}),
        ):
            results[f"masque-quic-config-{label}"] = check_config(binary, json.dumps({"proxies": [node(443, **options)]}))

        for family, remote, prefix, options in (
            ("ipv4", "192.0.2.2", 24, {}),
            ("ipv6", "2001:db8::2", 64, {"ip": "", "ipv6": "2001:db8::1/64", "network": ""}),
        ):
            with (
                recorder(masque_ip_fixture, cert, key, f"{remote}/{prefix}") as (upstream, records),
                udp_socket(timeout=4) as sender,
            ):
                proxy, controller = available_ports(2, udp=True)
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET, "proxies": [node(upstream, **options)], "hosts": {TARGET: remote},
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,IP"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    view = request(controller, "/proxies/IP")["body"]
                    results[f"masque-quic-{family}-view"] = {field: view.get(field) for field in ("type", "udp", "uot")}
                    results[f"masque-quic-{family}-tcp"] = [
                        stream_probe(proxy, TARGET, 8766, b"quic-ip" * 100, greeting=b"connect-ip"),
                        stream_probe(proxy, remote, 8766, b"write-half-close", greeting=b"connect-ip", half_close=True),
                    ]
                    address = socks_address(remote, 8767)
                    for payload in (b"capsule", b"", bytes(800)):
                        sender.sendto(b"\0\0\0" + address + payload, (LOOPBACK, proxy))
                        response, peer = sender.recvfrom(65535)
                        assert peer == (LOOPBACK, proxy)
                        assert response == b"\0\0\0" + address + b"echo" + payload
                    results[f"masque-quic-{family}-udp"] = True
                    observed = collect(records)
                    results[f"masque-quic-{family}-wire"] = [item for item in observed if "frame" in item]
                    results[f"masque-quic-{family}-sources"] = {
                        "tcp": sorted({item["tcp-source"] for item in observed if "tcp-source" in item}),
                        "udp": sorted({item["udp-source"] for item in observed if "udp-source" in item}),
                        "udp-sizes": sorted({item["payload-size"] for item in observed if "payload-size" in item}),
                    }

        remote = "192.0.2.2"
        address = socks_address(remote, 8767)
        with (
            recorder(masque_ip_fixture, cert, key, f"{remote}/24") as (upstream, records),
            udp_socket(timeout=3) as old_udp,
            udp_socket(timeout=3) as new_udp,
        ):
            proxy, = available_ports(1, udp=True)
            config = {
                "mixed-port": proxy, "proxies": [node(upstream)],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,IP"],
            }
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                results["masque-quic-h3-reconnect-before-tcp"] = stream_probe(
                    proxy, remote, 8766, b"before", greeting=b"connect-ip",
                )
                old_udp.sendto(b"\0\0\0" + address + b"u1", (LOOPBACK, proxy))
                results["masque-quic-h3-reconnect-before-udp"] = (
                    old_udp.recvfrom(65535)[0] == b"\0\0\0" + address + b"echou1"
                )
                old_udp.sendto(b"\0\0\0" + address + b"__close_tunnel__", (LOOPBACK, proxy))
                time.sleep(0.4)
                results["masque-quic-h3-reconnect-after-tcp"] = stream_probe(
                    proxy, remote, 8766, b"after", greeting=b"connect-ip",
                )
                new_udp.sendto(b"\0\0\0" + address + b"u2", (LOOPBACK, proxy))
                results["masque-quic-h3-reconnect-after-new-udp"] = (
                    new_udp.recvfrom(65535)[0] == b"\0\0\0" + address + b"echou2"
                )
                old_udp.sendto(b"\0\0\0" + address + b"u3", (LOOPBACK, proxy))
                results["masque-quic-h3-reconnect-after-old-udp"] = (
                    old_udp.recvfrom(65535)[0] == b"\0\0\0" + address + b"echou3"
                )
                observed = collect(records)
                results["masque-quic-h3-reconnect-tunnels"] = sum(
                    1 for item in observed if item.get("frame") == "HEADERS"
                )
    return results
