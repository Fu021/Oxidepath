"""DNS over CONNECT-IP with isolated IPv4 and IPv6 nameservers."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK
from hysteria2_cases import rejects
from masque_l4_cases import key_material
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from trusttunnel_wire_cases import collect, recorder
from udp_cases import udp_socket


HOST = "resolve.masque.invalid"
STATIC = "static.masque.invalid"


def exercise_masque_dns(binary, masque_ip_fixture, running_service, check_config, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        cert, key, private, public, _, _ = key_material(Path(temp))
        base = {
            "name": "IP", "type": "masque", "network": "h2",
            "server": LOOPBACK, "port": 443, "ip": "192.0.2.1/24",
            "private-key": private, "public-key": public, "udp": True,
            "remote-dns-resolve": True, "ip-version": "ipv4",
        }
        for label, options in (
            ("bad-url", {"dns": ["udp://["]}),
            ("unsupported-scheme", {"dns": ["ftp://192.0.2.2"]}),
            ("disabled-bad-url", {"dns": ["udp://["], "remote-dns-resolve": False}),
            ("empty", {"dns": []}),
        ):
            results[f"masque-dns-config-{label}"] = check_config(binary, json.dumps({"proxies": [base | options]}))

        for label, remote, prefix, nameserver, options in (
            ("h2-udp", "192.0.2.2", 24, "udp://192.0.2.2:15353", {}),
            ("h2-tcp", "192.0.2.2", 24, "tcp://192.0.2.2:15353", {}),
            ("h3-v6", "2001:db8::2", 64, "udp://[2001:db8::2]:15353", {
                "network": "h3", "ip": "", "ipv6": "2001:db8::1/64", "ip-version": "dual",
            }),
        ):
            with (
                recorder(masque_ip_fixture, cert, key, f"{remote}/{prefix}") as (upstream, records),
                udp_socket(timeout=3) as sender,
            ):
                proxy, = available_ports(1, udp=True)
                node = base | {"port": upstream, "dns": [nameserver]} | options
                config = {
                    "mixed-port": proxy, "proxies": [node], "ipv6": True,
                    "hosts": {STATIC: remote},
                    "dns": {"enable": True, "ipv6": True, "nameserver": ["rcode://name_error"]},
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,IP"],
                }
                case = f"masque-dns-{label}"
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    results[case + "-tcp"] = stream_probe(proxy, HOST, 8766, b"remote-dns", greeting=b"connect-ip")
                    payload = b"remote-dns-udp"
                    sender.sendto(b"\0\0\0" + socks_address(HOST, 8767) + payload, (LOOPBACK, proxy))
                    try:
                        results[case + "-udp"] = sender.recvfrom(65535) == (
                            b"\0\0\0" + socks_address(remote, 8767) + b"echo" + payload, (LOOPBACK, proxy),
                        )
                    except TimeoutError:
                        results[case + "-udp"] = False
                    if label == "h2-udp":
                        results[case + "-nxdomain"] = rejects(proxy, "missing.masque.invalid", 8766)
                        results[case + "-static-host"] = stream_probe(proxy, STATIC, 8766, b"hosts", greeting=b"connect-ip")
                        results[case + "-truncated"] = stream_probe(
                            proxy, "truncated.masque.invalid", 8766, b"dns-tcp-fallback", greeting=b"connect-ip",
                        )
                    queries = sorted({
                        (item["dns"], item["transport"], item["type"]) for item in collect(records) if "dns" in item
                    })
                    results[case + "-queries"] = [list(item) for item in queries]
    return results
