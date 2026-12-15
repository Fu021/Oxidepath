import base64
import json
from urllib.parse import quote

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import round_trip, udp_socket


def exercise_mierus_links(binary, reference, running_service, socks_address):
    results = {}
    with (
        stream_origin() as ready,
        stream_origin() as origin,
        udp_socket(timeout=TIMEOUT) as udp_echo,
    ):
        tcp_port, udp_port_a, udp_port_b, proxy_port, ctrl_port = available_ports(5)
        # Ensure contiguous range for port-range if possible, or single port-range of 1 port e.g. f"{udp_port_a}-{udp_port_a}"
        udp_range = f"{udp_port_a}-{udp_port_a}"
        user_plain = "alice@sub"
        pass_plain = "p@ss/w:1"
        user_enc = quote(user_plain, safe="")
        pass_enc = quote(pass_plain, safe="")

        server_cfg = {
            "listeners": [
                {
                    "name": "mieru-tcp-in",
                    "type": "mieru",
                    "listen": LOOPBACK,
                    "port": tcp_port,
                    "transport": "TCP",
                    "users": {user_plain: pass_plain},
                },
                {
                    "name": "mieru-udp-in",
                    "type": "mieru",
                    "listen": LOOPBACK,
                    "port": udp_port_a,
                    "transport": "UDP",
                    "users": {user_plain: pass_plain},
                },
            ],
            "rules": ["MATCH,DIRECT"],
        }

        # Plain subscription with:
        # 1. multi-port + multi-protocol expansion with fragment, multiplexing, handshake-mode
        # 2. duplicate name collision (-01 suffix)
        # 3. profile fallback when fragment is absent
        # 4. server fallback when both fragment and profile are absent
        # 5. invalid lines (mismatched port/protocol, missing server, non-integer port) skipped
        lines = [
            (
                f"mierus://{user_enc}:{pass_enc}@{LOOPBACK}"
                f"?port={tcp_port}&protocol=TCP&port={udp_range}&protocol=UDP"
                f"&multiplexing=MULTIPLEXING_HIGH&handshake-mode=HANDSHAKE_NO_WAIT"
                f"#{quote('Edge Node', safe='')}"
            ),
            f"mierus://{user_enc}:{pass_enc}@{LOOPBACK}?port={tcp_port}&protocol=TCP#{quote('Edge Node', safe='')}",
            f"mierus://{user_enc}:{pass_enc}@{LOOPBACK}?port={tcp_port}&protocol=TCP&profile=FromProfile",
            f"mierus://{user_enc}:{pass_enc}@{LOOPBACK}?port={tcp_port}&protocol=TCP",
            f"mierus://{user_enc}:{pass_enc}@{LOOPBACK}?port={tcp_port}&protocol=TCP&protocol=UDP#Mismatch",
            f"mierus://{user_enc}:{pass_enc}@?port={tcp_port}&protocol=TCP#NoHost",
            f"mierus://{user_enc}:{pass_enc}@{LOOPBACK}?port=abc&protocol=TCP#BadPort",
        ]
        plain_sub = "\n".join(lines) + "\n"
        b64_sub = base64.b64encode(
            f"mierus://{user_enc}:{pass_enc}@{LOOPBACK}?port={tcp_port}&protocol=TCP&profile=B64Node\n".encode()
        ).decode()

        tcp_name = f"Edge Node:{tcp_port}/TCP"
        dup_name = f"Edge Node:{tcp_port}/TCP-01"
        udp_name = f"Edge Node:{udp_range}/UDP"
        profile_name = f"FromProfile:{tcp_port}/TCP"
        host_name = f"{LOOPBACK}:{tcp_port}/TCP"
        b64_name = f"B64Node:{tcp_port}/TCP"

        client_cfg = {
            "mixed-port": proxy_port,
            "external-controller": f"{LOOPBACK}:{ctrl_port}",
            "secret": SECRET,
            "proxy-providers": {
                "plain": {"type": "file", "path": "mierus_plain.txt"},
                "b64": {"type": "file", "path": "mierus_b64.txt"},
            },
            "proxy-groups": [
                {"name": "All", "type": "select", "use": ["plain", "b64"]},
            ],
            "hosts": {
                "tcp.test": LOOPBACK,
                "dup.test": LOOPBACK,
                "udp.test": LOOPBACK,
                "b64.test": LOOPBACK,
            },
            "rules": [
                f"DST-PORT,{ready},DIRECT",
                f"DOMAIN,tcp.test,{tcp_name}",
                f"DOMAIN,dup.test,{dup_name}",
                f"DOMAIN,udp.test,{udp_name}",
                f"DOMAIN,b64.test,{b64_name}",
                f"MATCH,{udp_name}",
            ],
        }
        # Note: in mihomo, rules can't reference provider proxies directly unless via proxy-group!
        # Let's use individual select groups or filter per provider proxy so both mihomo and Oxidepath route cleanly.
        client_cfg["proxy-groups"] = [
            {"name": "G-TCP", "type": "select", "use": ["plain"], "filter": f"^Edge Node:{tcp_port}/TCP$"},
            {"name": "G-DUP", "type": "select", "use": ["plain"], "filter": f"^Edge Node:{tcp_port}/TCP-01$"},
            {"name": "G-UDP", "type": "select", "use": ["plain"], "filter": f"^Edge Node:{udp_range}/UDP$"},
            {"name": "G-B64", "type": "select", "use": ["b64"]},
        ]
        client_cfg["rules"] = [
            f"DST-PORT,{ready},DIRECT",
            "DOMAIN,tcp.test,G-TCP",
            "DOMAIN,dup.test,G-DUP",
            "DOMAIN,udp.test,G-UDP",
            "DOMAIN,b64.test,G-B64",
            "MATCH,G-UDP",
        ]

        with (
            running_service(reference, json.dumps(server_cfg), tcp_port),
            running_service(
                binary,
                json.dumps(client_cfg),
                proxy_port,
                files={"mierus_plain.txt": plain_sub, "mierus_b64.txt": b64_sub},
            ),
            udp_socket(timeout=TIMEOUT) as sender,
        ):
            wait_for_controller(ctrl_port)
            wait_for_stream(proxy_port, ready)

            resp_data = request(ctrl_port, "/providers/proxies")
            providers = resp_data.get("body", {}).get("providers", {}) if resp_data.get("status") == 200 else {}

            def norm(name):
                return (
                    name.replace(str(tcp_port), "<tcp>")
                    .replace(udp_range, "<udp-range>")
                )

            plain_nodes = [
                {"name": norm(p["name"]), "type": p["type"], "udp": p["udp"]}
                for p in providers.get("plain", {}).get("proxies", [])
            ]
            b64_nodes = [
                {"name": norm(p["name"]), "type": p["type"], "udp": p["udp"]}
                for p in providers.get("b64", {}).get("proxies", [])
            ]
            results["mierus-sub-plain-nodes"] = plain_nodes
            results["mierus-sub-b64-nodes"] = b64_nodes
            results["mierus-sub-tcp"] = stream_probe(proxy_port, "tcp.test", origin, b"mierus-sub-tcp")
            results["mierus-sub-dup"] = stream_probe(proxy_port, "dup.test", origin, b"mierus-sub-dup")
            results["mierus-sub-b64"] = stream_probe(proxy_port, "b64.test", origin, b"mierus-sub-b64")
            results["mierus-sub-udp-tcp"] = stream_probe(proxy_port, "udp.test", origin, b"mierus-sub-udp-tcp")

            addr = socks_address(*udp_echo.getsockname())
            peer = round_trip(sender, proxy_port, udp_echo, addr, addr, b"mierus-sub-udp-1")
            results["mierus-sub-udp-dgram"] = (
                round_trip(sender, proxy_port, udp_echo, addr, addr, b"mierus-sub-udp-2") == peer
            )

    return results
