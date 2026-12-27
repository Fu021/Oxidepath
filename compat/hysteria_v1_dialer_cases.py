"""Hysteria v1 经 UDP 拨号代理转发时，检查上游路径和两类业务的实际回显。"""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from hysteria_v1_cases import OBFS, PASSWORD, serve_hysteria_v1
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from socks5_dialer_cases import dialer_nodes
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_hysteria_v1_dialer(binary, reference, server_binary, running_service, socks_address):
    results = {}
    nodes = dialer_nodes()
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, "hysteria-v1",
            "subjectAltName=DNS:hysteria-v1.test\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        for mode, protocol, secret in (
            ("plain", "udp", ""), ("ports", "udp", OBFS), ("wechat", "wechat-video", OBFS),
        ):
            for via in ("ss", "vmess", "socks"):
                incoming, outgoing = nodes[via]
                with udp_socket(timeout=3) as sender, udp_socket(timeout=3) as target:
                    upstream, first, check, first_api, proxy, api = available_ports(6, udp=True)
                    first_config = {
                        "mixed-port": check, "external-controller": f"{LOOPBACK}:{first_api}", "secret": SECRET,
                        "listeners": [{"name": "hop", "listen": LOOPBACK, "port": first, **incoming, "udp": True}],
                        "rules": ["MATCH,DIRECT"],
                    }
                    relay = {
                        "name": "Relay", "type": "hysteria", "server": LOOPBACK,
                        "sni": "hysteria-v1.test", "up": 30, "down": 30, "auth-str": PASSWORD,
                        "dialer-proxy": "Hop", "protocol": protocol, "obfs": secret, "udp": True,
                    }
                    if mode == "ports":
                        # 固定一个端口走跳端口的传输路径。实际换端口由独立用例覆盖。
                        relay["port"] = upstream
                        relay["ports"] = str(upstream)
                    else:
                        relay["port"] = upstream
                    client = {
                        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                        "proxies": [
                            {"name": "First", **outgoing, "server": LOOPBACK, "port": first, "udp": True}, relay,
                        ],
                        "proxy-groups": [{"name": "Hop", "type": "select", "proxies": ["First"]}],
                        "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                    }
                    with (
                        serve_hysteria_v1(server_binary, directory, upstream, cert, key, protocol=protocol, obfs=secret),
                        running_service(reference, json.dumps(first_config), check),
                        running_service(binary, json.dumps(client), proxy, environment=trust),
                    ):
                        wait_for_controller(first_api)
                        wait_for_controller(api)
                        wait_for_stream(check, ready)
                        wait_for_stream(proxy, ready)
                        tcp = stream_probe(proxy, LOOPBACK, origin, b"chained-hysteria")
                        address = socks_address(*target.getsockname())
                        udp = round_trip(sender, proxy, target, address, address, b"echo")[0] == LOOPBACK

                        def via_first(state):
                            return any(
                                c["metadata"]["network"] == "udp"
                                and c["metadata"]["destinationPort"] == str(upstream)
                                and c["metadata"]["inboundName"] == "hop"
                                for c in state["connections"] or []
                            )

                        wait_snapshot(first_api, via_first)
                        results[f"hysteria-v1-dialer-{mode}-{via}"] = {
                            "tcp": tcp, "udp": udp, "outer": "udp",
                            "dialer-proxy": request(api, "/proxies/Relay")["body"].get("dialer-proxy"),
                        }
    return results
