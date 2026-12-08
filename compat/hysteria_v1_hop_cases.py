import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import time

from controller_cases import LOOPBACK, TIMEOUT
from hysteria2_hop_cases import port_relay, probe_hop
from hysteria_v1_cases import OBFS, PASSWORD, serve_hysteria_v1
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_hysteria_v1_hop(binary, server, running_service, check_config, socks_address):
    base = {
        "type": "hysteria", "name": "Relay", "server": LOOPBACK,
        "sni": "hysteria-v1-hop.test", "up": 30, "down": 30, "auth-str": PASSWORD,
    }
    results = {}
    for label, options in (
        ("missing-port", {}), ("single-port", {"port": 443}),
        ("only-ports", {"ports": "443,8445-8443"}),
        ("numeric-ports", {"ports": 443}),
        ("invalid-ports", {"port": 443, "ports": "not-a-port"}),
        ("short-hop", {"ports": "443", "hop-interval": 1}),
        ("negative-interval", {"ports": "443", "hop-interval": -1}),
    ):
        results[f"hysteria-v1-hop-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | options]}),
        )
    with TemporaryDirectory() as temp, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temp)
        ca = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, ca, "hysteria-v1-hop",
            "subjectAltName=DNS:hysteria-v1-hop.test\nextendedKeyUsage=serverAuth\n",
        )
        for label, protocol, secret in (
            ("plain", "udp", ""), ("xplus", "udp", OBFS), ("wechat", "wechat-video", OBFS),
        ):
            with (
                port_relay(LOOPBACK, preserve_client_port=False) as relay,
                udp_socket(timeout=TIMEOUT) as client_udp,
                udp_socket(timeout=TIMEOUT) as upstream_udp,
            ):
                upstream, _, proxy, ports, changed, changed_client, received = relay
                node = base | {
                    "ports": ",".join(map(str, ports)), "hop-interval": 1, "protocol": protocol, "obfs": secret,
                }
                if label == "wechat":
                    node["port"] = upstream
                config = {
                    "mixed-port": proxy, "proxies": [node],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                prefix = f"hysteria-v1-hop-{label}"
                with (
                    serve_hysteria_v1(server, directory, upstream, certificate, key, protocol=protocol, obfs=secret),
                    running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(ca[0])}),
                ):
                    wait_for_stream(proxy, ready)
                    address = socks_address(*upstream_udp.getsockname())
                    peer = round_trip(client_udp, proxy, upstream_udp, address, address)
                    started = time.monotonic()
                    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client:
                        wait = 2.3 if label == "wechat" else 10
                        results.update(probe_hop(client, origin, changed, prefix, wait=wait))
                    results[f"{prefix}-changed-client-port"] = changed_client.is_set()
                    if label == "wechat":
                        results[f"{prefix}-used-port-list"] = received.is_set()
                    else:
                        results[f"{prefix}-short-interval"] = time.monotonic() - started < 4.5
                    results[f"{prefix}-udp"] = round_trip(client_udp, proxy, upstream_udp, address, address) == peer
    return results
