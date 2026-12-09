import base64
import json
import socket
import ssl
import tempfile
from pathlib import Path

from anytls_ech_cases import COVER_NAME, ech_dns, ech_keypair
from anytls_fingerprint_cases import request_hello
from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import rejected
from udp_cases import round_trip, udp_socket
from vless_vision_cases import FLOW, SERVER_NAME, inner_tls_round_trip, tls_origin
from vmess_cases import UUID


PRIVATE_NAME = "v2ray-ech.test"
QUERY_NAME = "v2ray-ech-config.test"
TARGET = "v2ray-ech-origin.invalid"
TRANSPORTS = (
    ("tcp", "tcp", {}, {}),
    ("ws", "ws", {"ws-path": "/ech"}, {"ws-opts": {"path": "/ech"}}),
    ("http-upgrade", "ws", {"ws-path": "/ech"}, {
        "ws-opts": {"path": "/ech", "v2ray-http-upgrade": True},
    }),
    ("http-upgrade-fast-open", "ws", {"ws-path": "/ech"}, {
        "ws-opts": {
            "path": "/ech", "v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True,
        },
    }),
    ("grpc", "grpc", {"grpc-service-name": "Tunnel"}, {
        "grpc-opts": {"grpc-service-name": "Tunnel"},
    }),
    ("http", "http", {}, {}),
    ("h2", "h2", {}, {}),
)


def exercise_v2ray_ech(binary, reference, running_service, check_config, socks_address):
    config, ech_key = ech_keypair(reference)
    foreign, _ = ech_keypair(reference)
    config_id = base64.b64decode(config)[6]
    inline = {"enable": True, "config": config}
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as receiver,
        ech_dns(PRIVATE_NAME, config, PRIVATE_NAME) as primary,
        ech_dns(QUERY_NAME, config, PRIVATE_NAME) as override,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "v2ray-ech",
            f"subjectAltName=DNS:{PRIVATE_NAME},DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        udp_target = socks_address(*receiver.getsockname())
        for protocol, extras in (
            ("vmess", {"alterId": 0, "cipher": "aes-128-gcm"}),
            ("vless", {}),
        ):
            transports = TRANSPORTS
            if protocol == "vless":
                transports += (("vision", "tcp", {}, {"flow": FLOW}),)
            for name, network, server_options, client_options in transports:
                prefix = f"{protocol}-ech-{name}"
                node = {
                    "name": "Relay", "type": protocol, "server": LOOPBACK,
                    "uuid": UUID, "network": network, "tls": True, "servername": PRIVATE_NAME,
                    "udp": True, "ech-opts": inline,
                } | extras | client_options
                rules = [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]
                with socket.create_server((LOOPBACK, 0)) as wire:
                    wire.settimeout(TIMEOUT)
                    wire_proxy, = available_ports(1, udp=True)
                    wire_node = node | {"port": wire.getsockname()[1]}
                    wire_client = {"mixed-port": wire_proxy, "proxies": [wire_node], "rules": rules}
                    with running_service(binary, json.dumps(wire_client), wire_proxy):
                        wait_for_stream(wire_proxy, ready)
                        hello = request_hello(
                            wire, wire_proxy, socks_address, ordered=False, ech_id=config_id,
                        )
                        results[f"{prefix}-outer"] = {
                            "cover-sni": hello["sni"] == COVER_NAME,
                            "encrypted": hello["ech-encrypted"], "alpn": hello["alpn"],
                        }
                if network in ("http", "h2"):
                    continue
                upstream, proxy, upstream_ready = available_ports(3, udp=True)
                node["port"] = upstream
                client = {"mixed-port": proxy, "proxies": [node], "rules": rules}
                user = {"username": "fixture", "uuid": UUID}
                if name == "vision":
                    user["flow"] = FLOW
                listener = {
                    "name": "Server", "type": protocol, "listen": LOOPBACK, "port": upstream,
                    "users": [user], "certificate": certificate.read_text(),
                    "private-key": key.read_text(), "ech-key": ech_key,
                } | server_options
                server = {
                    "log-level": "debug", "listeners": [listener], "hosts": {TARGET: LOOPBACK},
                    "mixed-port": upstream_ready,
                    "rules": ["MATCH,DIRECT"],
                }
                with running_service(reference, json.dumps(server), upstream) as upstream_directory:
                    # The reference binds named listeners before enabling its tunnel.
                    wait_for_stream(upstream_ready, ready)
                    with (
                        running_service(binary, json.dumps(client), proxy, environment=trust),
                        udp_socket(timeout=TIMEOUT) as sender,
                    ):
                        wait_for_stream(proxy, ready)
                        results[f"{prefix}-tcp"] = stream_probe(proxy, TARGET, origin, b"ech")
                        round_trip(sender, proxy, receiver, udp_target, udp_target)
                        results[f"{prefix}-udp"] = True
                        if name == "vision":
                            log = upstream_directory / "proxy.log"
                            with tls_origin(certificate, key) as inner:
                                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                                    label = f"{prefix}-inner-{version.name}"
                                    start = log.stat().st_size
                                    results[label] = inner_tls_round_trip(proxy, inner, authority[0], version)
                                    with log.open("rb") as trace:
                                        trace.seek(start)
                                        messages = trace.read()
                                    results[f"{label}-direct"] = {
                                        side: f"XTLS Vision direct {side} start".encode() in messages
                                        for side in ("read", "write")
                                    }
                    wrong = node | {"ech-opts": {"enable": True, "config": foreign}}
                    with running_service(binary, json.dumps(client | {"proxies": [wrong]}), proxy, environment=trust):
                        wait_for_stream(proxy, ready)
                        results[f"{prefix}-wrong-key"] = rejected(proxy, TARGET, origin)
                    if name != "tcp":
                        continue
                    for label, dns, query_name, ech in (
                        ("dns", primary, PRIVATE_NAME, {"enable": True}),
                        ("dns-override", override, QUERY_NAME, {
                            "enable": True, "query-server-name": QUERY_NAME,
                        }),
                    ):
                        dns_node = node | {"ech-opts": ech}
                        dns_client = client | {
                            "dns": {"enable": True, "nameserver": [f"udp://{LOOPBACK}:{dns.server_address[1]}"]},
                            "proxies": [dns_node],
                        }
                        previous = dns.queries["udp", f"{query_name}.", 65]
                        with running_service(binary, json.dumps(dns_client), proxy, environment=trust):
                            wait_for_stream(proxy, ready)
                            results[f"{prefix}-{label}"] = stream_probe(proxy, TARGET, origin, b"dns")
                        results[f"{prefix}-{label}-query"] = dns.queries["udp", f"{query_name}.", 65] > previous
                for label, enabled, ech in (
                    ("tls-disabled", False, inline),
                    ("tls-disabled-invalid-ech", False, {"enable": True, "config": "invalid!"}),
                    ("tls-enabled-invalid-ech", True, {"enable": True, "config": "invalid!"}),
                ):
                    selected = node | {"tls": enabled, "ech-opts": ech}
                    results[f"{protocol}-ech-config-{label}"] = check_config(
                        binary, json.dumps({"proxies": [selected]}),
                    )
                plain_listener = {
                    name: value for name, value in listener.items()
                    if name not in ("certificate", "private-key", "ech-key")
                }
                if protocol == "vless":
                    plain_listener["allow-insecure"] = True
                with (
                    running_service(reference, json.dumps(server | {"listeners": [plain_listener]}), upstream),
                    running_service(binary, json.dumps(client | {"proxies": [node | {"tls": False}]}), proxy),
                ):
                    wait_for_stream(upstream_ready, ready)
                    wait_for_stream(proxy, ready)
                    results[f"{protocol}-ech-tls-disabled-tcp"] = stream_probe(
                        proxy, TARGET, origin, b"plain",
                    )
    return results
