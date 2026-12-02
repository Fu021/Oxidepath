import base64
import json
import socket
import tempfile
from pathlib import Path

from anytls_ech_cases import COVER_NAME, ech_dns, ech_keypair
from anytls_fingerprint_cases import request_hello
from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD, rejected
from udp_cases import round_trip, udp_socket


PRIVATE_NAME = "trojan-ech.test"
QUERY_NAME = "trojan-ech-config.test"
TARGET = "trojan-ech-origin.invalid"
TRANSPORTS = (
    ("tcp", {}, {}),
    ("ws", {"ws-path": "/trojan-ech"}, {"ws-opts": {"path": "/trojan-ech"}}),
    ("grpc", {"grpc-service-name": "Tunnel"}, {"grpc-opts": {"grpc-service-name": "Tunnel"}}),
)


def exercise_trojan_ech(binary, reference, running_service, check_config, socks_address):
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
            directory, authority, "trojan-ech",
            f"subjectAltName=DNS:{PRIVATE_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        environment = {"SSL_CERT_FILE": str(authority[0])}
        udp_target = socks_address(*receiver.getsockname())
        for transport, listener_options, node_options in TRANSPORTS:
            upstream, proxy = available_ports(2, udp=True)
            listener = {
                "name": "Server", "type": "trojan", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "client", "password": PASSWORD}],
                "certificate": certificate.read_text(), "private-key": key.read_text(),
                "ech-key": ech_key,
            } | listener_options
            node = {
                "name": "Relay", "type": "trojan", "server": LOOPBACK, "port": upstream,
                "password": PASSWORD, "sni": PRIVATE_NAME, "network": transport, "udp": True,
            } | node_options
            server = {
                "listeners": [listener],
                "hosts": {TARGET: LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            client = {
                "mixed-port": proxy, "proxies": [node | {"ech-opts": inline}],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            prefix = f"trojan-ech-{transport}"
            with socket.create_server((LOOPBACK, 0)) as wire:
                wire.settimeout(TIMEOUT)
                wire_node = node | {"port": wire.getsockname()[1], "ech-opts": inline}
                wire_config = client | {"proxies": [wire_node]}
                with running_service(binary, json.dumps(wire_config), proxy):
                    wait_for_stream(proxy, ready)
                    hello = request_hello(
                        wire, proxy, socks_address, ordered=False, ech_id=config_id,
                    )
                    results[f"{prefix}-outer"] = {
                        "cover-name": hello["sni"] == COVER_NAME,
                        "ech-encrypted": hello["ech-encrypted"],
                    }
            with running_service(reference, json.dumps(server), upstream):
                with (
                    running_service(binary, json.dumps(client), proxy, environment=environment),
                    udp_socket(timeout=TIMEOUT) as sender,
                ):
                    wait_for_stream(proxy, ready)
                    results[f"{prefix}-tcp"] = stream_probe(
                        proxy, TARGET, origin, bytes(range(256)) * 64,
                    )
                    round_trip(sender, proxy, receiver, udp_target, udp_target)
                    results[f"{prefix}-udp"] = True
                bad_config = {"enable": True, "config": foreign}
                bad_client = client | {"proxies": [node | {"ech-opts": bad_config}]}
                with running_service(binary, json.dumps(bad_client), proxy, environment=environment):
                    wait_for_stream(proxy, ready)
                    results[f"{prefix}-wrong-key"] = rejected(proxy, TARGET, origin)
                if transport != "tcp":
                    continue
                for name, ech in (
                    ("disabled", {"enable": False, "config": "invalid!"}),
                    ("invalid-base64", {"enable": True, "config": "invalid!"}),
                    ("malformed", {"enable": True, "config": "AAE="}),
                ):
                    selected = node | {"ech-opts": ech}
                    results[f"trojan-ech-config-{name}"] = check_config(
                        binary, json.dumps({"proxies": [selected]}),
                    )
                for label, dns_server, ech in (
                    ("default", primary, {"enable": True}),
                    ("override", override, {"enable": True, "query-server-name": QUERY_NAME}),
                ):
                    dns = {
                        "enable": True,
                        "nameserver": [f"udp://{LOOPBACK}:{dns_server.server_address[1]}"],
                    }
                    dns_client = client | {"dns": dns, "proxies": [node | {"ech-opts": ech}]}
                    with running_service(binary, json.dumps(dns_client), proxy, environment=environment):
                        wait_for_stream(proxy, ready)
                        results[f"trojan-ech-dns-{label}"] = stream_probe(proxy, TARGET, origin, b"dns")
                results["trojan-ech-dns-query-private-name"] = (
                    primary.queries["udp", f"{PRIVATE_NAME}.", 65] > 0
                )
                results["trojan-ech-dns-query-override"] = (
                    override.queries["udp", f"{QUERY_NAME}.", 65] > 0
                )
    return results
