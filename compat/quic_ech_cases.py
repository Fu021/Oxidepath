import json
from pathlib import Path
import tempfile

from anytls_cases import rejects
from anytls_ech_cases import ech_dns, ech_keypair
from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tuic_cases import UUID
from udp_cases import udp_socket, wait_for_udp


PRIVATE_NAME = "quic-ech.test"
QUERY_NAME = "quic-ech-override.test"
UPSTREAM_NAME = "quic-ech-upstream.test"
PASSWORD = "quic-ech-fixture"


def exercise_quic_ech(binary, reference, running_service, check_config, socks_address):
    ech_config, ech_key = ech_keypair(reference)
    other_config, _ = ech_keypair(reference)
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin() as ready, udp_socket() as datagram, udp_socket() as client,
        ech_dns(QUERY_NAME, ech_config, UPSTREAM_NAME) as dns,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "quic-ech",
            f"subjectAltName=DNS:{PRIVATE_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        hysteria, tuic, control, proxy = available_ports(4, udp=True)
        server = {
            "listen": LOOPBACK, "certificate": certificate.read_text(),
            "private-key": key.read_text(), "ech-key": ech_key,
        }
        variants = {
            "inline": {"enable": True, "config": ech_config},
            "dns": {"enable": True, "query-server-name": QUERY_NAME},
            "disabled": {"enable": False, "config": "invalid!"},
            "wrong-key": {"enable": True, "config": other_config},
            "malformed-list": {"enable": True, "config": "AAE="},
        }
        hosts = {f"{variant}.quic-ech.invalid": LOOPBACK for variant in variants}
        server_config = {
            "mixed-port": control,
            "listeners": [
                server | {"name": "hy2", "type": "hysteria2", "port": hysteria,
                          "users": {"test": PASSWORD}},
                server | {"name": "tuic", "type": "tuic", "port": tuic,
                          "users": {UUID: PASSWORD}},
            ],
            "hosts": hosts,
            "rules": ["MATCH,DIRECT"],
        }
        dns_url = f"udp://{LOOPBACK}:{dns.server_address[1]}"
        with running_service(reference, json.dumps(server_config), control):
            for protocol, port, auth in (
                ("hysteria2", hysteria, {}), ("tuic", tuic, {"uuid": UUID}),
            ):
                node = {
                    "type": protocol, "server": LOOPBACK, "port": port,
                    "sni": PRIVATE_NAME, "password": PASSWORD,
                } | auth
                for label, settings in (
                    ("inline", variants["inline"]),
                    ("invalid-base64", {"enable": True, "config": "invalid!"}),
                    ("malformed-list", variants["malformed-list"]),
                ):
                    results[f"{protocol}-ech-config-{label}"] = check_config(
                        binary, json.dumps({"proxies": [node | {
                            "name": "Relay", "ech-opts": settings,
                        }]}),
                    )
                udp_port = datagram.getsockname()[1]
                config = {
                    "mixed-port": proxy,
                    "dns": {"enable": True, "nameserver": [dns_url],
                            "proxy-server-nameserver": [dns_url]},
                    "proxies": [
                        node | {"name": label, "ech-opts": settings}
                        | ({"server": UPSTREAM_NAME} if label == "dns" else {})
                        for label, settings in variants.items()
                    ],
                    "rules": [f"DOMAIN,{label}.quic-ech.invalid,{label}" for label in variants]
                    + [f"DST-PORT,{udp_port},inline", "MATCH,DIRECT"],
                }
                dns_before = dns.queries["udp", f"{QUERY_NAME}.", 65]
                addresses_before = dns.queries["udp", f"{UPSTREAM_NAME}.", 1]
                environment = {"SSL_CERT_FILE": str(authority[0])}
                with running_service(binary, json.dumps(config), proxy, environment=environment):
                    wait_for_stream(proxy, ready)
                    for label in ("inline", "dns", "disabled"):
                        results[f"{protocol}-ech-{label}-tcp"] = stream_probe(
                            proxy, f"{label}.quic-ech.invalid", origin, b"quic-ech",
                        )
                    for label in ("wrong-key", "malformed-list"):
                        results[f"{protocol}-ech-reject-{label}"] = rejects(
                            proxy, f"{label}.quic-ech.invalid", origin,
                        )
                    address = socks_address(LOOPBACK, udp_port)
                    wait_for_udp(client, proxy, datagram, address)
                    results[f"{protocol}-ech-inline-udp"] = True
                results[f"{protocol}-ech-dns-https-query"] = (
                    dns.queries["udp", f"{QUERY_NAME}.", 65] > dns_before
                )
                results[f"{protocol}-ech-dns-address-query"] = (
                    dns.queries["udp", f"{UPSTREAM_NAME}.", 1] > addresses_before
                )
    return results
