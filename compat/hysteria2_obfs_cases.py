import json
from pathlib import Path
import tempfile

from controller_cases import LOOPBACK
from hysteria2_cases import PASSWORD, rejects
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp


OBFS_PASSWORD = "hysteria2-fixture"


def exercise_hysteria2_obfs(client, reference, running_service, socks_address, check_config, *, server_binary=None):
    results = {}
    node = {
        "name": "Relay", "type": "hysteria2", "server": LOOPBACK,
        "port": 443, "password": PASSWORD, "sni": "hy2-obfs.test",
    }
    for label, options in (
        ("missing-password", {"obfs": "salamander"}),
        ("unknown", {"obfs": "unknown", "obfs-password": OBFS_PASSWORD}),
        ("unused-password", {"obfs-password": OBFS_PASSWORD}),
        ("invalid-gecko-range", {
            "obfs": "gecko", "obfs-password": OBFS_PASSWORD,
            "obfs-min-packet-size": 800, "obfs-max-packet-size": 600,
        }),
        ("salamander-ignores-range", {
            "obfs": "salamander", "obfs-password": OBFS_PASSWORD,
            "obfs-min-packet-size": -1,
        }),
    ):
        results[f"hysteria2-obfs-config-{label}"] = check_config(
            client, json.dumps({"proxies": [node | options]}),
        )
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        udp_socket() as target, udp_socket() as udp,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "hy2-obfs",
            "subjectAltName=DNS:hy2-obfs.test\nextendedKeyUsage=serverAuth\n",
        )
        for name, options in (
            ("salamander", {}),
            ("gecko", {"obfs-min-packet-size": 256, "obfs-max-packet-size": 700}),
        ):
            upstream, ready, proxy = available_ports(3, udp=True)
            obfs = {"obfs": name, "obfs-password": OBFS_PASSWORD} | options
            server = {
                "mixed-port": ready,
                "listeners": [{
                    "name": "upstream", "type": "hysteria2", "listen": LOOPBACK, "port": upstream,
                    "users": {"test": PASSWORD}, "certificate": certificate.read_text(),
                    "private-key": key.read_text(),
                } | obfs],
                "hosts": {"only-upstream.invalid": LOOPBACK, "wrong-obfs.invalid": LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            relay = node | obfs | {"port": upstream, "udp-mtu": 600, "udp": name == "gecko"}
            config = {
                "mixed-port": proxy,
                "proxies": [relay, relay | {"name": "Wrong", "obfs-password": "incorrect"}],
                "rules": ["DOMAIN,wrong-obfs.invalid,Wrong", "MATCH,Relay"],
            }
            with (
                running_service(server_binary or reference, json.dumps(server), ready),
                running_service(
                    client, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority[0])},
                ),
            ):
                wait_for_stream(proxy, origin)
                prefix = f"hysteria2-obfs-{name}"
                results[f"{prefix}-tcp"] = stream_probe(
                    proxy, "only-upstream.invalid", origin, STREAM_PAYLOAD * 6,
                )
                address = socks_address(*target.getsockname())
                peer = wait_for_udp(udp, proxy, target, address)
                results[f"{prefix}-udp-fragmented"] = (
                    round_trip(udp, proxy, target, address, address, bytes(range(250)) * 12) == peer
                )
                results[f"{prefix}-reject-password"] = rejects(proxy, "wrong-obfs.invalid", origin)
    return results
