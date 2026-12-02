import json
from pathlib import Path
import tempfile

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import START_TIMEOUT, round_trip, udp_socket


PASSWORD = "oxidépath-trojan-transport"
SERVER_NAME = "trojan-transport.test"
TRANSPORTS = (
    ("websocket", "ws", {"ws-path": "/trojan"}, {
        "ws-opts": {"path": "/trojan?route=fixture", "headers": {"Host": SERVER_NAME}},
    }),
    ("websocket-early", "ws", {"ws-path": "/trojan"}, {
        "ws-opts": {"path": "/trojan?ed=1024"},
    }),
    ("http-upgrade", "ws", {"ws-path": "/trojan"}, {
        "ws-opts": {"path": "/trojan", "v2ray-http-upgrade": True},
    }),
    ("http-upgrade-fast-open", "ws", {"ws-path": "/trojan"}, {
        "ws-opts": {
            "path": "/trojan", "v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True,
        },
    }),
    ("grpc", "grpc", {"grpc-service-name": "GunService"}, {}),
    ("grpc-custom", "grpc", {"grpc-service-name": "/custom/tunnel"}, {
        "grpc-opts": {"grpc-service-name": "/custom/tunnel"},
    }),
)


def rejected(proxy, host, address):
    try:
        return not stream_probe(proxy, host, address, b"rejected", timeout=1)
    except (ConnectionError, TimeoutError):
        return True


def exercise_trojan_transports(client, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin("::1") as origin6,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan-transport",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        for name, network, server_options, client_options in TRANSPORTS:
            upstream, proxy = available_ports(2, udp=True)
            listener = {
                "name": "Server", "type": "trojan", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "client", "password": PASSWORD}],
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            } | server_options
            node = {
                "name": "Relay", "type": "trojan", "server": LOOPBACK, "port": upstream,
                "password": PASSWORD, "sni": SERVER_NAME, "network": network, "udp": True,
            } | client_options
            target = "trojan-transport-origin.invalid"
            wrong_password = "trojan-transport-auth.invalid"
            wrong_transport = "trojan-transport-route.invalid"
            wrong_sni = "trojan-transport-sni.invalid"
            route_options = (
                {"grpc-opts": {"grpc-service-name": "/other/service"}}
                if network == "grpc" else {"ws-opts": {"path": "/other"}}
            )
            configuration = {
                "mixed-port": proxy,
                "proxies": [
                    node,
                    node | {"name": "WrongPassword", "password": "invalid"},
                    node | route_options | {"name": "WrongRoute"},
                    node | {"name": "WrongSni", "sni": "other.test"},
                ],
                "rules": [
                    f"DOMAIN,{wrong_password},WrongPassword",
                    f"DOMAIN,{wrong_transport},WrongRoute",
                    f"DOMAIN,{wrong_sni},WrongSni",
                    "MATCH,Relay",
                ],
            }
            server = {
                "listeners": [listener],
                "hosts": {host: LOOPBACK for host in (target, wrong_password, wrong_transport, wrong_sni)},
                "rules": ["IN-NAME,Server,DIRECT", "MATCH,REJECT"],
            }
            with (
                running_service(reference, json.dumps(server), upstream),
                running_service(client, json.dumps(configuration), proxy, environment=trust),
                udp_socket(timeout=START_TIMEOUT) as sender,
                udp_socket(timeout=START_TIMEOUT) as first,
                udp_socket("::1", timeout=START_TIMEOUT) as second,
            ):
                wait_for_stream(proxy, origin)
                prefix = f"trojan-{name}"
                results[f"{prefix}-tcp-domain"] = stream_probe(proxy, target, origin, STREAM_PAYLOAD)
                results[f"{prefix}-tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"ipv6")
                results[f"{prefix}-reject-password"] = rejected(proxy, wrong_password, origin)
                results[f"{prefix}-reject-sni"] = rejected(proxy, wrong_sni, origin)
                results[f"{prefix}-reject-route"] = rejected(proxy, wrong_transport, origin)
                first_addr = socks_address(*first.getsockname())
                second_addr = socks_address(*second.getsockname()[:2])
                peer = round_trip(sender, proxy, first, first_addr, first_addr)
                results[f"{prefix}-udp-empty"] = round_trip(
                    sender, proxy, first, first_addr, first_addr, payload=b"",
                ) == peer
                results[f"{prefix}-udp-ipv6"] = round_trip(
                    sender, proxy, second, second_addr, second_addr,
                )[0] == "::1"
    return results
