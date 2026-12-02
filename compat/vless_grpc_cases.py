import json
from pathlib import Path
import tempfile

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_cases import UUID


def accepts_wrong_service(proxy, origin):
    try:
        return stream_probe(proxy, "vless-grpc-wrong.invalid", origin, b"wrong service", timeout=1)
    except (ConnectionError, TimeoutError):
        return False


def exercise_vless_grpc(client, server, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin("::1") as origin6, udp_socket() as first, udp_socket("::1") as second,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-grpc",
            "subjectAltName=DNS:vless-grpc.test\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        for name, service, grpc_options in (
            ("default", "GunService", {}),
            ("named", "Oxidepath", {"grpc-opts": {"grpc-service-name": "Oxidepath"}}),
            ("path", "/custom/tunnel", {"grpc-opts": {"grpc-service-name": "/custom/tunnel"}}),
        ):
            for secure in (False, True):
                upstream, proxy = available_ports(2, udp=True)
                security = (
                    {"certificate": certificate.read_text(), "private-key": key.read_text()}
                    if secure else {"allow-insecure": True}
                )
                config = {
                    "listeners": [{
                        "name": "server", "type": "vless", "listen": LOOPBACK, "port": upstream,
                        "users": [{"uuid": UUID}], "grpc-service-name": service,
                    } | security],
                    "hosts": {
                        "vless-grpc-target.invalid": LOOPBACK,
                        "vless-grpc-wrong.invalid": LOOPBACK,
                        "vless-grpc-ws.invalid": LOOPBACK,
                    },
                    "rules": ["IN-NAME,server,DIRECT", "MATCH,REJECT"],
                }
                node = {
                    "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
                    "uuid": UUID, "network": "grpc", "tls": secure, "udp": True,
                    "servername": "vless-grpc.test",
                }
                if name == "path":
                    node["packet-encoding"] = "packetaddr"
                upstream_config = {
                    "mixed-port": proxy,
                    "proxies": [node | grpc_options, node | {
                        "name": "WrongService", "grpc-opts": {"grpc-service-name": "/wrong/tunnel"},
                    }],
                    "rules": ["DOMAIN,vless-grpc-wrong.invalid,WrongService", "MATCH,Relay"],
                }
                if name == "named":
                    config["listeners"][0]["ws-path"] = "/vless"
                    upstream_config["proxies"].append(node | {
                        "name": "WebSocket", "network": "ws", "ws-opts": {"path": "/vless"},
                    })
                    upstream_config["rules"].insert(0, "DOMAIN,vless-grpc-ws.invalid,WebSocket")
                transport = "tls" if secure else "clear"
                prefix = f"{name}-{transport}"
                with (
                    running_service(server, json.dumps(config), upstream),
                    running_service(
                        client, json.dumps(upstream_config), proxy,
                        environment=trust if secure else None,
                    ),
                    udp_socket() as udp,
                ):
                    wait_for_stream(proxy, origin)
                    results[f"{prefix}-tcp"] = stream_probe(
                        proxy, "vless-grpc-target.invalid", origin, STREAM_PAYLOAD * 5,
                    )
                    results[f"{prefix}-ipv6"] = stream_probe(proxy, "::1", origin6, b"ipv6")
                    results[f"{prefix}-reject-service"] = not accepts_wrong_service(proxy, origin)
                    if name == "named":
                        results[f"{prefix}-websocket"] = stream_probe(
                            proxy, "vless-grpc-ws.invalid", origin, b"shared listener",
                        )
                    first_address = socks_address(*first.getsockname())
                    second_address = socks_address(*second.getsockname()[:2])
                    peer = wait_for_udp(udp, proxy, first, first_address)
                    peer6 = round_trip(udp, proxy, second, second_address, second_address)
                    results[f"{prefix}-udp"] = (
                        peer6[0] == "::1" and round_trip(
                            udp, proxy, first, first_address, first_address, b"grpc",
                        ) == peer
                    )
    return results
