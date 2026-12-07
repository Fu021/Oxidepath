import json
from pathlib import Path
import socket
import tempfile

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_inbound_cases import PASSWORD
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_grpc_cases import accepts_wrong_service
from vless_websocket_inbound_cases import http_status


SNI = "trojan-transport.test"


def exercise_trojan_transport_inbound(binary, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as origin,
        stream_origin("::1") as origin6,
        udp_socket() as first,
        udp_socket() as second,
        udp_socket("::1") as target6,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan-transport",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        tls_files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        tls_security = {"certificate": "server.pem", "private-key": "server-key.pem"}
        first_address = socks_address(*first.getsockname())
        second_address = socks_address(*second.getsockname())
        ipv6_address = socks_address(*target6.getsockname()[:2])

        # 1. Plaintext WebSocket path matching & query string status checks.
        upstream, = available_ports(1)
        plain_config = {
            "listeners": [{
                "name": "server", "type": "trojan", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "client", "password": PASSWORD}],
                "ws-path": "/trojan", "allow-insecure": True,
            }],
            "rules": ["IN-NAME,server,DIRECT", "MATCH,REJECT"],
        }
        with running_service(binary, json.dumps(plain_config), upstream):
            results["trojan-inbound-ws-wrong-path"] = http_status(upstream, "/wrong")
            results["trojan-inbound-ws-query"] = http_status(upstream, "/trojan?a=b")

        # 2. TLS WebSocket / HTTP Upgrade / Fast Open / Early Data (TCP + UDP + metadata).
        upstream, proxy, controller = available_ports(3, udp=True)
        ws_server_config = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "listeners": [{
                "name": "ws-server", "type": "trojan", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "ws-user", "password": PASSWORD}],
                "ws-path": "/trojan",
            } | tls_security],
            "hosts": {
                "trojan-ws.invalid": LOOPBACK,
                "trojan-upgrade.invalid": LOOPBACK,
                "trojan-fast-open.invalid": LOOPBACK,
                "trojan-early-data.invalid": LOOPBACK,
                "trojan-split-early-data.invalid": LOOPBACK,
            },
            "rules": ["IN-NAME,ws-server,DIRECT", "MATCH,REJECT"],
        }
        base_ws_node = {
            "type": "trojan", "server": LOOPBACK, "port": upstream,
            "password": PASSWORD, "sni": SNI, "network": "ws", "udp": True,
        }
        ws_modes = (
            ("ws", "trojan-ws.invalid", "/trojan?mode=standard", {}),
            ("upgrade", "trojan-upgrade.invalid", "/trojan?mode=raw", {"v2ray-http-upgrade": True}),
            ("fast-open", "trojan-fast-open.invalid", "/trojan?mode=fast", {
                "v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True,
            }),
            ("early-data", "trojan-early-data.invalid", "/trojan?ed=2048", {}),
            ("split-early-data", "trojan-split-early-data.invalid", "/trojan?ed=8", {}),
        )
        ws_client_config = {
            "mixed-port": proxy,
            "proxies": [
                base_ws_node | {
                    "name": mode,
                    "ws-opts": {"path": path, "headers": {"Host": SNI}} | extra,
                }
                for mode, _, path, extra in ws_modes
            ],
            "rules": [
                *(f"DOMAIN,{host},{mode}" for mode, host, _, _ in ws_modes),
                f"DST-PORT,{origin},DIRECT",
                "MATCH,ws",
            ],
        }
        with (
            running_service(binary, json.dumps(ws_server_config), upstream, files=tls_files),
            running_service(reference, json.dumps(ws_client_config), proxy, environment=trust),
            udp_socket() as udp_client,
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, origin)
            for mode, host, _, _ in ws_modes:
                results[f"trojan-inbound-wss-{mode}"] = stream_probe(
                    proxy, host, origin, STREAM_PAYLOAD,
                )
            results["trojan-inbound-wss-ipv6"] = stream_probe(proxy, "::1", origin6, b"ipv6-ws")
            peer = wait_for_udp(udp_client, proxy, first, first_address)
            results["trojan-inbound-wss-udp-multitarget"] = (
                round_trip(udp_client, proxy, second, second_address, second_address) == peer
            )
            results["trojan-inbound-wss-udp-ipv6"] = (
                round_trip(udp_client, proxy, target6, ipv6_address, ipv6_address)[0] == "::1"
            )
            results["trojan-inbound-wss-udp-empty"] = (
                round_trip(udp_client, proxy, first, first_address, first_address, b"") == peer
            )
            with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as hold:
                with hold.makefile("rb") as stream:
                    target = f"trojan-ws.invalid:{origin}"
                    hold.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                    while stream.readline() not in (b"", b"\r\n"):
                        pass
                    hold.sendall(b"meta")
                    assert stream.read(4) == b"meta"
                    connections = request(controller, "/connections")["body"]["connections"] or []
                    fields = ("type", "network", "inboundName", "inboundUser")
                    results["trojan-inbound-wss-metadata"] = [
                        list(entry)
                        for entry in sorted({
                            tuple(item["metadata"][field] for field in fields)
                            for item in connections
                            if item["metadata"]["inboundName"] == "ws-server"
                        })
                    ]

        # 3. TLS gRPC (default GunService, named + shared ws-path, custom path).
        for name, service, grpc_options, shared_ws in (
            ("default", "GunService", {}, False),
            ("named", "Oxidepath", {"grpc-opts": {"grpc-service-name": "Oxidepath"}}, True),
            ("path", "/custom/tunnel", {"grpc-opts": {"grpc-service-name": "/custom/tunnel"}}, False),
        ):
            upstream, proxy = available_ports(2, udp=True)
            listener = {
                "name": "grpc-server", "type": "trojan", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "grpc-user", "password": PASSWORD}],
                "grpc-service-name": service,
            } | tls_security
            if shared_ws:
                listener["ws-path"] = "/trojan"
            server_config = {
                "listeners": [listener],
                "hosts": {
                    "trojan-grpc-target.invalid": LOOPBACK,
                    "vless-grpc-wrong.invalid": LOOPBACK,
                    "trojan-grpc-ws.invalid": LOOPBACK,
                },
                "rules": ["IN-NAME,grpc-server,DIRECT", "MATCH,REJECT"],
            }
            node = {
                "name": "Relay", "type": "trojan", "server": LOOPBACK, "port": upstream,
                "password": PASSWORD, "sni": SNI, "network": "grpc", "udp": True,
            }
            client_config = {
                "mixed-port": proxy,
                "proxies": [
                    node | grpc_options,
                    node | {
                        "name": "WrongService",
                        "grpc-opts": {"grpc-service-name": "/wrong/tunnel"},
                    },
                ],
                "rules": ["DOMAIN,vless-grpc-wrong.invalid,WrongService", "MATCH,Relay"],
            }
            if shared_ws:
                client_config["proxies"].append(node | {
                    "name": "WebSocket", "network": "ws",
                    "ws-opts": {"path": "/trojan", "headers": {"Host": SNI}},
                })
                client_config["rules"].insert(0, "DOMAIN,trojan-grpc-ws.invalid,WebSocket")
            prefix = f"trojan-inbound-grpc-{name}"
            with (
                running_service(binary, json.dumps(server_config), upstream, files=tls_files),
                running_service(reference, json.dumps(client_config), proxy, environment=trust),
                udp_socket() as udp,
            ):
                wait_for_stream(proxy, origin)
                results[f"{prefix}-tcp"] = stream_probe(
                    proxy, "trojan-grpc-target.invalid", origin, STREAM_PAYLOAD * 5,
                )
                results[f"{prefix}-ipv6"] = stream_probe(proxy, "::1", origin6, b"ipv6-grpc")
                results[f"{prefix}-reject-service"] = not accepts_wrong_service(proxy, origin)
                if shared_ws:
                    results[f"{prefix}-websocket"] = stream_probe(
                        proxy, "trojan-grpc-ws.invalid", origin, b"shared listener",
                    )
                peer = wait_for_udp(udp, proxy, first, first_address)
                peer6 = round_trip(udp, proxy, target6, ipv6_address, ipv6_address)
                results[f"{prefix}-udp"] = (
                    peer6[0] == "::1"
                    and round_trip(udp, proxy, second, second_address, second_address) == peer
                    and round_trip(udp, proxy, first, first_address, first_address, b"") == peer
                )
    return results
