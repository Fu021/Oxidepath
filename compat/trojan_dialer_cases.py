import json
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, request
from health_cases import health_relay
from http_outbound_cases import definition
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_inbound_cases import PASSWORD, SNI
from udp_cases import round_trip, udp_socket


def exercise_dialer_proxy_trojan(binary, reference, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan-dialer",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        trust = {"SSL_CERT_FILE": str(authority[0])}
        for label, listen, options in (
            ("tcp", {}, {}),
            ("wss-fingerprint", {"ws-path": "/trojan"}, {
                "network": "ws", "client-fingerprint": "chrome",
                "ws-opts": {"path": "/trojan", "headers": {"Host": SNI}},
            }),
            ("grpc", {"grpc-service-name": "Oxidepath"}, {
                "network": "grpc", "grpc-opts": {"grpc-service-name": "Oxidepath"},
            }),
        ):
            with (
                health_relay(LOOPBACK) as relay, udp_socket(timeout=3) as target,
                udp_socket(timeout=3) as sender,
            ):
                upstream, proxy, controller = available_ports(3, udp=True)
                node = {
                    "name": "Last", "type": "trojan", "server": "trojan.dialer.test", "port": upstream,
                    "password": PASSWORD, "sni": SNI, "udp": True, "dialer-proxy": "First",
                } | options
                listener = {
                    "name": "Server", "type": "trojan", "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": "client", "password": PASSWORD}],
                    "certificate": "server.pem", "private-key": "server-key.pem",
                } | listen
                config = {
                    "mixed-port": proxy, "secret": SECRET, "external-controller": f"{LOOPBACK}:{controller}",
                    "proxies": [definition(relay, "First"), node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
                }
                server = {
                    "listeners": [listener], "hosts": {"remote.dialer.test": LOOPBACK},
                    "rules": ["MATCH,DIRECT"],
                }
                with (
                    running_service(reference, json.dumps(server), upstream, files=files),
                    running_service(binary, json.dumps(config), proxy, environment=trust),
                ):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    tcp = stream_probe(proxy, "remote.dialer.test", origin, b"trojan" * 300)
                    request_tcp = relay.requests.get(timeout=2) if tcp else None
                    address = socks_address(*target.getsockname())
                    peer = round_trip(sender, proxy, target, address, address)
                    connect = ("CONNECT", f"trojan.dialer.test:{upstream}")
                    results[f"dialer-proxy-trojan-{label}"] = {
                        "tcp": tcp, "tcp-via-dialer": request_tcp == connect,
                        "udp-empty-same-session": round_trip(sender, proxy, target, address, address, b"") == peer,
                        "udp-new-transport": not relay.requests.empty(),
                        "dialer": request(controller, "/proxies/Last")["body"]["dialer-proxy"],
                    }
    return results
