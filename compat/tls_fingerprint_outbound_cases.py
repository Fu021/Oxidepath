import base64
import json
from pathlib import Path
import socket
import tempfile
from threading import Thread

from anytls_ech_cases import COVER_NAME, ech_keypair
from anytls_fingerprint_cases import CHROME, FINGERPRINTS, observe_hello
from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD, rejected
from udp_cases import round_trip, udp_socket
from vless_vision_cases import FLOW
from vmess_cases import UUID


SERVER_NAME = "outbound-fp.test"
VISION_UUID = "11111111-2222-3333-4444-555555555555"


def capture_hello(listener, proxy, host, *, ordered=False, ech_id=None):
    captured = {}

    def accept():
        try:
            captured["hello"] = observe_hello(listener, ordered=ordered, ech_id=ech_id)
        except Exception as error:
            captured["error"] = error

    worker = Thread(target=accept, daemon=True)
    worker.start()
    try:
        stream_probe(proxy, host, 1, b"probe", timeout=0.5)
    except (ConnectionError, TimeoutError):
        pass
    worker.join(timeout=TIMEOUT)
    if "error" in captured:
        raise captured["error"]
    return captured["hello"]


def wire_summary(hello, *, ech=False, ordered=False):
    summary = {
        "cipher-suites": hello["cipher-suites"],
        "key-shares": hello["key-shares"],
        "alpn": hello["alpn"],
        "cert-compression": hello["cert-compression"],
    }
    if ech:
        summary["cover-name"] = hello["sni"] == COVER_NAME
        summary["ech-encrypted"] = hello["ech-encrypted"]
    else:
        summary["groups"] = hello["groups"]
        summary["extensions"] = hello["extensions"]
        summary["grease-extension-positions"] = hello["grease-extension-positions"]
        if ordered:
            summary["extension-order"] = hello["extension-order"]
    return summary


def exercise_outbound_tls_fingerprints(binary, reference, running_service, socks_address):
    ech_config, ech_key = ech_keypair(reference)
    config_id = base64.b64decode(ech_config)[6]
    inline_ech = {"enable": True, "config": ech_config}
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as origin,
        stream_origin() as ready,
        udp_socket(timeout=TIMEOUT) as receiver,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "outbound-fp",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        tls_files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        tls_cert = {"certificate": "server.pem", "private-key": "server-key.pem"}
        udp_target = socks_address(*receiver.getsockname())

        # 1. Wire ClientHello observations (separate listening socket per case to avoid retry bleed).
        wire_specs = [
            *(
                (f"trojan-tcp-{fp}", {
                    "type": "trojan", "password": PASSWORD, "sni": SERVER_NAME,
                    "client-fingerprint": fp,
                }, False, fp not in CHROME)
                for fp in FINGERPRINTS
            ),
            ("trojan-ws-chrome", {
                "type": "trojan", "password": PASSWORD, "sni": SERVER_NAME,
                "network": "ws", "ws-opts": {"path": "/ws"}, "client-fingerprint": "chrome",
            }, False, False),
            ("trojan-ws-firefox", {
                "type": "trojan", "password": PASSWORD, "sni": SERVER_NAME,
                "network": "ws", "ws-opts": {"path": "/ws"}, "client-fingerprint": "firefox",
            }, False, True),
            ("trojan-grpc-chrome", {
                "type": "trojan", "password": PASSWORD, "sni": SERVER_NAME,
                "network": "grpc", "grpc-opts": {"grpc-service-name": "Tunnel"},
                "client-fingerprint": "chrome",
            }, False, False),
            ("vmess-ws-chrome", {
                "type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm",
                "tls": True, "servername": SERVER_NAME,
                "network": "ws", "ws-opts": {"path": "/ws"}, "client-fingerprint": "chrome",
            }, False, False),
            ("vless-ws-firefox", {
                "type": "vless", "uuid": UUID, "tls": True, "servername": SERVER_NAME,
                "network": "ws", "ws-opts": {"path": "/ws"}, "client-fingerprint": "firefox",
            }, False, True),
            ("trojan-ech-tcp-chrome", {
                "type": "trojan", "password": PASSWORD, "sni": SERVER_NAME,
                "client-fingerprint": "chrome", "ech-opts": inline_ech,
            }, True, False),
            ("trojan-ech-ws-chrome", {
                "type": "trojan", "password": PASSWORD, "sni": SERVER_NAME,
                "network": "ws", "ws-opts": {"path": "/ws"},
                "client-fingerprint": "chrome", "ech-opts": inline_ech,
            }, True, False),
            ("vmess-ech-ws-chrome", {
                "type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm",
                "tls": True, "servername": SERVER_NAME,
                "network": "ws", "ws-opts": {"path": "/ws"},
                "client-fingerprint": "chrome", "ech-opts": inline_ech,
            }, True, False),
            ("vless-ech-ws-firefox", {
                "type": "vless", "uuid": UUID, "tls": True, "servername": SERVER_NAME,
                "network": "ws", "ws-opts": {"path": "/ws"},
                "client-fingerprint": "firefox", "ech-opts": inline_ech,
            }, True, False),
            ("trojan-ech-grpc-firefox", {
                "type": "trojan", "password": PASSWORD, "sni": SERVER_NAME,
                "network": "grpc", "grpc-opts": {"grpc-service-name": "Tunnel"},
                "client-fingerprint": "firefox", "ech-opts": inline_ech,
            }, True, False),
        ]
        wire_sockets = []
        wire_proxies = []
        try:
            for label, node, _, _ in wire_specs:
                srv = socket.create_server((LOOPBACK, 0))
                srv.settimeout(TIMEOUT)
                wire_sockets.append((label, srv))
                wire_proxies.append(node | {
                    "name": label, "server": LOOPBACK, "port": srv.getsockname()[1],
                })
            proxy, = available_ports(1)
            wire_cfg = {
                "mixed-port": proxy,
                "proxies": wire_proxies,
                "rules": [
                    *(f"DOMAIN,{label}.invalid,{label}" for label, _, _, _ in wire_specs),
                    f"DST-PORT,{ready},DIRECT",
                    "MATCH,REJECT",
                ],
            }
            with running_service(binary, json.dumps(wire_cfg), proxy):
                wait_for_stream(proxy, ready)
                for (label, srv), (_, _, ech, ordered) in zip(wire_sockets, wire_specs):
                    hello = capture_hello(
                        srv, proxy, f"{label}.invalid",
                        ordered=ordered, ech_id=config_id if ech else None,
                    )
                    results[f"outbound-fp-wire-{label}"] = wire_summary(
                        hello, ech=ech, ordered=ordered,
                    )
        finally:
            for _, srv in wire_sockets:
                srv.close()

        # 2. Trojan ordinary TLS forwarding with all fingerprints + random across TCP/WS/gRPC.
        tcp_port, http_port, proxy, upstream_ready = available_ports(4, udp=True)
        trojan_server = {
            "mixed-port": upstream_ready,
            "listeners": [
                {
                    "name": "tcp", "type": "trojan", "listen": LOOPBACK, "port": tcp_port,
                    "users": [{"username": "c", "password": PASSWORD}],
                } | tls_cert,
                {
                    "name": "http", "type": "trojan", "listen": LOOPBACK, "port": http_port,
                    "users": [{"username": "c", "password": PASSWORD}],
                    "ws-path": "/ws", "grpc-service-name": "Tunnel",
                } | tls_cert,
            ],
            "hosts": {"+.invalid": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        trojan_base = {
            "type": "trojan", "server": LOOPBACK, "password": PASSWORD,
            "sni": SERVER_NAME, "udp": True,
        }
        trojan_cases = [
            *(
                (f"tcp-{fp}", trojan_base | {"port": tcp_port, "client-fingerprint": fp})
                for fp in ("chrome", "firefox", "safari", "ios", "edge", "qq", "random")
            ),
            ("ws-chrome", trojan_base | {
                "port": http_port, "network": "ws", "ws-opts": {"path": "/ws"},
                "client-fingerprint": "chrome",
            }),
            ("ws-firefox", trojan_base | {
                "port": http_port, "network": "ws", "ws-opts": {"path": "/ws"},
                "client-fingerprint": "firefox",
            }),
            ("grpc-chrome", trojan_base | {
                "port": http_port, "network": "grpc",
                "grpc-opts": {"grpc-service-name": "Tunnel"}, "client-fingerprint": "chrome",
            }),
            ("grpc-firefox", trojan_base | {
                "port": http_port, "network": "grpc",
                "grpc-opts": {"grpc-service-name": "Tunnel"}, "client-fingerprint": "firefox",
            }),
        ]
        trojan_client = {
            "mixed-port": proxy,
            "proxies": [node | {"name": label} for label, node in trojan_cases],
            "rules": [
                *(f"DOMAIN,{label}.invalid,{label}" for label, _ in trojan_cases),
                f"DST-PORT,{ready},DIRECT",
                "MATCH,tcp-chrome",
            ],
        }
        with (
            running_service(reference, json.dumps(trojan_server), tcp_port, files=tls_files),
            running_service(binary, json.dumps(trojan_client), proxy, environment=trust),
            udp_socket(timeout=TIMEOUT) as sender,
        ):
            wait_for_stream(upstream_ready, ready)
            wait_for_stream(proxy, ready)
            for label, _ in trojan_cases:
                results[f"outbound-fp-trojan-{label}"] = stream_probe(
                    proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                )
            round_trip(sender, proxy, receiver, udp_target, udp_target)
            results["outbound-fp-trojan-udp"] = True

        # 3. ECH + client-fingerprint across Trojan, VMess, and VLESS (TCP/Vision/WS/gRPC).
        for proto in ("trojan", "vmess", "vless"):
            tcp_port, http_port, proxy, upstream_ready = available_ports(4, udp=True)
            ech_tls = tls_cert | {"ech-key": ech_key}
            if proto == "trojan":
                tcp_user = [{"username": "c", "password": PASSWORD}]
                http_user = tcp_user
                base = {
                    "type": "trojan", "server": LOOPBACK, "password": PASSWORD,
                    "sni": SERVER_NAME, "udp": True, "ech-opts": inline_ech,
                }
            elif proto == "vmess":
                tcp_user = [{"username": "c", "uuid": UUID, "alterId": 0}]
                http_user = tcp_user
                base = {
                    "type": "vmess", "server": LOOPBACK, "uuid": UUID, "alterId": 0,
                    "cipher": "aes-128-gcm", "tls": True, "servername": SERVER_NAME,
                    "udp": True, "ech-opts": inline_ech,
                }
            else:
                tcp_user = [
                    {"username": "c", "uuid": UUID},
                    {"username": "v", "uuid": VISION_UUID, "flow": FLOW},
                ]
                http_user = [{"username": "c", "uuid": UUID}]
                base = {
                    "type": "vless", "server": LOOPBACK, "uuid": UUID, "tls": True,
                    "servername": SERVER_NAME, "udp": True, "ech-opts": inline_ech,
                }
            server_cfg = {
                "mixed-port": upstream_ready,
                "listeners": [
                    {
                        "name": "tcp", "type": proto, "listen": LOOPBACK, "port": tcp_port,
                        "users": tcp_user,
                    } | ech_tls,
                    {
                        "name": "http", "type": proto, "listen": LOOPBACK, "port": http_port,
                        "users": http_user, "ws-path": "/ws", "grpc-service-name": "Tunnel",
                    } | ech_tls,
                ],
                "hosts": {"+.invalid": LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            proto_cases = [
                ("tcp-chrome", base | {"port": tcp_port, "client-fingerprint": "chrome"}, True),
                ("tcp-firefox", base | {"port": tcp_port, "client-fingerprint": "firefox"}, True),
                ("ws-chrome", base | {
                    "port": http_port, "network": "ws", "ws-opts": {"path": "/ws"},
                    "client-fingerprint": "chrome",
                }, True),
                ("ws-firefox", base | {
                    "port": http_port, "network": "ws", "ws-opts": {"path": "/ws"},
                    "client-fingerprint": "firefox",
                }, True),
                ("grpc-firefox", base | {
                    "port": http_port, "network": "grpc",
                    "grpc-opts": {"grpc-service-name": "Tunnel"}, "client-fingerprint": "firefox",
                }, True),
                ("tcp-safari-reject", base | {"port": tcp_port, "client-fingerprint": "safari"}, False),
            ]
            if proto == "vless":
                proto_cases.append((
                    "vision-chrome",
                    base | {
                        "port": tcp_port, "uuid": VISION_UUID, "flow": FLOW,
                        "client-fingerprint": "chrome",
                    },
                    True,
                ))
            client_cfg = {
                "mixed-port": proxy,
                "proxies": [node | {"name": label} for label, node, _ in proto_cases],
                "rules": [
                    *(f"DOMAIN,{label}.invalid,{label}" for label, _, _ in proto_cases),
                    f"DST-PORT,{ready},DIRECT",
                    "MATCH,tcp-chrome",
                ],
            }
            with (
                running_service(reference, json.dumps(server_cfg), tcp_port, files=tls_files),
                running_service(binary, json.dumps(client_cfg), proxy, environment=trust),
                udp_socket(timeout=TIMEOUT) as sender,
            ):
                wait_for_stream(upstream_ready, ready)
                wait_for_stream(proxy, ready)
                for label, _, ok in proto_cases:
                    if ok:
                        results[f"outbound-fp-ech-{proto}-{label}"] = stream_probe(
                            proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                        )
                    else:
                        results[f"outbound-fp-ech-{proto}-{label}"] = rejected(
                            proxy, f"{label}.invalid", origin,
                        )
                round_trip(sender, proxy, receiver, udp_target, udp_target)
                results[f"outbound-fp-ech-{proto}-udp"] = True
    return results
