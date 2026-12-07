import json
from pathlib import Path
import ssl
import tempfile

from anytls_shadowtls_cases import OUTER_PASSWORD, SERVER_NAME, handshake_origin
from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD, rejected
from udp_cases import START_TIMEOUT, round_trip, udp_socket
from vmess_cases import UUID


def exercise_transport_shadowtls(binary, reference, running_service, check_config, socks_address):
    results = {}
    trojan_base = {
        "name": "Relay", "type": "trojan", "server": LOOPBACK, "port": 443,
        "password": PASSWORD, "sni": SERVER_NAME,
    }
    vmess_base = {
        "name": "Relay", "type": "vmess", "server": LOOPBACK, "port": 443,
        "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm", "servername": SERVER_NAME,
    }
    vless_base = {
        "name": "Relay", "type": "vless", "server": LOOPBACK, "port": 443,
        "uuid": UUID, "servername": SERVER_NAME,
    }
    for label, node in (
        ("trojan-v2", trojan_base | {"shadow-tls-opts": {"version": 2, "password": OUTER_PASSWORD}}),
        ("trojan-default-v2", trojan_base | {"shadow-tls-opts": {"password": OUTER_PASSWORD}}),
        ("trojan-bad-version", trojan_base | {"shadow-tls-opts": {"version": 4, "password": OUTER_PASSWORD}}),
        ("trojan-reality-conflict", trojan_base | {
            "client-fingerprint": "chrome",
            "shadow-tls-opts": {"version": 3, "password": OUTER_PASSWORD},
            "reality-opts": {"public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
        }),
        ("vmess-tls-false", vmess_base | {
            "tls": False, "shadow-tls-opts": {"version": 2, "password": OUTER_PASSWORD},
        }),
        ("vless-tls-false", vless_base | {
            "tls": False, "shadow-tls-opts": {"version": 2, "password": OUTER_PASSWORD},
        }),
        ("vless-tls-true", vless_base | {
            "tls": True, "shadow-tls-opts": {"version": 3, "password": OUTER_PASSWORD},
        }),
    ):
        results[f"transport-shadowtls-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [node]}),
        )

    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as origin,
        stream_origin() as ready,
        udp_socket(timeout=START_TIMEOUT) as receiver,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "transport-shadowtls",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        udp_target = socks_address(*receiver.getsockname())

        with (
            handshake_origin(certificate, key, ssl.TLSVersion.TLSv1_2) as tls12_handshake,
            handshake_origin(certificate, key, ssl.TLSVersion.TLSv1_3) as tls13_handshake,
        ):
            for proto in ("trojan", "vmess", "vless"):
                v1_port, v2_port, v3_port, http_v3_port, proxy = available_ports(5, udp=True)
                if proto == "trojan":
                    users = [{"username": "c", "password": PASSWORD}]
                    base = {
                        "type": "trojan", "server": LOOPBACK, "password": PASSWORD,
                        "sni": SERVER_NAME, "udp": True,
                    }
                elif proto == "vmess":
                    users = [{"username": "c", "uuid": UUID, "alterId": 0}]
                    base = {
                        "type": "vmess", "server": LOOPBACK, "uuid": UUID, "alterId": 0,
                        "cipher": "aes-128-gcm", "tls": True, "servername": SERVER_NAME, "udp": True,
                    }
                else:
                    users = [{"username": "c", "uuid": UUID}]
                    base = {
                        "type": "vless", "server": LOOPBACK, "uuid": UUID, "tls": True,
                        "servername": SERVER_NAME, "udp": True,
                    }
                server_cfg = {
                    "listeners": [
                        {
                            "name": "v1", "type": proto, "listen": LOOPBACK, "port": v1_port,
                            "users": users,
                            "shadow-tls": {
                                "enable": True, "version": 1,
                                "handshake": {"dest": f"{LOOPBACK}:{tls12_handshake}"},
                            },
                        },
                        {
                            "name": "v2", "type": proto, "listen": LOOPBACK, "port": v2_port,
                            "users": users,
                            "shadow-tls": {
                                "enable": True, "version": 2, "password": OUTER_PASSWORD,
                                "handshake": {"dest": f"{LOOPBACK}:{tls13_handshake}"},
                            },
                        },
                        {
                            "name": "v3", "type": proto, "listen": LOOPBACK, "port": v3_port,
                            "users": users,
                            "shadow-tls": {
                                "enable": True, "version": 3,
                                "users": [{"name": "u", "password": OUTER_PASSWORD}],
                                "handshake": {"dest": f"{LOOPBACK}:{tls13_handshake}"},
                            },
                        },
                        {
                            "name": "http-v3", "type": proto, "listen": LOOPBACK, "port": http_v3_port,
                            "users": users, "ws-path": "/stls", "grpc-service-name": "Tunnel",
                            "shadow-tls": {
                                "enable": True, "version": 3,
                                "users": [{"name": "u", "password": OUTER_PASSWORD}],
                                "handshake": {"dest": f"{LOOPBACK}:{tls13_handshake}"},
                            },
                        },
                    ],
                    "hosts": {"+.invalid": LOOPBACK},
                    "rules": ["MATCH,DIRECT"],
                }
                cases = [
                    ("v1", base | {"port": v1_port, "shadow-tls-opts": {"version": 1}}, True),
                    ("v2-chrome", base | {
                        "port": v2_port, "client-fingerprint": "chrome",
                        "shadow-tls-opts": {"password": OUTER_PASSWORD},
                    }, True),
                    ("v2-wrong", base | {
                        "port": v2_port, "shadow-tls-opts": {"version": 2, "password": "wrong"},
                    }, False),
                    ("v3", base | {
                        "port": v3_port, "shadow-tls-opts": {"version": 3, "password": OUTER_PASSWORD},
                    }, True),
                    ("v3-firefox", base | {
                        "port": v3_port, "client-fingerprint": "firefox",
                        "shadow-tls-opts": {"version": 3, "password": OUTER_PASSWORD},
                    }, True),
                    ("v3-ws", base | {
                        "port": http_v3_port, "network": "ws", "ws-opts": {"path": "/stls"},
                        "shadow-tls-opts": {"version": 3, "password": OUTER_PASSWORD},
                    }, True),
                    ("v3-grpc", base | {
                        "port": http_v3_port, "network": "grpc",
                        "grpc-opts": {"grpc-service-name": "Tunnel"},
                        "shadow-tls-opts": {"version": 3, "password": OUTER_PASSWORD},
                    }, True),
                    ("v3-wrong", base | {
                        "port": v3_port, "shadow-tls-opts": {"version": 3, "password": "wrong"},
                    }, False),
                ]
                client_cfg = {
                    "mixed-port": proxy,
                    "proxies": [node | {"name": label} for label, node, _ in cases],
                    "rules": [
                        *(f"DOMAIN,{label}.invalid,{label}" for label, _, _ in cases),
                        f"DST-PORT,{ready},DIRECT",
                        "MATCH,v3",
                    ],
                }
                with (
                    running_service(reference, json.dumps(server_cfg), v1_port),
                    running_service(binary, json.dumps(client_cfg), proxy, environment=trust),
                    udp_socket(timeout=START_TIMEOUT) as sender,
                ):
                    wait_for_stream(proxy, ready)
                    for label, _, ok in cases:
                        if ok:
                            results[f"transport-shadowtls-{proto}-{label}"] = stream_probe(
                                proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                            )
                        else:
                            results[f"transport-shadowtls-{proto}-{label}"] = rejected(
                                proxy, f"{label}.invalid", origin,
                            )
                    peer = round_trip(sender, proxy, receiver, udp_target, udp_target)
                    results[f"transport-shadowtls-{proto}-udp"] = (
                        round_trip(sender, proxy, receiver, udp_target, udp_target, b"stls udp") == peer
                    )
    return results
