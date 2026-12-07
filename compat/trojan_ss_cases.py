import json
from pathlib import Path
import tempfile

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD, rejected
from udp_cases import START_TIMEOUT, round_trip, udp_socket


SERVER_NAME = "trojan-ss.test"
SS_PASSWORD = "trojan-ss-secret-password"
TARGET = "trojan-ss-origin.invalid"
GREETING = b"ready!"


class GreetingOrigin(StreamingOrigin):
    greeting = GREETING


def exercise_trojan_ss(binary, reference, running_service, check_config, socks_address):
    results = {}
    base_out = {
        "name": "Relay", "type": "trojan", "server": LOOPBACK, "port": 443,
        "password": PASSWORD, "sni": SERVER_NAME,
    }
    for label, ss_opts in (
        ("out-default-method", {"enabled": True, "password": SS_PASSWORD}),
        ("out-disabled-no-password", {"enabled": False}),
        ("out-enabled-no-password", {"enabled": True}),
        ("out-invalid-method", {"enabled": True, "method": "bogus-cipher", "password": SS_PASSWORD}),
        ("out-aead-alias", {"enabled": True, "method": "AEAD_CHACHA20_POLY1305", "password": SS_PASSWORD}),
    ):
        results[f"trojan-ss-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base_out | {"ss-opts": ss_opts}]}),
        )

    base_in = {
        "name": "Server", "type": "trojan", "listen": LOOPBACK, "port": 1443,
        "users": [{"username": "alice", "password": PASSWORD}],
    }
    results["trojan-ss-config-in-default-no-cert"] = check_config(
        binary,
        json.dumps({"listeners": [base_in | {"ss-option": {"enabled": True, "password": SS_PASSWORD}}]}),
    )

    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin(handler=GreetingOrigin) as origin,
        stream_origin() as ready,
        udp_socket(timeout=START_TIMEOUT) as receiver_a,
        udp_socket(timeout=START_TIMEOUT) as receiver_b,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan-ss",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        cert_pem = certificate.read_text()
        key_pem = key.read_text()
        trust = {"SSL_CERT_FILE": str(authority[0])}
        udp_a = socks_address(*receiver_a.getsockname())
        udp_b = socks_address(*receiver_b.getsockname())

        # Helper that runs a full matrix with (client_bin, server_bin)
        def run_matrix(prefix, client_bin, server_bin):
            p_def, p_256, p_chacha, p_ws, p_grpc, proxy = available_ports(6, udp=True)
            tls_fields = {"certificate": cert_pem, "private-key": key_pem}
            server_cfg = {
                "listeners": [
                    {
                        "name": "ss-default", "type": "trojan", "listen": LOOPBACK, "port": p_def,
                        "users": [{"username": "u1", "password": PASSWORD}],
                        "ss-option": {"enabled": True, "password": SS_PASSWORD},
                    } | tls_fields,
                    {
                        "name": "ss-256", "type": "trojan", "listen": LOOPBACK, "port": p_256,
                        "users": [{"username": "u2", "password": PASSWORD}],
                        "ss-option": {"enabled": True, "method": "AES-256-GCM", "password": SS_PASSWORD},
                    } | tls_fields,
                    {
                        "name": "ss-chacha", "type": "trojan", "listen": LOOPBACK, "port": p_chacha,
                        "users": [{"username": "u3", "password": PASSWORD}],
                        "ss-option": {"enabled": True, "method": "chacha20-ietf-poly1305", "password": SS_PASSWORD},
                    } | tls_fields,
                    {
                        "name": "ss-ws", "type": "trojan", "listen": LOOPBACK, "port": p_ws,
                        "users": [{"username": "u4", "password": PASSWORD}],
                        "ws-path": "/trojan-ss-ws",
                        "ss-option": {"enabled": True, "method": "aes-128-gcm", "password": SS_PASSWORD},
                    } | tls_fields,
                    {
                        "name": "ss-grpc", "type": "trojan", "listen": LOOPBACK, "port": p_grpc,
                        "users": [{"username": "u5", "password": PASSWORD}],
                        "grpc-service-name": "TrojanSS",
                        "ss-option": {"enabled": True, "method": "AES-256-GCM", "password": SS_PASSWORD},
                    } | tls_fields,
                ],
                "hosts": {"+.invalid": LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            nodes = [
                ("tcp-default", base_out | {
                    "port": p_def, "udp": True,
                    "ss-opts": {"enabled": True, "password": SS_PASSWORD},
                }),
                ("tcp-aes256", base_out | {
                    "port": p_256, "udp": True,
                    "ss-opts": {"enabled": True, "method": "aes-256-gcm", "password": SS_PASSWORD},
                }),
                ("tcp-chacha-alias", base_out | {
                    "port": p_chacha, "udp": True,
                    "ss-opts": {"enabled": True, "method": "AEAD_CHACHA20_POLY1305", "password": SS_PASSWORD},
                }),
                ("ws", base_out | {
                    "port": p_ws, "udp": True, "network": "ws",
                    "ws-opts": {"path": "/trojan-ss-ws"},
                    "ss-opts": {"enabled": True, "method": "AEAD_AES_128_GCM", "password": SS_PASSWORD},
                }),
                ("ws-httpupgrade", base_out | {
                    "port": p_ws, "udp": True, "network": "ws",
                    "ws-opts": {
                        "path": "/trojan-ss-ws",
                        "v2ray-http-upgrade": True,
                        "v2ray-http-upgrade-fast-open": True,
                    },
                    "ss-opts": {"enabled": True, "method": "AEAD_AES_128_GCM", "password": SS_PASSWORD},
                }),
                ("grpc", base_out | {
                    "port": p_grpc, "udp": True, "network": "grpc",
                    "grpc-opts": {"grpc-service-name": "TrojanSS"},
                    "ss-opts": {"enabled": True, "method": "AES-256-GCM", "password": SS_PASSWORD},
                }),
                ("wrong-ss-password", base_out | {
                    "port": p_def,
                    "ss-opts": {"enabled": True, "password": "wrong-ss-password"},
                }),
                ("missing-ss-opts", base_out | {
                    "port": p_def,
                }),
            ]
            client_cfg = {
                "mixed-port": proxy,
                "proxies": [node | {"name": label} for label, node in nodes],
                "rules": [
                    *(f"DOMAIN,{label}.invalid,{label}" for label, _ in nodes),
                    f"DST-PORT,{ready},DIRECT",
                    f"DST-PORT,{receiver_a.getsockname()[1]},ws",
                    f"DST-PORT,{receiver_b.getsockname()[1]},grpc",
                    "MATCH,tcp-default",
                ],
            }
            with (
                running_service(server_bin, json.dumps(server_cfg), p_def),
                running_service(client_bin, json.dumps(client_cfg), proxy, environment=trust),
                udp_socket(timeout=START_TIMEOUT) as sender_ws,
                udp_socket(timeout=START_TIMEOUT) as sender_grpc,
            ):
                wait_for_stream(proxy, ready)
                for label in ("tcp-default", "tcp-aes256", "tcp-chacha-alias", "ws", "ws-httpupgrade", "grpc"):
                    results[f"{prefix}-{label}-tcp"] = stream_probe(
                        proxy, f"{label}.invalid", origin, STREAM_PAYLOAD, greeting=GREETING,
                    )
                for label in ("wrong-ss-password", "missing-ss-opts"):
                    results[f"{prefix}-{label}-rejected"] = rejected(
                        proxy, f"{label}.invalid", origin,
                    )
                peer_ws = round_trip(sender_ws, proxy, receiver_a, udp_a, udp_a, b"trojan-ss-ws")
                results[f"{prefix}-ws-udp"] = (
                    round_trip(sender_ws, proxy, receiver_a, udp_a, udp_a, b"") == peer_ws
                )
                peer_grpc = round_trip(sender_grpc, proxy, receiver_b, udp_b, udp_b, b"trojan-ss-grpc")
                results[f"{prefix}-grpc-udp"] = (
                    round_trip(sender_grpc, proxy, receiver_b, udp_b, udp_b, b"second") == peer_grpc
                )

        # Outbound: binary client -> reference server
        run_matrix("trojan-ss-out", binary, reference)
        # Inbound: reference client -> binary server
        run_matrix("trojan-ss-in", reference, binary)

    return results
