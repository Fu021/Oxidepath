import json
from pathlib import Path
import ssl
import tempfile

from anytls_shadowtls_cases import OUTER_PASSWORD, SERVER_NAME, handshake_origin
from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, wait_for_stream
from snell_cases import PSK, SnellOrigin, TARGET_NAME, snell_probe
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import rejected
from udp_cases import START_TIMEOUT, round_trip, udp_socket


def exercise_snell_shadowtls(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {"name": "Relay", "type": "snell", "server": LOOPBACK, "port": 12345, "psk": PSK, "version": 4}
    for label, extra in (
        ("default-v2", {"obfs-opts": {"mode": "shadow-tls", "host": SERVER_NAME, "password": OUTER_PASSWORD}}),
        ("v1", {"obfs-opts": {"mode": "shadow-tls", "version": 1, "host": SERVER_NAME}}),
        ("v3", {"obfs-opts": {"mode": "shadow-tls", "version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD}}),
        ("v6-v3", {
            "version": 6,
            "obfs-opts": {"mode": "shadow-tls", "version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD},
        }),
        ("missing-host", {"obfs-opts": {"mode": "shadow-tls", "version": 2, "password": OUTER_PASSWORD}}),
    ):
        results[f"snell-shadowtls-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | extra]}),
        )

    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin(handler=SnellOrigin) as origin,
        stream_origin() as ready,
        udp_socket(timeout=START_TIMEOUT) as receiver,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "snell-shadowtls",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        udp_target = socks_address(*receiver.getsockname())

        with (
            handshake_origin(certificate, key, ssl.TLSVersion.TLSv1_2) as tls12_handshake,
            handshake_origin(certificate, key, ssl.TLSVersion.TLSv1_3) as tls13_handshake,
        ):
            v1_port, v2_port, v3_port, v6_port, proxy = available_ports(5, udp=True)
            server = {
                "listeners": [
                    {
                        "name": "snell-v1", "type": "snell", "listen": LOOPBACK, "port": v1_port,
                        "psk": PSK, "version": 4, "udp": True,
                        "shadow-tls": {
                            "enable": True, "version": 1,
                            "handshake": {"dest": f"{LOOPBACK}:{tls12_handshake}"},
                        },
                    },
                    {
                        "name": "snell-v2", "type": "snell", "listen": LOOPBACK, "port": v2_port,
                        "psk": PSK, "version": 4, "udp": True,
                        "shadow-tls": {
                            "enable": True, "version": 2, "password": OUTER_PASSWORD,
                            "handshake": {"dest": f"{LOOPBACK}:{tls13_handshake}"},
                        },
                    },
                    {
                        "name": "snell-v3", "type": "snell", "listen": LOOPBACK, "port": v3_port,
                        "psk": PSK, "version": 4, "udp": True,
                        "shadow-tls": {
                            "enable": True, "version": 3,
                            "users": [{"name": "u", "password": OUTER_PASSWORD}],
                            "handshake": {"dest": f"{LOOPBACK}:{tls13_handshake}"},
                        },
                    },
                    {
                        "name": "snell-v6-v3", "type": "snell", "listen": LOOPBACK, "port": v6_port,
                        "psk": PSK, "version": 6, "udp": True,
                        "shadow-tls": {
                            "enable": True, "version": 3,
                            "users": [{"name": "u", "password": OUTER_PASSWORD}],
                            "handshake": {"dest": f"{LOOPBACK}:{tls13_handshake}"},
                        },
                    },
                ],
                "hosts": {"+.invalid": LOOPBACK, TARGET_NAME: LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            cases = [
                ("v1", base | {
                    "port": v1_port, "udp": True,
                    "obfs-opts": {"mode": "shadow-tls", "version": 1, "host": SERVER_NAME},
                }, True),
                ("v2-default", base | {
                    "port": v2_port, "udp": True,
                    "obfs-opts": {"mode": "shadow-tls", "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v2-chrome", base | {
                    "port": v2_port, "udp": True, "client-fingerprint": "chrome",
                    "obfs-opts": {"mode": "shadow-tls", "version": 2, "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v2-wrong-password", base | {
                    "port": v2_port,
                    "obfs-opts": {"mode": "shadow-tls", "version": 2, "host": SERVER_NAME, "password": "wrong"},
                }, False),
                ("v3", base | {
                    "port": v3_port, "udp": True, "reuse": True,
                    "obfs-opts": {"mode": "shadow-tls", "version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v3-firefox", base | {
                    "port": v3_port, "udp": True, "client-fingerprint": "firefox",
                    "obfs-opts": {"mode": "shadow-tls", "version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v6-v3", base | {
                    "port": v6_port, "version": 6, "udp": True, "reuse": True,
                    "obfs-opts": {"mode": "shadow-tls", "version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v3-wrong-password", base | {
                    "port": v3_port,
                    "obfs-opts": {"mode": "shadow-tls", "version": 3, "host": SERVER_NAME, "password": "wrong"},
                }, False),
            ]
            client = {
                "mixed-port": proxy,
                "proxies": [node | {"name": label} for label, node, _ in cases],
                "rules": [
                    *(f"DOMAIN,{label}.invalid,{label}" for label, _, _ in cases),
                    f"DST-PORT,{ready},DIRECT",
                    "MATCH,v3",
                ],
            }
            with (
                running_service(reference, json.dumps(server), v1_port),
                running_service(binary, json.dumps(client), proxy, environment=trust),
                udp_socket(timeout=START_TIMEOUT) as sender,
            ):
                wait_for_stream(proxy, ready)
                for label, _, ok in cases:
                    if ok:
                        results[f"snell-shadowtls-{label}"] = snell_probe(
                            proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                        )
                    else:
                        results[f"snell-shadowtls-{label}"] = rejected(
                            proxy, f"{label}.invalid", origin,
                        )
                # Exercise connection reuse over ShadowTLS v3 (v4 and v6).
                results["snell-shadowtls-v3-reuse"] = snell_probe(
                    proxy, "v3.invalid", origin, b"reused shadowtls v4",
                )
                results["snell-shadowtls-v6-v3-reuse"] = snell_probe(
                    proxy, "v6-v3.invalid", origin, b"reused shadowtls v6",
                )
                peer = round_trip(sender, proxy, receiver, udp_target, udp_target)
                results["snell-shadowtls-v3-udp"] = (
                    round_trip(sender, proxy, receiver, udp_target, udp_target, b"snell stls udp") == peer
                )
    return results
