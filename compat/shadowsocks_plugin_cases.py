import base64
import json
from pathlib import Path
import socket
import ssl
import tempfile
from urllib.parse import quote

from anytls_shadowtls_cases import OUTER_PASSWORD, SERVER_NAME, handshake_origin
from controller_cases import LOOPBACK, SECRET, TIMEOUT
from group_cases import select, selector
from proxy_provider_cases import wait_for_members
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import PASSWORD, STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from snell_obfs_cases import observed_obfs_host
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import rejected
from udp_cases import START_TIMEOUT, round_trip, udp_socket


AEAD_2022_KEY = base64.b64encode(b"0123456789abcdef").decode()
TARGET = "ss-plugin-origin.invalid"


def exercise_shadowsocks_plugins(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {
        "name": "Relay", "type": "ss", "server": LOOPBACK, "port": 8388,
        "cipher": "aes-128-gcm", "password": PASSWORD,
    }
    for label, extra in (
        ("obfs-http", {"plugin": "obfs", "plugin-opts": {"mode": "http"}}),
        ("obfs-tls", {"plugin": "obfs", "plugin-opts": {"mode": "tls", "host": "ss-tls.test"}}),
        ("obfs-missing-mode", {"plugin": "obfs", "plugin-opts": {"host": "ss-tls.test"}}),
        ("obfs-invalid-mode", {"plugin": "obfs", "plugin-opts": {"mode": "invalid"}}),
        ("shadowtls-default", {"plugin": "shadow-tls", "plugin-opts": {"host": SERVER_NAME, "password": OUTER_PASSWORD}}),
        ("shadowtls-v1", {"plugin": "shadow-tls", "plugin-opts": {"version": 1, "host": SERVER_NAME}}),
        ("shadowtls-v3", {"plugin": "shadow-tls", "plugin-opts": {"version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD}}),
        ("shadowtls-missing-host", {"plugin": "shadow-tls", "plugin-opts": {"version": 2, "password": OUTER_PASSWORD}}),
    ):
        results[f"ss-plugin-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | extra]}),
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
            directory, authority, "ss-shadowtls",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        udp_target = socks_address(*receiver.getsockname())

        # 1. simple-obfs (HTTP and TLS, default and custom host, legacy AEAD & AEAD-2022, TCP & UoT).
        http_port, tls_port, aead2022_port, proxy = available_ports(4, udp=True)
        obfs_server = {
            "listeners": [
                {
                    "name": "ss-http", "type": "shadowsocks", "listen": LOOPBACK, "port": http_port,
                    "cipher": "aes-128-gcm", "password": PASSWORD, "udp": False,
                    "simple-obfs": {"enable": True, "mode": "http"},
                },
                {
                    "name": "ss-tls", "type": "shadowsocks", "listen": LOOPBACK, "port": tls_port,
                    "cipher": "aes-128-gcm", "password": PASSWORD, "udp": False,
                    "simple-obfs": {"enable": True, "mode": "tls"},
                },
                {
                    "name": "ss-2022-tls", "type": "shadowsocks", "listen": LOOPBACK, "port": aead2022_port,
                    "cipher": "2022-blake3-aes-128-gcm", "password": AEAD_2022_KEY, "udp": False,
                    "simple-obfs": {"enable": True, "mode": "tls"},
                },
            ],
            "hosts": {"+.invalid": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        obfs_nodes = [
            ("http-default", base | {
                "port": http_port, "udp": True, "udp-over-tcp": True,
                "plugin": "obfs", "plugin-opts": {"mode": "http"},
            }),
            ("http-custom", base | {
                "port": http_port, "udp": True, "udp-over-tcp": True,
                "plugin": "obfs", "plugin-opts": {"mode": "http", "host": "ss-http.test"},
            }),
            ("tls-default", base | {
                "port": tls_port, "udp": True, "udp-over-tcp": True,
                "plugin": "obfs", "plugin-opts": {"mode": "tls"},
            }),
            ("tls-custom", base | {
                "port": tls_port, "udp": True, "udp-over-tcp": True,
                "plugin": "obfs", "plugin-opts": {"mode": "tls", "host": "ss-tls.test"},
            }),
            ("2022-tls", {
                "type": "ss", "server": LOOPBACK, "port": aead2022_port,
                "cipher": "2022-blake3-aes-128-gcm", "password": AEAD_2022_KEY,
                "udp": True, "udp-over-tcp": True,
                "plugin": "obfs", "plugin-opts": {"mode": "tls", "host": "ss-2022.test"},
            }),
        ]
        obfs_client = {
            "mixed-port": proxy,
            "proxies": [node | {"name": label} for label, node in obfs_nodes],
            "rules": [
                *(f"DOMAIN,{label}.invalid,{label}" for label, _ in obfs_nodes),
                f"DST-PORT,{ready},DIRECT",
                "MATCH,tls-custom",
            ],
        }
        with (
            running_service(reference, json.dumps(obfs_server), http_port),
            running_service(binary, json.dumps(obfs_client), proxy),
            udp_socket(timeout=START_TIMEOUT) as sender,
        ):
            wait_for_stream(proxy, ready)
            for label, _ in obfs_nodes:
                results[f"ss-obfs-{label}-tcp"] = stream_probe(
                    proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                )
            peer = round_trip(sender, proxy, receiver, udp_target, udp_target)
            results["ss-obfs-uot"] = (
                round_trip(sender, proxy, receiver, udp_target, udp_target, b"obfs uot") == peer
            )

        # Wire Host / SNI observations for simple-obfs.
        for label, mode, host in (
            ("http-default", "http", None),
            ("http-custom", "http", "ss-http.test"),
            ("tls-default", "tls", None),
            ("tls-custom", "tls", "ss-tls.test"),
        ):
            with socket.create_server((LOOPBACK, 0)) as wire:
                wire_port = wire.getsockname()[1]
                wire_proxy, = available_ports(1)
                opts = {"mode": mode} if host is None else {"mode": mode, "host": host}
                wire_cfg = {
                    "mixed-port": wire_proxy,
                    "proxies": [base | {"port": wire_port, "plugin": "obfs", "plugin-opts": opts}],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with running_service(binary, json.dumps(wire_cfg), wire_proxy):
                    wait_for_stream(wire_proxy, ready)
                    observed = observed_obfs_host(wire_proxy, wire, mode)
                    if mode == "http":
                        observed = observed.replace(f":{wire_port}", ":<port>")
                    results[f"ss-obfs-wire-{label}"] = observed

        # 2. ss:// share links with simple-obfs plugins (obfs-local and simple-obfs + uot=1).
        link_proxy, controller = available_ports(2, udp=True)
        userinfo = base64.urlsafe_b64encode(f"aes-128-gcm:{PASSWORD}".encode()).decode().rstrip("=")
        http_plugin = quote("obfs-local;obfs=http;obfs-host=link-http.test", safe="")
        tls_plugin = quote("simple-obfs;obfs=tls;obfs-host=link-tls.test", safe="")
        links = "\n".join([
            f"ss://{userinfo}@{LOOPBACK}:{http_port}/?plugin={http_plugin}#link-http",
            f"ss://{userinfo}@{LOOPBACK}:{tls_port}/?plugin={tls_plugin}&uot=1#link-tls",
        ]) + "\n"
        link_cfg = {
            "mixed-port": link_proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-providers": {"ss": {"type": "file", "path": "links.txt"}},
            "proxy-groups": [selector("Use", [], use=["ss"])],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Use"],
        }
        with (
            running_service(reference, json.dumps(obfs_server), http_port),
            running_service(binary, json.dumps(link_cfg), link_proxy, files={"links.txt": links}),
            udp_socket(timeout=START_TIMEOUT) as sender,
        ):
            wait_for_controller(controller)
            wait_for_members(controller, "Use", ["link-http", "link-tls"])
            wait_for_stream(link_proxy, ready)
            for name in ("link-http", "link-tls"):
                assert select(controller, "Use", name)["status"] == 204
                results[f"ss-obfs-{name}-tcp"] = stream_probe(
                    link_proxy, TARGET, origin, STREAM_PAYLOAD,
                )
            peer = round_trip(sender, link_proxy, receiver, udp_target, udp_target)
            results["ss-obfs-link-tls-uot"] = (
                round_trip(sender, link_proxy, receiver, udp_target, udp_target, b"link uot") == peer
            )

        # 3. ShadowTLS v1, v2 (default + explicit + chrome), v3 (standard + firefox + AEAD-2022).
        with (
            handshake_origin(certificate, key, ssl.TLSVersion.TLSv1_2) as tls12_handshake,
            handshake_origin(certificate, key, ssl.TLSVersion.TLSv1_3) as tls13_handshake,
        ):
            v1_port, v2_port, v3_port, v3_2022_port, stls_proxy = available_ports(5, udp=True)
            stls_server = {
                "listeners": [
                    {
                        "name": "ss-v1", "type": "shadowsocks", "listen": LOOPBACK, "port": v1_port,
                        "cipher": "aes-128-gcm", "password": PASSWORD, "udp": False,
                        "shadow-tls": {
                            "enable": True, "version": 1,
                            "handshake": {"dest": f"{LOOPBACK}:{tls12_handshake}"},
                        },
                    },
                    {
                        "name": "ss-v2", "type": "shadowsocks", "listen": LOOPBACK, "port": v2_port,
                        "cipher": "aes-128-gcm", "password": PASSWORD, "udp": False,
                        "shadow-tls": {
                            "enable": True, "version": 2, "password": OUTER_PASSWORD,
                            "handshake": {"dest": f"{LOOPBACK}:{tls13_handshake}"},
                        },
                    },
                    {
                        "name": "ss-v3", "type": "shadowsocks", "listen": LOOPBACK, "port": v3_port,
                        "cipher": "aes-128-gcm", "password": PASSWORD, "udp": False,
                        "shadow-tls": {
                            "enable": True, "version": 3,
                            "users": [{"name": "u", "password": OUTER_PASSWORD}],
                            "handshake": {"dest": f"{LOOPBACK}:{tls13_handshake}"},
                        },
                    },
                    {
                        "name": "ss-v3-2022", "type": "shadowsocks", "listen": LOOPBACK, "port": v3_2022_port,
                        "cipher": "2022-blake3-aes-128-gcm", "password": AEAD_2022_KEY, "udp": False,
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
            stls_cases = [
                ("v1", base | {
                    "port": v1_port, "udp": True, "udp-over-tcp": True,
                    "plugin": "shadow-tls", "plugin-opts": {"version": 1, "host": SERVER_NAME},
                }, True),
                ("v2-default", base | {
                    "port": v2_port, "udp": True, "udp-over-tcp": True,
                    "plugin": "shadow-tls",
                    "plugin-opts": {"host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v2-chrome", base | {
                    "port": v2_port, "udp": True, "udp-over-tcp": True,
                    "client-fingerprint": "chrome",
                    "plugin": "shadow-tls",
                    "plugin-opts": {"version": 2, "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v2-wrong-password", base | {
                    "port": v2_port,
                    "plugin": "shadow-tls",
                    "plugin-opts": {"version": 2, "host": SERVER_NAME, "password": "wrong"},
                }, False),
                ("v3", base | {
                    "port": v3_port, "udp": True, "udp-over-tcp": True,
                    "plugin": "shadow-tls",
                    "plugin-opts": {"version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v3-firefox", base | {
                    "port": v3_port, "udp": True, "udp-over-tcp": True,
                    "client-fingerprint": "firefox",
                    "plugin": "shadow-tls",
                    "plugin-opts": {"version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v3-2022", {
                    "type": "ss", "server": LOOPBACK, "port": v3_2022_port,
                    "cipher": "2022-blake3-aes-128-gcm", "password": AEAD_2022_KEY,
                    "udp": True, "udp-over-tcp": True,
                    "plugin": "shadow-tls",
                    "plugin-opts": {"version": 3, "host": SERVER_NAME, "password": OUTER_PASSWORD},
                }, True),
                ("v3-wrong-password", base | {
                    "port": v3_port,
                    "plugin": "shadow-tls",
                    "plugin-opts": {"version": 3, "host": SERVER_NAME, "password": "wrong"},
                }, False),
            ]
            stls_client = {
                "mixed-port": stls_proxy,
                "proxies": [node | {"name": label} for label, node, _ in stls_cases],
                "rules": [
                    *(f"DOMAIN,{label}.invalid,{label}" for label, _, _ in stls_cases),
                    f"DST-PORT,{ready},DIRECT",
                    "MATCH,v3",
                ],
            }
            with (
                running_service(reference, json.dumps(stls_server), v1_port),
                running_service(binary, json.dumps(stls_client), stls_proxy, environment=trust),
                udp_socket(timeout=START_TIMEOUT) as sender,
            ):
                wait_for_stream(stls_proxy, ready)
                for label, _, ok in stls_cases:
                    if ok:
                        results[f"ss-shadowtls-{label}"] = stream_probe(
                            stls_proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                        )
                    else:
                        results[f"ss-shadowtls-{label}"] = rejected(
                            stls_proxy, f"{label}.invalid", origin,
                        )
                peer = round_trip(sender, stls_proxy, receiver, udp_target, udp_target)
                results["ss-shadowtls-v3-uot"] = (
                    round_trip(sender, stls_proxy, receiver, udp_target, udp_target, b"stls uot") == peer
                )
    return results
