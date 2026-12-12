"""Shadowsocks gost-plugin 的 WebSocket 握手、smux 与 TLS 互通。"""

import base64
import hashlib
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from urllib.parse import quote

from anytls_ech_cases import COVER_NAME, ech_keypair
from anytls_fingerprint_cases import request_hello
from controller_cases import LOOPBACK, SECRET, TIMEOUT
from dialer_proxy_shadowsocks_cases import ready_server
from group_cases import selector
from health_cases import health_relay
from http_outbound_cases import definition
from jls_cases import SS, SS2022
from proxy_provider_cases import wait_for_members
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from shadowsocks_v2ray_plugin_cases import make_tls_context, v2ray_relay
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import rejected
from udp_cases import round_trip, udp_socket

HOST = "plugin.gost.test"
ALT = "alt.gost.test"
WS = {"mode": "websocket"}
WSS = WS | {"host": HOST, "tls": True}


def node(port, options, credentials=SS):
    return {
        "name": "Relay", "type": "ss", "server": LOOPBACK, "port": port,
        "udp": True, "udp-over-tcp": True, "plugin": "gost-plugin", "plugin-opts": options,
    } | credentials


def config_cases(binary, check_config):
    bad_ech = {"enable": True, "config": "not-base64"}
    cases = (
        ("default", WS), ("missing", {}), ("unsupported", {"mode": "quic"}),
        ("case", {"mode": "WebSocket"}), ("plain-bad-ech", WS | {"ech-opts": bad_ech}),
        ("tls-bad-ech", WSS | {"ech-opts": bad_ech}), ("bad-mux", WS | {"mux": "maybe"}),
        ("bad-fp", WSS | {"fingerprint": "broken"}), ("no-host", WS | {"host": ""}),
        ("bad-cert", WSS | {"certificate": "broken", "private-key": "broken"}),
    )
    return {
        "ss-gost-config-" + name: check_config(binary, json.dumps({"proxies": [node(8388, opts)]}))
        for name, opts in cases
    }


def exercise_gost_plugin(binary, reference, running_service, check_config, socks_address):
    results = config_cases(binary, check_config)
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, "gost-server",
            f"subjectAltName=DNS:{HOST},DNS:{ALT}\nextendedKeyUsage=serverAuth\n",
        )
        client_cert, client_key = issue_certificate(
            directory, authority, "gost-client", "extendedKeyUsage=clientAuth\n",
        )
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        trust = {"SSL_CERT_FILE": str(authority[0])}
        tls = make_tls_context(cert, key)
        mtls = make_tls_context(cert, key, authority[0], require_client=True)
        port, port2022, mixed = available_ports(3, udp=True)
        server = {
            "listeners": [
                {"name": name, "type": "shadowsocks", "listen": LOOPBACK, "port": p} | credentials
                for name, p, credentials in (("Legacy", port, SS), ("AEAD2022", port2022, SS2022))
            ],
            "rules": ["MATCH,DIRECT"],
        }
        certificates = {"certificate": client_cert.read_text(), "private-key": client_key.read_text()}
        with ready_server(reference, running_service, server, mixed, ready), health_relay(LOOPBACK) as relay:
            for label, opts in (
                ("default", WS), ("plain", WS | {"mux": False}),
                ("custom", WS | {"host": HOST, "path": "/ws?k=1", "headers": {
                    "X-Plugin": "gost", "User-Agent": "Plugin/1.0",
                }}),
                ("ignore-upgrade", WS | {"v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True}),
                ("wss", WSS), ("wss-no-mux", WSS | {"mux": False}),
                ("header", WSS | {"headers": {"Host": ALT}}),
                ("mtls", WSS | certificates), ("mtls-reject", WSS),
                ("pinned", WSS | {"fingerprint": fingerprint}),
                ("bad-pin", WSS | {"fingerprint": "00" * 32}),
                ("untrusted", WSS), ("skip", WSS | {"skip-cert-verify": True}),
                ("aead2022", WSS), ("dialer", WSS),
            ):
                use_mtls = label.startswith("mtls")
                context = (mtls if use_mtls else tls) if opts.get("tls") else None
                upstream = port2022 if label == "aead2022" else port
                proxy, = available_ports(1, udp=True)
                prefix = f"ss-gost-{label}"
                with v2ray_relay(
                    upstream, mux=False, gost_mux=opts.get("mux", True),
                    tls_context=context, require_client_cert=use_mtls,
                ) as (gateway, record):
                    outbound = node(gateway, opts, SS2022 if label == "aead2022" else SS)
                    proxies = [outbound]
                    if label == "dialer":
                        outbound["dialer-proxy"] = "First"
                        proxies.append(definition(relay, "First"))
                    config = {
                        "mixed-port": proxy, "proxies": proxies,
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    env = {} if label in ("skip", "untrusted", "pinned") else trust
                    with running_service(binary, json.dumps(config), proxy, environment=env):
                        wait_for_stream(proxy, ready)
                        if label in ("mtls-reject", "bad-pin", "untrusted"):
                            results[prefix + "-rejected"] = rejected(proxy, LOOPBACK, origin)
                            continue
                        results[prefix + "-tcp"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
                        results[prefix + "-wire"] = record(opts.get("path", "/"))
                        with udp_socket(timeout=3) as client, udp_socket(timeout=3) as target:
                            addr = socks_address(*target.getsockname())
                            peer = round_trip(client, proxy, target, addr, addr)
                            results[prefix + "-uot"] = round_trip(client, proxy, target, addr, addr, b"") == peer
                        if label == "dialer":
                            results[prefix + "-connect"] = [
                                relay.requests.get(timeout=2) == ("CONNECT", f"{LOOPBACK}:{gateway}")
                                for _ in range(2)
                            ]
    return results | extra_cases(binary, reference, running_service, socks_address)


def extra_cases(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        port, mixed, proxy, controller = available_ports(4, udp=True)
        direct = [f"DST-PORT,{ready},DIRECT"]
        with socket.create_server((LOOPBACK, 0)) as wire:
            wire.settimeout(TIMEOUT)
            ech, _ = ech_keypair(reference)
            opts = WSS | {"ech-opts": {"enable": True, "config": ech}}
            config = {
                "mixed-port": proxy, "proxies": [node(wire.getsockname()[1], opts)],
                "rules": direct + ["MATCH,Relay"],
            }
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                hello = request_hello(wire, proxy, socks_address, ordered=False, ech_id=base64.b64decode(ech)[6])
                results["ss-gost-ech-outer"] = {
                    "cover-name": hello["sni"] == COVER_NAME,
                    "ech-encrypted": hello["ech-encrypted"], "alpn": hello["alpn"],
                }
        server = {
            "listeners": [{
                "name": "Legacy", "type": "shadowsocks", "listen": LOOPBACK, "port": port, "udp": True,
            } | SS],
            "rules": ["MATCH,DIRECT"],
        }
        with ready_server(reference, running_service, server, mixed, ready):
            config = {
                "mixed-port": proxy, "proxies": [node(port, WS) | {"udp-over-tcp": False}],
                "rules": direct + ["MATCH,Relay"],
            }
            with (
                running_service(binary, json.dumps(config), proxy),
                udp_socket(timeout=3) as client, udp_socket(timeout=3) as target,
            ):
                wait_for_stream(proxy, ready)
                addr = socks_address(*target.getsockname())
                peer = round_trip(client, proxy, target, addr, addr)
                results["ss-gost-native-udp"] = round_trip(client, proxy, target, addr, addr, b"") == peer
            raw = f"{SS['cipher']}:{SS['password']}".encode()
            auth = base64.urlsafe_b64encode(raw).decode().rstrip("=")
            plugin = quote("gost-plugin;mode=websocket;tls;host=" + HOST, safe="")
            link = f"ss://{auth}@{LOOPBACK}:{port}/?plugin={plugin}#via-link"
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxy-providers": {"links": {"type": "file", "path": "ss.txt"}},
                "proxy-groups": [selector("Pick", [], use=["links"])], "rules": direct + ["MATCH,Pick"],
            }
            with running_service(binary, json.dumps(config), proxy, files={"ss.txt": link}):
                wait_for_controller(controller)
                wait_for_members(controller, "Pick", ["via-link"])
                wait_for_stream(proxy, ready)
                results["ss-gost-link-plain"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
    return results
