import base64
import json
import queue
import socket
import ssl
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from socketserver import StreamRequestHandler

from anytls_fingerprint_cases import request_hello
from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import rejected
from udp_cases import round_trip, udp_socket
from vless_vision_cases import FLOW, SERVER_NAME, inner_tls_round_trip, tls_origin
from vmess_cases import UUID


COVER_NAME = "reality-cover.test"
TARGET = "reality-origin.invalid"
SHORT_ID = "01ab23456789cdef"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


class Cover(StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        try:
            with self.server.tls.wrap_socket(self.connection, server_side=True) as stream:
                with stream.makefile("rb") as reader:
                    payload = reader.read(len(PREFACE))
                    if payload:
                        self.server.requests.put("h2" if payload == PREFACE else payload.hex())
        except (socket.timeout, ssl.SSLError, ConnectionError):
            return


def keypair():
    private = subprocess.check_output(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"])
    public = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=private,
    )
    assert private[:16] == bytes.fromhex("302e020100300506032b656e04220420")
    assert public[:12] == bytes.fromhex("302a300506032b656e032100")
    return tuple(base64.urlsafe_b64encode(encoded[-32:]).rstrip(b"=").decode() for encoded in (private, public))


@contextmanager
def cover_site():
    with tempfile.TemporaryDirectory() as temporary, forward_relay(Cover) as cover:
        yield cover, *configure_cover(cover, Path(temporary))


def configure_cover(cover, directory):
    authority = certificate_authority(directory)
    certificate, key = issue_certificate(
        directory, authority, "reality-cover",
        f"subjectAltName=DNS:{COVER_NAME},DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
    )
    cover.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cover.tls.minimum_version = ssl.TLSVersion.TLSv1_3
    cover.tls.load_cert_chain(certificate, key)
    cover.tls.set_alpn_protocols(["h2", "http/1.1"])
    return authority[0], certificate, key


def exercise_vless_reality(binary, reference, running_service, check_config, socks_address):
    results = {}
    private, public = keypair()
    _, foreign = keypair()
    with (
        cover_site() as (cover, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as receiver,
    ):
        trust = {"SSL_CERT_FILE": str(authority)}
        address = socks_address(*receiver.getsockname())
        for name, network, flow in (
            ("tcp", "tcp", ""), ("vision", "tcp", FLOW), ("grpc", "grpc", ""),
        ):
            upstream, proxy = available_ports(2, udp=True)
            listener = {
                "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "fixture", "uuid": UUID, "flow": flow}],
                "reality-config": {
                    "dest": f"{LOOPBACK}:{cover.server_address[1]}", "private-key": private,
                    "short-id": [SHORT_ID], "server-names": [COVER_NAME],
                },
            }
            if network == "grpc":
                listener["grpc-service-name"] = "Tunnel"
            server = {
                "listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
            }
            reality = {"public-key": public, "short-id": SHORT_ID}
            node = {
                "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
                "uuid": UUID, "tls": True, "servername": COVER_NAME, "udp": True,
                "network": network, "flow": flow, "client-fingerprint": "chrome",
                "reality-opts": reality,
            }
            if network == "grpc":
                node["grpc-opts"] = {"grpc-service-name": "Tunnel"}
            client = {
                "mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            with running_service(reference, json.dumps(server), upstream):
                for label, options in (
                    ("standard", {}),
                    ("hybrid", {"reality-opts": reality | {"support-x25519mlkem768": True}}),
                    ("default-fingerprint", {"client-fingerprint": ""}),
                    ("firefox", {"client-fingerprint": "firefox"}),
                    ("wrong-public-key", {"reality-opts": reality | {"public-key": foreign}}),
                    ("wrong-short-id", {"reality-opts": reality | {"short-id": "bad0"}}),
                ):
                    variant = client | {"proxies": [node | options]}
                    with (
                        running_service(binary, json.dumps(variant), proxy, environment=trust),
                        udp_socket(timeout=TIMEOUT) as sender,
                    ):
                        wait_for_stream(proxy, ready)
                        prefix = f"vless-reality-{name}-{label}"
                        if label.startswith("wrong-"):
                            results[f"{prefix}-rejected"] = rejected(proxy, TARGET, origin)
                            continue
                        results[f"{prefix}-tcp"] = stream_probe(proxy, TARGET, origin, b"reality")
                        if results[f"{prefix}-tcp"]:
                            round_trip(sender, proxy, receiver, address, address)
                            results[f"{prefix}-udp"] = True
                        if name == "vision" and label == "standard":
                            with tls_origin(certificate, key) as inner:
                                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                                    results[f"{prefix}-inner-{version.name}"] = inner_tls_round_trip(
                                        proxy, inner, authority, version,
                                    )
            if name == "tcp":
                for label, hybrid in (("standard", False), ("hybrid", True)):
                    with socket.create_server((LOOPBACK, 0)) as wire:
                        wire.settimeout(TIMEOUT)
                        selected = node | {
                            "port": wire.getsockname()[1],
                            "reality-opts": reality | {"support-x25519mlkem768": hybrid},
                        }
                        with running_service(binary, json.dumps(client | {"proxies": [selected]}), proxy):
                            wait_for_stream(proxy, ready)
                            hello = request_hello(wire, proxy, socks_address, ordered=False)
                            results[f"vless-reality-{name}-{label}-hello"] = {
                                "session-length": hello["session-length"], "sni": hello["sni"],
                                "key-shares": hello["key-shares"], "alpn": hello["alpn"],
                            }
                with forward_relay(Cover) as fallback:
                    fallback.tls = cover.tls
                    selected = node | {"port": fallback.server_address[1]}
                    with running_service(
                        binary, json.dumps(client | {"proxies": [selected]}), proxy, environment=trust,
                    ):
                        wait_for_stream(proxy, ready)
                        results["vless-reality-cover-rejected"] = rejected(proxy, TARGET, origin)
                        try:
                            results["vless-reality-cover-request"] = fallback.requests.get(timeout=TIMEOUT)
                        except queue.Empty:
                            results["vless-reality-cover-request"] = None
                for label, options in (
                    ("malformed-public-key", {"reality-opts": reality | {"public-key": "invalid!"}}),
                    ("odd-short-id", {"reality-opts": reality | {"short-id": "0"}}),
                    ("short-id-too-long", {"reality-opts": reality | {"short-id": "0123456789abcdef00"}}),
                    ("empty-short-id", {"reality-opts": reality | {"short-id": ""}}),
                    ("disabled", {"tls": False, "reality-opts": {"public-key": ""}}),
                    ("without-tls", {"tls": False}),
                ):
                    results[f"vless-reality-config-{label}"] = check_config(
                        binary, json.dumps({"proxies": [node | options]}),
                    )
    return results


def exercise_vmess_trojan_reality(binary, reference, running_service, check_config, socks_address):
    results = {}
    private, public = keypair()
    reality = {"public-key": public, "short-id": SHORT_ID}
    with (
        cover_site() as (cover, authority, _, _), stream_origin() as target, stream_origin() as ready,
        udp_socket(timeout=TIMEOUT) as receiver,
    ):
        trust = {"SSL_CERT_FILE": str(authority)}
        address = socks_address(*receiver.getsockname())
        server_reality = {
            "dest": f"{LOOPBACK}:{cover.server_address[1]}", "private-key": private,
            "short-id": [SHORT_ID], "server-names": [COVER_NAME],
        }
        password = "oxidepath-trojan-reality"
        for protocol, credentials, settings in (
            ("vmess", {"uuid": UUID}, {
                "tls": True, "servername": COVER_NAME, "alterId": 0, "cipher": "aes-128-gcm",
            }),
            ("trojan", {"password": password}, {"sni": COVER_NAME}),
        ):
            upstream, proxy = available_ports(2, udp=True)
            base = {
                "name": "Relay", "type": protocol, "server": LOOPBACK, "port": upstream, "udp": True,
                "client-fingerprint": "chrome", "reality-opts": reality,
            } | credentials | settings
            for label, variant in (
                ("invalid-public-key", {"reality-opts": reality | {"public-key": "invalid!"}}),
                ("invalid-short-id", {"reality-opts": reality | {"short-id": "gg"}}),
                ("empty-short-id", {"reality-opts": reality | {"short-id": ""}}),
            ):
                results[f"{protocol}-reality-config-{label}"] = check_config(
                    binary, json.dumps({"proxies": [base | variant]}),
                )
            if protocol == "vmess":
                results["vmess-reality-config-without-tls"] = check_config(
                    binary, json.dumps({"proxies": [base | {"tls": False}]}),
                )
            for network in ("tcp", "grpc"):
                listener = {
                    "name": "Server", "type": protocol, "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": "fixture"} | credentials], "reality-config": server_reality,
                }
                node = base | {"network": network}
                if network == "grpc":
                    listener["grpc-service-name"] = "Tunnel"
                    node["grpc-opts"] = {"grpc-service-name": "Tunnel"}
                server = {
                    "listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                client = {
                    "mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                variants = [
                    ("chrome", {}),
                    ("wrong-short-id", {"reality-opts": reality | {"short-id": "bad0"}}),
                ]
                if network == "grpc":
                    variants.append(("hybrid", {
                        "reality-opts": reality | {"support-x25519mlkem768": True},
                    }))
                else:
                    variants.extend([
                        ("firefox", {"client-fingerprint": "firefox"}),
                        ("missing-fingerprint", {"client-fingerprint": ""}),
                    ])
                with running_service(reference, json.dumps(server), upstream):
                    for label, options in variants:
                        prefix = f"{protocol}-reality-{network}-{label}"
                        config = client | {"proxies": [node | options]}
                        with running_service(binary, json.dumps(config), proxy, environment=trust):
                            wait_for_stream(proxy, ready)
                            if label in ("wrong-short-id", "missing-fingerprint"):
                                results[f"{prefix}-rejected"] = rejected(proxy, TARGET, target)
                                continue
                            results[f"{prefix}-tcp"] = stream_probe(
                                proxy, TARGET, target, b"reality-client" * 2048,
                            )
                            with udp_socket(timeout=TIMEOUT) as sender:
                                try:
                                    round_trip(sender, proxy, receiver, address, address)
                                except (OSError, AssertionError) as error:
                                    raise AssertionError(f"{prefix}-udp failed") from error
                            results[f"{prefix}-udp"] = True
    return results
