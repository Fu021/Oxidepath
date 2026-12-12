"""VMess TLSMirror configuration and wire tests using a local TLS origin."""
import base64
from hashlib import sha256
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Event
import uuid

from controller_cases import LOOPBACK, TIMEOUT
from hysteria2_cases import rejects
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_cases import UUID
from vless_inbound_cases import request_header
from vless_vision_cases import tls_origin


KEY = base64.b64encode(bytes(range(32))).decode()
HOST = "mirror.test"
USERS = [{"username": "inner", "uuid": UUID}]
VMESS = {"type": "vmess", "cipher": "auto", "alterId": 0}
PADDING = {"transport-layer-padding": {"enabled": True}}
WATERMARK = {"sequence-watermarking-enabled": True}
DELAY = {"defer-instance-derived-write-time": {
    "base-nanoseconds": 5_000_000, "uniform-random-multiplier-nanoseconds": 1_000_000,
}}


def config_cases(binary, check_config):
    results = {}
    # The fixed binary only decodes these options for VMess.
    for protocol in ("vmess", "vless"):
        node = {
            "name": "Relay", "server": LOOPBACK, "port": 4321, "uuid": UUID,
            "tls": True, "servername": HOST,
        } | (VMESS if protocol == "vmess" else {"type": protocol})
        listener = {
            "type": protocol, "name": "Incoming", "listen": LOOPBACK, "port": 4322, "users": USERS,
        }
        prefix = f"tlsmirror-config-{protocol}-"
        for label, change, extra in (
            ("normal", {}, {}), ("bad-key", {"primary-key": "bad"}, {}), ("empty-key", {"primary-key": ""}, {}),
            ("no-tls", {}, {"tls": False}), ("empty-no-tls", {"primary-key": ""}, {"tls": False}),
            ("jls", {}, {"jls-opts": {"username": "user", "password": "secret"}}),
            ("padding", PADDING, {}), ("bad-list", {"explicit-nonce-ciphersuites": ["x"]}, {}),
            ("timing", {"defer-instance-derived-write-time": {"base-nanoseconds": -1}}, {}),
            ("ws", {}, {"network": "ws"}), ("grpc", {}, {"network": "grpc"}),
            ("enrol", {"connection-enrolment": {}}, {}),
        ):
            opts = {"primary-key": KEY} | change
            contents = {"proxies": [node | extra | {"tlsmirror-opts": opts}]}
            results[prefix + label] = check_config(binary, json.dumps(contents))
        for label, change, extra in (
            ("normal", {}, {}), ("bad-key", {"primary-key": "bad"}, {}), ("empty-key", {"primary-key": ""}, {}),
            ("bad-dest", {"dest": "bad"}, {}), ("no-dest", {"dest": ""}, {}),
            ("bad-list", {"explicit-nonce-ciphersuites": ["x"]}, {}), ("enrol", {"connection-enrolment": {}}, {}),
            ("jls", {}, {"jls-config": {
                "enable": True, "sni": HOST, "dest": f"{LOOPBACK}:4324",
                "users": [{"username": "user", "password": "secret"}],
            }}),
        ):
            config = {"primary-key": KEY, "dest": f"{LOOPBACK}:4323"} | change
            contents = {"listeners": [listener | extra | {"tlsmirror-config": config}]}
            results[prefix + "in-" + label] = check_config(binary, json.dumps(contents))
    return results


def ordinary_tls(port, authority):
    context = ssl.create_default_context(cafile=authority)
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as raw, context.wrap_socket(raw, server_hostname=HOST) as tls:
        tls.sendall(b"ordinary TLS")
        with tls.makefile("rb") as data:
            return data.read(12) == b"ordinary TLS"


def wire_cases(binary, reference, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, HOST, f"subjectAltName=DNS:{HOST}\n")
        pin = sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        invalid_record = Event()

        class Carrier(StreamingOrigin):
            def handle(self):
                try:
                    super().handle()
                except ssl.SSLError as error:
                    # A failed TLSMirror open leaves the original ciphertext
                    # on the carrier. The TLS peer must reject its record tag.
                    if error.reason != "DECRYPTION_FAILED_OR_BAD_RECORD_MAC":
                        raise
                    invalid_record.set()

        with tls_origin(cert, key, Carrier) as cover:
            for mode, common, inbound, outbound in (
                ("tcp", {}, {}, {}), ("padding", PADDING, {}, {}), ("watermark", WATERMARK, {}, {}),
                ("combined", PADDING | WATERMARK, {}, {}), ("delay", DELAY, {}, {}),
                ("ws", {}, {"ws-path": "/ws"}, {"network": "ws", "ws-opts": {"path": "/ws"}}),
                ("grpc", {}, {"grpc-service-name": "svc"}, {"network": "grpc", "grpc-opts": {"grpc-service-name": "svc"}}),
                ("dialer", {}, {}, {"dialer-proxy": "DIRECT"}),
                ("pin", {}, {}, {"skip-cert-verify": False, "fingerprint": pin}),
                ("chrome", {}, {}, {"client-fingerprint": "chrome"}),
            ):
                for direction, client_binary, server_binary in (("out", binary, reference), ("in", reference, binary)):
                    prefix = f"tlsmirror-{mode}-{direction}-"
                    upstream, mixed, proxy = available_ports(3)
                    opts = {"primary-key": KEY} | common
                    listener = {
                        "name": "Entry", "type": "vmess", "listen": LOOPBACK, "port": upstream,
                        "users": USERS, "tlsmirror-config": opts | {"dest": f"{LOOPBACK}:{cover}"},
                    } | inbound
                    server = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
                    if mode == "dialer":
                        # Only the explicit inbound proxy can reach the TLS service.
                        listener["tlsmirror-config"]["proxy"] = "DIRECT"
                        server["rules"].insert(0, f"DST-PORT,{cover},REJECT")
                    node = VMESS | {
                        "name": "Relay", "server": LOOPBACK, "port": upstream, "uuid": UUID,
                        "tls": True, "udp": True, "servername": HOST, "skip-cert-verify": True,
                        "tlsmirror-opts": opts,
                    } | outbound
                    client = {
                        "mixed-port": proxy, "proxies": [node],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    if mode == "tcp":
                        wrong = {"primary-key": base64.b64encode(bytes(32)).decode()}
                        server["hosts"] = {}
                        for label, override in (
                            ("wrong", {"tlsmirror-opts": wrong}),
                            ("untrusted", {"skip-cert-verify": False}),
                            ("bad-pin", {"skip-cert-verify": False, "fingerprint": "00" * 32}),
                        ):
                            client["proxies"].append(node | {"name": label} | override)
                            client["rules"].insert(1, f"DOMAIN,{label}.test,{label}")
                            server["hosts"][label + ".test"] = LOOPBACK
                    with (
                        running_service(server_binary, json.dumps(server), mixed),
                        running_service(client_binary, json.dumps(client), proxy),
                        udp_socket(timeout=3) as sender, udp_socket(timeout=3) as target,
                    ):
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        payload = bytes(range(256)) * 300 if mode == "combined" else STREAM_PAYLOAD
                        results[prefix + "tcp"] = stream_probe(proxy, LOOPBACK, origin, payload)
                        addr = socks_address(*target.getsockname())
                        peer = wait_for_udp(sender, proxy, target, addr)
                        results[prefix + "udp"] = round_trip(sender, proxy, target, addr, addr, b"tlsmirror") == peer
                        if mode == "tcp":
                            results[prefix + "ordinary"] = ordinary_tls(upstream, ca[0])
                            invalid_record.clear()
                            results[prefix + "wrong-key"] = rejects(proxy, "wrong.test", origin)
                            results[prefix + "wrong-key-carrier"] = invalid_record.wait(1)
                            for label in ("untrusted", "bad-pin"):
                                results[prefix + label] = rejects(proxy, label + ".test", origin)
    return results


def plain_vless(port, origin):
    # The reference can bind briefly before rejecting an insecure listener.
    # A TCP handshake alone cannot distinguish that from an active server.
    try:
        with socket.create_connection((LOOPBACK, port), 1) as client:
            client.sendall(request_header(uuid.UUID(UUID), LOOPBACK, origin) + b"probe")
            with client.makefile("rb") as stream:
                return stream.read(7) == b"\x00\x00probe"
    except (ConnectionError, TimeoutError):
        return False


def listener_cases(binary, running_service, check_config):
    results = {}
    mirror = {"primary-key": KEY, "dest": f"{LOOPBACK}:9"}
    for protocol, label, options in (
        ("vless", "no-tls", {}),
        ("vless", "disabled", {"allow-insecure": False}),
        ("vless", "ignored", {"tlsmirror-config": mirror}),
        ("vless", "plain", {"tlsmirror-config": mirror, "allow-insecure": True}),
        ("vmess", "enabled", {"tlsmirror-config": mirror}),
        ("vmess", "bad-key", {"tlsmirror-config": mirror | {"primary-key": "bad"}}),
        ("vmess", "bad-dest", {"tlsmirror-config": mirror | {"dest": "bad"}}),
        ("vmess", "conflict", {"tlsmirror-config": mirror, "jls-config": {
            "enable": True, "users": [{"username": "user", "password": "secret"}], "dest": f"{LOOPBACK}:9",
        }}),
    ):
        proxy, port = available_ports(2)
        listener = {"name": "Entry", "listen": LOOPBACK, "port": port, "type": protocol, "users": USERS}
        contents = json.dumps({"mixed-port": proxy, "listeners": [listener | options], "rules": ["MATCH,DIRECT"]})
        prefix = f"tlsmirror-listener-{protocol}-{label}"
        results[prefix + "-check"] = check_config(binary, contents)
        with running_service(binary, contents, proxy), stream_origin() as origin:
            wait_for_stream(proxy, origin)
            if protocol == "vless":
                results[prefix + "-echo"] = plain_vless(port, origin)
            else:
                with socket.socket() as sock:
                    sock.settimeout(TIMEOUT)
                    results[prefix + "-started"] = sock.connect_ex((LOOPBACK, port)) == 0
    return results


def exercise_tlsmirror(binary, reference, running_service, check_config, socks_address):
    return (
        config_cases(binary, check_config)
        | listener_cases(binary, running_service, check_config)
        | wire_cases(binary, reference, running_service, socks_address)
    )
