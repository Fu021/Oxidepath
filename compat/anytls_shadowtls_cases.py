from contextlib import contextmanager
import hmac
import json
from pathlib import Path
import socket
import socketserver
import ssl
import tempfile
from threading import Thread

from anytls_cases import PASSWORD
from anytls_fingerprint_cases import read_hello_message, request_hello, start_hello
from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import START_TIMEOUT, dropped, round_trip, udp_socket


SERVER_NAME = "anytls-shadowtls.test"
OUTER_PASSWORD = "oxidepath-shadowtls-fixture"
DESTINATION = "shadowtls-destination.invalid"
WRONG_OUTER_PASSWORD = "shadowtls-wrong-outer-password.invalid"
WRONG_OUTER_NAME = "shadowtls-wrong-name.invalid"
HELLO_RETRY_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


class ShadowTlsOrigin(StreamingOrigin):
    greeting = b"anytls shadowtls ready"


def round_trip_stream(proxy, host, port, payload, timeout=TIMEOUT):
    return stream_probe(proxy, host, port, payload, timeout, greeting=ShadowTlsOrigin.greeting)


def rejects(proxy, host, origin):
    try:
        return not round_trip_stream(proxy, host, origin, b"rejected", timeout=1)
    except (ConnectionError, TimeoutError):
        return True


def has_session_proof(hello):
    expected = hmac.digest(OUTER_PASSWORD.encode(), hello[:67] + bytes(4) + hello[71:], "sha1")
    return hmac.compare_digest(hello[67:71], expected[:4])


def request_hello_retry(wire, proxy, socks_address):
    with start_hello(proxy, socks_address):
        connection, _ = wire.accept()
        with connection, connection.makefile("rb") as stream:
            connection.settimeout(TIMEOUT)
            first = read_hello_message(stream)
            if first[38] != 32:
                raise ValueError("expected a ShadowTLS session ID")
            cipher_and_extensions = bytes.fromhex("130100000c002b00020304003300020018")
            body = b"\x03\x03" + HELLO_RETRY_RANDOM + first[38:71] + cipher_and_extensions
            message = b"\x02" + len(body).to_bytes(3, "big") + body
            connection.sendall(b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message)
            second = read_hello_message(stream, retry=True)
            return {
                "first-proof": has_session_proof(first),
                "retry-proof": has_session_proof(second),
                "random-preserved": second[6:38] == first[6:38],
                "session-id-length": second[38],
                "session-id-preserved": second[39:71] == first[39:71],
            }


@contextmanager
def handshake_origin(certificate, key, version, *, retry=False, tickets=False, handshake_done=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    context.minimum_version = version
    context.maximum_version = version
    context.set_alpn_protocols(["h2", "http/1.1"])
    if version == ssl.TLSVersion.TLSv1_3:
        context.num_tickets = 2 if retry or tickets else 0
    if retry:
        context.set_ecdh_curve("secp384r1")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(TIMEOUT)
            try:
                with context.wrap_socket(self.request, server_side=True) as encrypted:
                    if handshake_done is not None:
                        handshake_done.set()
                    encrypted.recv(1024)
            except (ConnectionError, TimeoutError, ssl.SSLError):
                pass

    with socketserver.ThreadingTCPServer((LOOPBACK, 0), Handler) as server:
        server.daemon_threads = True
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


def exercise_anytls_shadowtls(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {
        "type": "anytls", "name": "Relay", "server": LOOPBACK, "port": 443,
        "password": PASSWORD, "sni": SERVER_NAME,
    }
    for label, options in (
        ("disabled", {}),
        ("default-v2", {"password": OUTER_PASSWORD}),
        ("version-1", {"version": 1}),
        ("version-2", {"version": 2}),
        ("version-3", {"version": 3}),
        ("invalid-version", {"version": 4}),
    ):
        config = {"proxies": [base | {"shadow-tls-opts": options}]}
        results[f"anytls-shadowtls-config-{label}"] = check_config(binary, json.dumps(config))
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin(handler=ShadowTlsOrigin) as origin,
        stream_origin() as ready,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "anytls-shadowtls",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        for label, version, tls_version, retry, fingerprint in (
            ("v1-tls12", 1, ssl.TLSVersion.TLSv1_2, False, None),
            ("v2-tls12", 2, ssl.TLSVersion.TLSv1_2, False, None),
            ("v2-tls13", 2, ssl.TLSVersion.TLSv1_3, False, None),
            ("v3-tls12", 3, ssl.TLSVersion.TLSv1_2, False, None),
            ("v3-tls13", 3, ssl.TLSVersion.TLSv1_3, False, None),
            ("v3-tls13-retry", 3, ssl.TLSVersion.TLSv1_3, True, None),
            ("v1-fingerprint-chrome-tls12", 1, ssl.TLSVersion.TLSv1_2, False, "chrome"),
            ("v2-fingerprint-chrome-tls13", 2, ssl.TLSVersion.TLSv1_3, False, "chrome"),
            ("v2-fingerprint-firefox-tls12", 2, ssl.TLSVersion.TLSv1_2, False, "firefox"),
            ("v3-fingerprint-chrome-tls13", 3, ssl.TLSVersion.TLSv1_3, False, "chrome"),
            ("v3-fingerprint-firefox-tls12", 3, ssl.TLSVersion.TLSv1_2, False, "firefox"),
            ("v3-fingerprint-chrome120-tls13", 3, ssl.TLSVersion.TLSv1_3, False, "chrome120"),
            ("v3-fingerprint-firefox120-tls13", 3, ssl.TLSVersion.TLSv1_3, False, "firefox120"),
            ("v3-fingerprint-chrome-tls13-retry", 3, ssl.TLSVersion.TLSv1_3, True, "chrome"),
            ("v3-fingerprint-firefox-tls13-retry", 3, ssl.TLSVersion.TLSv1_3, True, "firefox"),
        ):
            with handshake_origin(certificate, key, tls_version, retry=retry) as camouflage:
                upstream, proxy = available_ports(2, udp=True)
                shadow = {
                    "enable": True, "version": version,
                    "handshake": {"dest": f"{LOOPBACK}:{camouflage}"},
                }
                if version == 2:
                    shadow["password"] = OUTER_PASSWORD
                elif version == 3:
                    shadow["users"] = [{"name": "fixture", "password": OUTER_PASSWORD}]
                server = {
                    "log-level": "debug",
                    "listeners": [{
                        "name": "Upstream", "type": "anytls", "listen": LOOPBACK,
                        "port": upstream, "users": {"fixture": PASSWORD}, "shadow-tls": shadow,
                    }],
                    "hosts": {name: LOOPBACK for name in (DESTINATION, WRONG_OUTER_PASSWORD, WRONG_OUTER_NAME)},
                    "rules": ["MATCH,DIRECT"],
                }
                node = base | {
                    "port": upstream, "udp": True,
                    "shadow-tls-opts": {"version": version, "password": OUTER_PASSWORD},
                }
                if fingerprint is not None:
                    node["client-fingerprint"] = fingerprint
                if version == 2 and tls_version == ssl.TLSVersion.TLSv1_3:
                    node["shadow-tls-opts"].pop("version")
                client = {
                    "mixed-port": proxy,
                    "log-level": "debug",
                    "proxies": [
                        node,
                        node | {"name": "RelayUDP"},
                        node | {"name": "WrongName", "sni": "wrong.invalid"},
                        node | {"name": "WrongPassword", "shadow-tls-opts": {"version": version, "password": "wrong"}},
                    ],
                    "rules": [
                        f"DST-PORT,{ready},DIRECT",
                        f"DOMAIN,{WRONG_OUTER_NAME},WrongName",
                        f"DOMAIN,{WRONG_OUTER_PASSWORD},WrongPassword",
                        "NETWORK,UDP,RelayUDP",
                        "MATCH,Relay",
                    ],
                }
                prefix = f"anytls-shadowtls-{label}"
                if retry or (version >= 2 and fingerprint is not None):
                    with socket.create_server((LOOPBACK, 0)) as wire:
                        wire.settimeout(TIMEOUT)
                        wire_client = client | {
                            "proxies": [node | {
                                "port": wire.getsockname()[1], "alpn": ["http/1.1"],
                            }],
                            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                        }
                        ordered = version == 3 or fingerprint == "firefox"
                        with running_service(binary, json.dumps(wire_client), proxy):
                            wait_for_stream(proxy, ready)
                            if retry:
                                results[f"{prefix}-hello"] = request_hello_retry(wire, proxy, socks_address)
                            else:
                                hello = request_hello(wire, proxy, socks_address, ordered=ordered)
                                results[f"{prefix}-hello"] = {
                                    field: hello[field] for field in (
                                        "alpn", "cert-compression", "extension-order", "key-shares", "session-length",
                                    ) if field in hello
                                }
                                if version == 2:
                                    results[f"{prefix}-hello"]["groups"] = hello["groups"]
                retry_with_profile = retry and fingerprint is not None
                udp_timeout = 1 if retry_with_profile else START_TIMEOUT
                with (
                    running_service(reference, json.dumps(server), upstream),
                    running_service(
                        binary, json.dumps(client), proxy, environment={"SSL_CERT_FILE": str(authority[0])},
                    ),
                    udp_socket(timeout=udp_timeout) as sender,
                    udp_socket(timeout=udp_timeout) as destination,
                ):
                    wait_for_stream(proxy, ready)
                    address = socks_address(*destination.getsockname())
                    if retry_with_profile:
                        results[f"{prefix}-tcp-rejected"] = rejects(proxy, DESTINATION, origin)
                        results[f"{prefix}-udp-rejected"] = dropped(
                            sender, proxy, destination, b"\x00\x00\x00" + address + b"shadowtls retry",
                        )
                        continue
                    try:
                        results[f"{prefix}-tcp"] = round_trip_stream(proxy, DESTINATION, origin, STREAM_PAYLOAD)
                    except TimeoutError as error:
                        raise RuntimeError(f"{prefix} TCP round trip timed out") from error
                    try:
                        peer = round_trip(sender, proxy, destination, address, address)
                        results[f"{prefix}-udp"] = round_trip(
                            sender, proxy, destination, address, address, b"shadowtls udp",
                        ) == peer
                    except TimeoutError as error:
                        raise RuntimeError(f"{prefix} UDP round trip timed out") from error
                    results[f"{prefix}-reject-name"] = rejects(proxy, WRONG_OUTER_NAME, origin)
                    results[f"{prefix}-reject-password"] = rejects(proxy, WRONG_OUTER_PASSWORD, origin)
    return results
