import json
from pathlib import Path
import socket
import ssl
import tempfile
import time
import uuid

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin
from tls_fixtures import certificate_authority, issue_certificate
from vless_cases import UUID
from vless_inbound_cases import request_header


def tls_probe(port, context, header, timeout=TIMEOUT):
    try:
        with socket.create_connection((LOOPBACK, port), timeout) as client:
            with context.wrap_socket(client, server_hostname="vless-mtls.test") as tls:
                with tls.makefile("rb") as stream:
                    tls.sendall(header + b"echo")
                    return stream.read(6) == b"\0\0echo"
    except (ConnectionError, ssl.SSLError):
        return False


def exercise_vless_mtls_inbound(binary, running_service):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        alt_directory = directory / "other"
        alt_directory.mkdir()
        authority = certificate_authority(directory)
        other_authority = certificate_authority(alt_directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-mtls-inbound",
            "subjectAltName=DNS:vless-mtls.test\nextendedKeyUsage=serverAuth\n",
        )
        clients = {
            "absent": None,
            "trusted": issue_certificate(
                directory, authority, "trusted", "extendedKeyUsage=clientAuth\n",
            ),
            "untrusted": issue_certificate(
                alt_directory, other_authority, "untrusted", "extendedKeyUsage=clientAuth\n",
            ),
        }
        port, = available_ports(1)
        listener = {
            "name": "server", "type": "vless", "listen": LOOPBACK, "port": port,
            "users": [{"username": "client", "uuid": UUID}],
            "certificate": certificate.read_text(), "private-key": key.read_text(),
        }
        trust_path = "client-authority.pem"
        files = {trust_path: authority[0].read_text()}
        header = request_header(uuid.UUID(UUID), LOOPBACK, origin)
        ready = ssl.create_default_context(cafile=authority[0])
        ready.load_cert_chain(*clients["trusted"])
        for name, options in (
            ("disabled", {}),
            ("request", {"client-auth-type": "request"}),
            ("require-any", {"client-auth-type": "require-any"}),
            ("verify-if-given", {
                "client-auth-type": "verify-if-given", "client-auth-cert": trust_path,
            }),
            ("require-and-verify", {
                "client-auth-type": "require-and-verify", "client-auth-cert": trust_path,
            }),
            ("implicit-require", {"client-auth-cert": authority[0].read_text()}),
        ):
            config = {"listeners": [listener | options], "rules": ["MATCH,DIRECT"]}
            with running_service(binary, json.dumps(config), port, files=files):
                deadline = time.monotonic() + TIMEOUT
                while time.monotonic() < deadline:
                    try:
                        if tls_probe(port, ready, header, timeout=0.2):
                            break
                    except TimeoutError:
                        pass
                    time.sleep(0.02)
                else:
                    raise TimeoutError(f"VLESS TLS listener did not finish starting ({name})")
                for version, protocol in (
                    ("tls12", ssl.TLSVersion.TLSv1_2),
                    ("tls13", ssl.TLSVersion.TLSv1_3),
                ):
                    for client_name, chain in clients.items():
                        context = ssl.create_default_context(cafile=authority[0])
                        context.minimum_version = context.maximum_version = protocol
                        if chain is not None:
                            context.load_cert_chain(*chain)
                        results[f"vless-inbound-mtls-{version}-{name}-{client_name}"] = tls_probe(
                            port, context, header,
                        )
    return results
