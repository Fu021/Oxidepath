import errno
import json
from pathlib import Path
import socket
import tempfile
import uuid

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from vless_cases import USER, UUID


def request_header(identity, host, port):
    return (
        b"\x00" + identity.bytes + b"\x00\x01" + port.to_bytes(2, "big")
        + b"\x01" + socket.inet_aton(host)
    )


def raw_probe(port, header, payload):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        with client.makefile("rb") as stream:
            try:
                client.sendall(header + payload)
                client.shutdown(socket.SHUT_WR)
                return stream.read().hex()
            except OSError as error:
                if error.errno in (errno.ECONNRESET, errno.ENOTCONN, errno.EPIPE):
                    return ""
                raise


def exercise_vless_inbound(binary, reference, running_service, echo_origin, payload):
    results = {}
    with (
        stream_origin() as origin, stream_origin("::1") as origin6,
        echo_origin() as half_closed, tempfile.TemporaryDirectory() as temporary,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-inbound",
            "subjectAltName=DNS:vless-inbound.test\nextendedKeyUsage=serverAuth\n",
        )
        upstream, proxy, controller = available_ports(3)
        listener = {
            "name": "server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"username": "primary", "uuid": UUID}, {"username": "mapped", "uuid": USER}],
        }
        server = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "hosts": {"vless-inbound-target.invalid": LOOPBACK},
            "rules": ["IN-NAME,server,DIRECT", "MATCH,REJECT"],
        }
        node = {"name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream, "uuid": UUID}
        for kind, options, node_options, environment in (
            ("plain", {"allow-insecure": True}, {}, {}),
            (
                "tls", {"certificate": "server.pem", "private-key": "server-key.pem"},
                {"tls": True, "servername": "vless-inbound.test"},
                {"SSL_CERT_FILE": str(authority[0])},
            ),
        ):
            files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
            server_config = server | {"listeners": [listener | options]}
            with running_service(binary, json.dumps(server_config), upstream, files=files):
                wait_for_controller(controller)
                relay = node | node_options
                client_config = {
                    "mixed-port": proxy,
                    "proxies": [relay, relay | {"name": "Mapped", "uuid": USER}],
                    "rules": [f"DST-PORT,{origin6},Mapped", "MATCH,Relay"],
                }
                with running_service(
                    reference, json.dumps(client_config), proxy, environment=environment,
                ):
                    wait_for_stream(proxy, origin)
                    for name, host, port, data in (
                        ("ipv4", LOOPBACK, origin, STREAM_PAYLOAD),
                        ("ipv6-mapped-user", "::1", origin6, b"ipv6"),
                        ("domain", "vless-inbound-target.invalid", origin, b"domain"),
                    ):
                        results[f"vless-inbound-{kind}-{name}"] = stream_probe(
                            proxy, host, port, data,
                        )
                if kind != "plain":
                    header = request_header(uuid.UUID(UUID), LOOPBACK, origin)
                    results["vless-inbound-tls-rejects-plaintext"] = not raw_probe(
                        upstream, header, b"plaintext",
                    ).startswith("0000")
                    continue
                with socket.create_connection((LOOPBACK, upstream), TIMEOUT) as client:
                    with client.makefile("rb") as stream:
                        header = request_header(uuid.UUID(UUID), LOOPBACK, origin)
                        client.sendall(header)
                        client.settimeout(0.2)
                        try:
                            first = client.recv(2)
                        except TimeoutError:
                            first = None
                        finally:
                            client.settimeout(TIMEOUT)
                        results["vless-inbound-awaits-origin-data"] = first is None
                        client.sendall(b"ready")
                        results["vless-inbound-response"] = stream.read(7).hex()
                        connections = request(controller, "/connections")["body"]["connections"]
                        results["vless-inbound-metadata"] = [
                            {field: entry["metadata"][field]
                             for field in ("type", "inboundName", "inboundUser")}
                            for entry in connections
                            if entry["metadata"]["sourcePort"] == str(client.getsockname()[1])
                        ]
                target = half_closed.server_address[1]
                header = request_header(uuid.UUID(UUID), LOOPBACK, target)
                results["vless-inbound-tcp-half-close"] = raw_probe(upstream, header, payload)
                bad_uuid = request_header(uuid.UUID(int=0), LOOPBACK, origin)
                for label, invalid in (("uuid", bad_uuid), ("version", b"\x01" + header[1:])):
                    results[f"vless-inbound-reject-{label}"] = raw_probe(upstream, invalid, b"reject")
    return results
