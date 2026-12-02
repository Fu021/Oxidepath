from contextlib import contextmanager
from http.client import HTTPResponse
import json
from pathlib import Path
import socket
import ssl
import tempfile
import time

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_origin
from inbound_cases import basic, connect_request, http_handshake, socks_auth
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket, wait_for_udp


@contextmanager
def tls_client(port, context, timeout=TIMEOUT):
    with socket.create_connection((LOOPBACK, port), timeout) as client:
        with context.wrap_socket(client, server_hostname="listener-tls.test") as secured:
            yield secured


def echo(client, stream):
    client.sendall(STREAM_PAYLOAD)
    return stream.read(len(STREAM_PAYLOAD)) == STREAM_PAYLOAD


def wait_for_tls_proxy(port, context, origin):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            with tls_client(port, context, timeout=0.2) as client, client.makefile("rb") as stream:
                reply, _ = http_handshake(client, stream, origin, basic("local"))
                if " 200 " in reply and echo(client, stream):
                    return
        except (ConnectionError, TimeoutError, ssl.SSLError):
            pass
        time.sleep(0.02)
    raise TimeoutError(f"TLS proxy on port {port} did not finish starting")


def exercise_named_listener_tls(binary, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        forward_origin() as forward, udp_socket() as datagrams,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "named-listener-tls",
            "subjectAltName=DNS:listener-tls.test\nextendedKeyUsage=serverAuth\n",
        )
        client_chain = issue_certificate(
            directory, authority, "client", "extendedKeyUsage=clientAuth\n",
        )
        trusted = ssl.create_default_context(cafile=authority[0])
        authenticated = ssl.create_default_context(cafile=authority[0])
        authenticated.load_cert_chain(*client_chain)
        http, socks, mixed = available_ports(3, udp=True)
        common = {
            "listen": LOOPBACK, "users": [{"username": "operator", "password": "local"}],
            "certificate": "server.pem", "private-key": "server-key.pem",
        }
        config = {
            "listeners": [
                common | {"name": "http", "type": "http", "port": http},
                common | {"name": "socks", "type": "socks", "port": socks},
                common | {
                    "name": "mixed", "type": "mixed", "port": mixed,
                    "client-auth-cert": authority[0].read_text(),
                },
            ],
            "rules": ["IN-NAME,http/socks/mixed,DIRECT", "MATCH,REJECT"],
        }
        files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        target = socks_address(LOOPBACK, origin)
        forward_target = f"{LOOPBACK}:{forward.server_port}"
        with running_service(binary, json.dumps(config), mixed, files=files):
            for name, port, context in (("http", http, trusted), ("mixed", mixed, authenticated)):
                wait_for_tls_proxy(port, context, origin)
                with tls_client(port, context) as client, client.makefile("rb") as stream:
                    results[f"named-listener-tls-{name}-connect"] = [
                        http_handshake(client, stream, origin, basic("local")),
                        echo(client, stream),
                    ]
            for name, port, context in (("socks", socks, trusted), ("mixed", mixed, authenticated)):
                with tls_client(port, context) as client, client.makefile("rb") as stream:
                    results[f"named-listener-tls-{name}-socks5"] = [
                        socks_auth(client, stream, "local"),
                        connect_request(client, stream, target),
                        echo(client, stream),
                    ]
                with tls_client(port, context) as client, client.makefile("rb") as stream:
                    results[f"named-listener-tls-{name}-udp-associate"] = [
                        socks_auth(client, stream, "local"),
                        connect_request(client, stream, socks_address("0.0.0.0", 0), command=3),
                    ]
                    with udp_socket() as udp:
                        wait_for_udp(udp, port, datagrams, socks_address(*datagrams.getsockname()))
                    results[f"named-listener-tls-{name}-udp"] = True
            with tls_client(http, trusted) as client:
                client.sendall(
                    f"GET http://{forward_target}/get HTTP/1.1\r\nHost: {forward_target}\r\n"
                    f"Proxy-Authorization: {basic('local')}\r\nConnection: close\r\n\r\n".encode(),
                )
                with HTTPResponse(client) as response:
                    response.begin()
                    body = json.loads(response.read())
                    results["named-listener-tls-http-forward"] = [
                        response.status, body["target"], body["authentication-stripped"],
                    ]
            try:
                with tls_client(mixed, trusted) as client, client.makefile("rb") as stream:
                    client.sendall(b"\x05\x02\x00\x02")
                    results["named-listener-tls-missing-client-cert"] = stream.read(2) == b""
            except (ConnectionError, ssl.SSLError):
                results["named-listener-tls-missing-client-cert"] = True
            with socket.create_connection((LOOPBACK, http), TIMEOUT) as client:
                with client.makefile("rb") as stream:
                    try:
                        reply, _ = http_handshake(client, stream, origin, basic("local"))
                    except ConnectionError:
                        reply = ""
                    results["named-listener-tls-http-rejects-plaintext"] = " 200 " not in reply
    return results
