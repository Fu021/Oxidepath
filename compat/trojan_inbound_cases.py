import hashlib
import json
from pathlib import Path
import socket
import ssl
import tempfile
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_cases import read_address
from udp_cases import round_trip, udp_socket, wait_for_udp


PASSWORD = "oxidepath-trojan-server"


def header(password, command, address):
    key = hashlib.sha224(password.encode()).hexdigest().encode()
    return key + b"\r\n" + bytes([command]) + address + b"\r\n"


def plain_probe(port, request_header, payload):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        with client.makefile("rb") as stream:
            try:
                client.sendall(request_header + payload)
                return stream.read(len(payload)).hex()
            except ConnectionError:
                return ""


def mtls_probe(port, context, request_header, timeout=TIMEOUT):
    payload = b"mutual TLS"
    try:
        with socket.create_connection((LOOPBACK, port), timeout) as client:
            with context.wrap_socket(client, server_hostname="trojan-inbound.test") as secured:
                with secured.makefile("rb") as stream:
                    secured.sendall(request_header + payload)
                    return stream.read(len(payload)) == payload
    except (ConnectionError, ssl.SSLError):
        return False


def exercise_trojan_inbound(binary, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin("::1") as origin6, udp_socket() as first, udp_socket() as second,
        udp_socket("::1") as target6,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan-server",
            "subjectAltName=DNS:trojan-inbound.test\nextendedKeyUsage=serverAuth\n",
        )
        client_cert, client_key = issue_certificate(
            directory, authority, "trojan-client", "extendedKeyUsage=clientAuth\n",
        )
        upstream, proxy, controller = available_ports(3, udp=True)
        listener = {
            "name": "server", "type": "trojan", "listen": LOOPBACK, "port": upstream,
            "users": [{"username": "client", "password": PASSWORD}],
        }
        base = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "hosts": {"trojan-origin.invalid": LOOPBACK},
            "rules": ["IN-NAME,server,DIRECT", "MATCH,REJECT"],
        }
        files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        with running_service(
            binary, json.dumps(base | {"listeners": [listener | {"allow-insecure": True}]}),
            upstream,
        ):
            address = socks_address(LOOPBACK, origin)
            valid = header(PASSWORD, 1, address)
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                if plain_probe(upstream, valid, b"ready") == b"ready".hex():
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError("Trojan inbound did not finish starting")
            for label, request_header in (
                ("echo", valid),
                ("wrong-password", header("wrong", 1, address)),
                ("unknown-command", header(PASSWORD, 2, address)),
            ):
                results[f"trojan-inbound-plain-{label}"] = plain_probe(
                    upstream, request_header, b"hello",
                )
            framed = valid.replace(b"\r\n", b"XX")
            results["trojan-inbound-plain-unchecked-separators"] = plain_probe(
                upstream, framed, b"hello",
            )
            with socket.create_connection((LOOPBACK, upstream), TIMEOUT) as client:
                with client.makefile("rb") as stream:
                    udp_address = socks_address(*first.getsockname())
                    frame = udp_address + b"\0\x05\r\nstart"
                    client.sendall(header(PASSWORD, 3, udp_address) + frame[:4])
                    client.sendall(frame[4:])
                    received, peer = first.recvfrom(65535)
                    assert received == b"start"
                    payload = b"a" * 8192 + b"b" * 808
                    first.sendto(payload, peer)
                    chunks = []
                    for _ in range(2):
                        assert read_address(stream) == (1, *first.getsockname())
                        size = int.from_bytes(stream.read(2), "big")
                        assert stream.read(2) == b"\r\n"
                        chunks.append(stream.read(size))
                    results["trojan-inbound-udp-split-reply"] = [len(chunk) for chunk in chunks]
                    results["trojan-inbound-udp-reassembled-reply"] = b"".join(chunks) == payload
        tls = listener | {"certificate": "server.pem", "private-key": "server-key.pem"}
        client_config = {
            "mixed-port": proxy,
            "proxies": [{
                "name": "Relay", "type": "trojan", "server": LOOPBACK, "port": upstream,
                "password": PASSWORD, "sni": "trojan-inbound.test", "udp": True,
            }],
            "rules": ["MATCH,Relay"],
        }
        with (
            running_service(binary, json.dumps(base | {"listeners": [tls]}), upstream, files=files),
            running_service(
                reference, json.dumps(client_config), proxy,
                environment={"SSL_CERT_FILE": str(authority[0])},
            ),
            udp_socket() as client, udp_socket() as other,
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, origin)
            for label, host, port in (
                ("ipv4", LOOPBACK, origin), ("ipv6", "::1", origin6),
                ("domain", "trojan-origin.invalid", origin),
            ):
                results[f"trojan-inbound-tls-{label}"] = stream_probe(
                    proxy, host, port, STREAM_PAYLOAD,
                )
            first_address = socks_address(*first.getsockname())
            second_address = socks_address(*second.getsockname())
            ipv6_address = socks_address(*target6.getsockname()[:2])
            peer = wait_for_udp(client, proxy, first, first_address)
            results["trojan-inbound-udp-multitarget"] = (
                round_trip(client, proxy, second, second_address, second_address) == peer
            )
            results["trojan-inbound-udp-ipv6"] = (
                round_trip(client, proxy, target6, ipv6_address, ipv6_address)[0] == "::1"
            )
            results["trojan-inbound-udp-empty"] = (
                round_trip(client, proxy, first, first_address, first_address, b"") == peer
            )
            results["trojan-inbound-udp-independent"] = (
                round_trip(other, proxy, first, first_address, first_address) != peer
            )
            fields = ("type", "network", "inboundName", "inboundUser")
            connections = request(controller, "/connections")["body"]["connections"] or []
            results["trojan-inbound-udp-metadata"] = [
                {field: entry["metadata"][field] for field in fields}
                for entry in connections
                if entry["metadata"]["network"] == "udp"
            ]
        tls |= {"client-auth-cert": authority[0].read_text()}
        with running_service(binary, json.dumps(base | {"listeners": [tls]}), upstream, files=files):
            trusted = ssl.create_default_context(cafile=authority[0])
            trusted.load_cert_chain(client_cert, client_key)
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                try:
                    if mtls_probe(upstream, trusted, valid, timeout=0.2):
                        break
                except TimeoutError:
                    pass
                time.sleep(0.02)
            else:
                raise TimeoutError("Trojan mTLS inbound did not finish starting")
            missing = ssl.create_default_context(cafile=authority[0])
            results["trojan-inbound-mtls-missing-certificate"] = mtls_probe(upstream, missing, valid)
            results["trojan-inbound-mtls-valid-certificate"] = mtls_probe(upstream, trusted, valid)
    return results
