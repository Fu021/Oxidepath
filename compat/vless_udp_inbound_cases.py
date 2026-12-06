from contextlib import contextmanager
import json
from pathlib import Path
import socket
import tempfile
import time
import uuid

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_cases import UUID


def frame(payload):
    return len(payload).to_bytes(2, "big") + payload


def fixed_header(port, host):
    address = b"\x01" + socket.inet_aton(LOOPBACK)
    if host != LOOPBACK:
        encoded = host.encode("ascii")
        address = bytes((2, len(encoded))) + encoded
    return b"\x00" + uuid.UUID(UUID).bytes + b"\x00\x02" + port.to_bytes(2, "big") + address


@contextmanager
def fixed_udp(upstream, origin, host=LOOPBACK):
    header = fixed_header(origin.getsockname()[1], host)
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        with socket.create_connection((LOOPBACK, upstream), TIMEOUT) as client:
            with client.makefile("rb") as stream:
                client.sendall(header + frame(b"first"))
                try:
                    received, peer = origin.recvfrom(65535)
                except TimeoutError:
                    continue
                assert received == b"first"
                yield client, stream, peer
                return
    raise RuntimeError("VLESS UDP listener did not finish starting")


def exercise_fixed_udp_domains(binary, running_service, server, upstream, controller):
    permitted, blocked = "vless-udp-allow.test", "vless-udp-deny.test"
    config = server | {
        "hosts": {permitted: LOOPBACK, blocked: LOOPBACK},
        "rules": [f"DOMAIN,{permitted},DIRECT", f"DOMAIN,{blocked},REJECT", "MATCH,REJECT"],
    }
    with (
        udp_socket() as origin,
        running_service(binary, json.dumps(config), upstream),
    ):
        wait_for_controller(controller)
        with fixed_udp(upstream, origin, permitted) as (client, stream, peer):
            source = str(client.getsockname()[1])

            def active(snapshot):
                return next((entry for entry in snapshot["connections"] or []
                             if entry["metadata"]["sourcePort"] == source), None)

            origin.sendto(b"domain", peer)
            expected = b"\x00\x00" + frame(b"domain")
            result = {"forwarded": stream.read(len(expected)) == expected}
            entry = active(wait_snapshot(controller, active))
            result.update({
                "rule": entry["rule"],
                "rule-payload": entry["rulePayload"],
                "host": entry["metadata"]["host"],
                "destination": entry["metadata"]["destinationIP"],
            })
        with socket.create_connection((LOOPBACK, upstream), TIMEOUT) as client:
            client.sendall(fixed_header(origin.getsockname()[1], blocked) + frame(b"blocked"))
            try:
                origin.recvfrom(65535)
                dropped = False
            except TimeoutError:
                dropped = True
    return {"vless-inbound-udp-domain": result, "vless-inbound-udp-domain-rejected": dropped}


def exercise_udp_inbound(binary, reference, running_service, socks_address):
    results = {}
    upstream, controller = available_ports(2)
    listener = {
        "type": "vless", "name": "server", "listen": LOOPBACK, "port": upstream,
        "users": [{"username": "udp-user", "uuid": UUID}], "allow-insecure": True,
    }
    server = {
        "listeners": [listener],
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "rules": ["IN-NAME,server,DIRECT", "MATCH,REJECT"],
    }
    with (
        udp_socket() as first, udp_socket() as second, udp_socket("::1") as ipv6,
        running_service(binary, json.dumps(server), upstream),
    ):
        wait_for_controller(controller)
        with fixed_udp(upstream, first) as (client, stream, first_peer):
            first.sendto(b"echo-first", first_peer)
            results["vless-inbound-udp-response"] = stream.read(2).hex()
            reply = frame(b"echo-first")
            results["vless-inbound-udp-packet-0"] = stream.read(len(reply)) == reply
            entries = request(controller, "/connections")["body"]["connections"] or []
            fields = ("type", "network", "inboundName", "inboundUser", "host")
            results["vless-inbound-udp-metadata"] = [
                {field: entry["metadata"][field] for field in fields}
                for entry in entries
                if entry["metadata"]["sourcePort"] == str(client.getsockname()[1])
            ]
            client.sendall(frame(b"second"))
            received, peer = first.recvfrom(65535)
            assert received == b"second"
            first.sendto(b"echo-second", peer)
            reply = frame(b"echo-second")
            results["vless-inbound-udp-packet-1"] = (
                stream.read(len(reply)) == reply and peer == first_peer
            )
        for encoding in ("xudp", "packetaddr"):
            outbound = {
                "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
                "uuid": UUID, "udp": True, "packet-encoding": encoding,
            }
            with udp_socket() as client, udp_socket() as other:
                proxy, = available_ports(1, udp=True)
                config = {"mixed-port": proxy, "proxies": [outbound], "rules": ["MATCH,Relay"]}
                with running_service(reference, json.dumps(config), proxy):
                    first_address = socks_address(*first.getsockname())
                    second_address = socks_address(*second.getsockname())
                    ipv6_address = socks_address(*ipv6.getsockname()[:2])
                    peer = wait_for_udp(client, proxy, first, first_address)
                    results[f"vless-inbound-{encoding}-multitarget"] = (
                        round_trip(client, proxy, second, second_address, second_address) == peer
                    )
                    results[f"vless-inbound-{encoding}-ipv6"] = (
                        round_trip(client, proxy, ipv6, ipv6_address, ipv6_address, b"x" * 1400)[0]
                        == "::1"
                    )
                    results[f"vless-inbound-{encoding}-independent"] = (
                        round_trip(other, proxy, first, first_address, first_address) != peer
                    )
    with tempfile.TemporaryDirectory() as temporary, udp_socket() as origin:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-udp-inbound",
            "subjectAltName=DNS:udp-inbound.test\nextendedKeyUsage=serverAuth\n",
        )
        config = server | {"listeners": [listener | {
            "allow-insecure": False,
            "certificate": certificate.read_text(), "private-key": key.read_text(),
            "ws-path": "/udp",
        }]}
        with running_service(binary, json.dumps(config), upstream):
            for encoding in ("xudp", "packetaddr"):
                node = {
                    "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
                    "uuid": UUID, "udp": True, "packet-encoding": encoding,
                    "tls": True, "network": "ws",
                    "ws-opts": {"path": "/udp?ed=8", "headers": {"Host": "udp-inbound.test"}},
                }
                with udp_socket() as client:
                    proxy, = available_ports(1, udp=True)
                    client_config = {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,Relay"]}
                    with running_service(
                        reference, json.dumps(client_config), proxy,
                        environment={"SSL_CERT_FILE": str(authority[0])},
                    ):
                        address = socks_address(*origin.getsockname())
                        peer = wait_for_udp(client, proxy, origin, address)
                        results[f"vless-inbound-wss-{encoding}"] = (
                            round_trip(client, proxy, origin, address, address, b"wss-udp") == peer
                        )
    results.update(exercise_fixed_udp_domains(binary, running_service, server, upstream, controller))
    return results
