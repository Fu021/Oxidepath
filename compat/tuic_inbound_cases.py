import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate

from tuic_cases import PASSWORD, UUID, exercise_tuic, rejects
from tuic_uot_cases import exercise_tuic_uot
from tuic_v4_cases import TOKEN, exercise_tuic_v4


def exercise_tuic_inbound(binary, reference, fixture, running_service, check_config, socks_address):
    cases = exercise_tuic(
        reference, reference, fixture, running_service, check_config, socks_address,
        server_binary=binary,
    )
    for probe in (exercise_tuic_v4, exercise_tuic_uot):
        cases.update(probe(
            reference, reference, running_service, check_config, socks_address, server_binary=binary,
        ))
    return {
        key.replace("tuic-", "tuic-inbound-", 1): value
        for key, value in (cases | observe_listener(binary, reference, running_service)).items()
        if "-config" not in key and not key.startswith(("tuic-v5-window", "tuic-v5-udp-option", "tuic-v4-link"))
    }


def observe_listener(binary, reference, running_service):
    target = "tuic-inbound.invalid"
    with TemporaryDirectory() as temporary, stream_origin() as echo, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "tuic-inbound",
            "subjectAltName=DNS:tuic-inbound.test\nextendedKeyUsage=serverAuth\n",
        )
        upstream, server_ready, proxy, controller = available_ports(4)
        allowed = "b9552a42-e1e7-4b7a-b749-37920f430ee8"
        server = {
            "mixed-port": server_ready,
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "listeners": [{
                "name": "Incoming", "type": "tuic", "listen": LOOPBACK, "port": upstream,
                "users": {allowed: PASSWORD, UUID: PASSWORD}, "token": [TOKEN],
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            }],
            "hosts": dict.fromkeys((target, "token.invalid", "denied.invalid", "type.invalid"), LOOPBACK),
            "rules": [
                f"IN-USER,{UUID},REJECT",
                "AND,((IN-TYPE,TUIC),(DOMAIN,type.invalid)),REJECT",
                "IN-NAME,Incoming,DIRECT", "MATCH,REJECT",
            ],
        }
        node = {
            "type": "tuic", "server": LOOPBACK, "port": upstream,
            "sni": "tuic-inbound.test",
        }
        client = {
            "mixed-port": proxy,
            "proxies": [
                node | {"name": "V5", "uuid": allowed, "password": PASSWORD},
                node | {"name": "Denied", "uuid": UUID, "password": PASSWORD},
                node | {"name": "V4", "token": TOKEN},
            ],
            "rules": [
                f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                "DOMAIN,token.invalid,V4", "DOMAIN,denied.invalid,Denied", "MATCH,V5",
            ],
        }
        with (
            running_service(binary, json.dumps(server), server_ready),
            running_service(reference, json.dumps(client), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as conn, conn.makefile("rb") as wire:
                endpoint = f"{target}:{echo}"
                conn.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\ntuic".encode())
                assert wire.readline().split()[1:2] == [b"200"]
                while wire.readline() not in (b"\r\n", b""):
                    pass
                assert wire.read(4) == b"tuic"
                connections = request(controller, "/connections")["body"]["connections"] or []
                metadata = [
                    {key: entry["metadata"][key] for key in ("type", "host", "inboundName", "inboundUser")}
                    for entry in connections if entry["metadata"]["host"] == target
                ]
                combined = stream_probe(proxy, "token.invalid", echo, b"same listener")
            return {
                "tuic-listener-metadata": metadata,
                "tuic-listener-v4-and-v5": combined,
                "tuic-listener-user-rule": rejects(proxy, "denied.invalid", echo),
                "tuic-listener-type-rule": rejects(proxy, "type.invalid", echo),
            }
