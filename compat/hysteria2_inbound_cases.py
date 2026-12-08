import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import PASSWORD, exercise_hysteria2, rejects
from hysteria2_obfs_cases import exercise_hysteria2_obfs
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate


TARGET = "hysteria2-inbound.invalid"


def exercise_hysteria2_inbound(binary, reference, running_service, check_config, socks_address):
    cases = exercise_hysteria2(reference, reference, running_service, socks_address, server_binary=binary)
    cases.update(exercise_hysteria2_obfs(
        reference, reference, running_service, socks_address, check_config, server_binary=binary,
    ))
    return {
        key.replace("hysteria2-", "hysteria2-inbound-", 1): value
        for key, value in (cases | observe_inbound_rules(binary, reference, running_service)).items()
        if key != "hysteria2-inventory" and not key.startswith("hysteria2-obfs-config-")
    }


def observe_inbound_rules(binary, reference, running_service):
    with TemporaryDirectory() as tmp, stream_origin() as origin, stream_origin() as ready:
        directory = Path(tmp)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "hysteria2-inbound",
            "subjectAltName=DNS:hysteria2-inbound.test\nextendedKeyUsage=serverAuth\n",
        )
        upstream, controller, proxy, server_ready = available_ports(4, udp=True)
        hosts = {name: LOOPBACK for name in (TARGET, "denied.invalid", "type.invalid")}
        node = {
            "name": "Relay", "type": "hysteria2", "server": LOOPBACK,
            "port": upstream, "password": PASSWORD, "sni": "hysteria2-inbound.test",
        }
        server = {
            "mixed-port": server_ready,
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "listeners": [{
                "name": "HysteriaIn", "type": "hysteria2", "listen": LOOPBACK, "port": upstream,
                "users": {"fixture": PASSWORD, "denied": "bad-user"},
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            }],
            "hosts": hosts,
            "rules": [
                "IN-USER,denied,REJECT",
                "AND,((IN-TYPE,HYSTERIA2),(DOMAIN,type.invalid)),REJECT",
                "IN-NAME,HysteriaIn,DIRECT", "MATCH,REJECT",
            ],
        }
        client = {
            "mixed-port": proxy,
            "proxies": [node, node | {"name": "Denied", "password": "bad-user"}],
            "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "DOMAIN,denied.invalid,Denied", "MATCH,Relay"],
        }
        with (
            running_service(binary, json.dumps(server), server_ready),
            running_service(
                reference, json.dumps(client), proxy,
                environment={"SSL_CERT_FILE": str(authority[0])},
            ),
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            try:
                with socket.create_connection((LOOPBACK, upstream), TIMEOUT):
                    tcp_port_closed = False
            except ConnectionRefusedError:
                tcp_port_closed = True
            with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as conn, conn.makefile("rb") as wire:
                target = f"{TARGET}:{origin}"
                conn.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nhysteria".encode())
                assert wire.readline().split()[1:2] == [b"200"]
                while wire.readline() not in (b"\r\n", b""):
                    pass
                assert wire.read(8) == b"hysteria"
                connections = request(controller, "/connections")["body"]["connections"] or []
                metadata = [
                    {key: item["metadata"][key] for key in ("type", "network", "inboundName", "inboundUser", "host")}
                    for item in connections if item["metadata"]["host"] == TARGET
                ]
            return {
                "hysteria2-metadata": metadata,
                "hysteria2-udp-only-listener": tcp_port_closed,
                "hysteria2-reject-user-rule": rejects(proxy, "denied.invalid", origin),
                "hysteria2-reject-type-rule": rejects(proxy, "type.invalid", origin),
            }
