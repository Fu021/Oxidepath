import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import PASSWORD, exercise_hysteria2, rejects
from hysteria2_obfs_cases import exercise_hysteria2_obfs
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket
from tls_fixtures import certificate_authority, issue_certificate


TARGET = "hysteria2-inbound.invalid"


def exercise_hysteria2_inbound(binary, reference, running_service, check_config, socks_address):
    cases = exercise_hysteria2(reference, reference, running_service, socks_address, server_binary=binary)
    cases.update(exercise_hysteria2_obfs(
        reference, reference, running_service, socks_address, check_config, server_binary=binary,
    ))
    cases.update(exercise_hysteria2_uot(binary, reference, running_service, socks_address))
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


def exercise_hysteria2_uot(binary, reference, running_service, socks_address):
    # The mixed port forwards a raw TCP stream to the reserved destination.
    # This bypasses Hysteria2's native datagram transport.
    results = {}
    password = "fixture-雪-é"
    with (
        TemporaryDirectory() as temporary,
        stream_origin() as ready, stream_origin() as ready_target,
        udp_socket(timeout=4) as echo, udp_socket("::1", timeout=4) as echo6,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "hy2-uot", "subjectAltName=DNS:hy2-uot.test\nextendedKeyUsage=serverAuth\n",
        )
        port, mixed, proxy = available_ports(3)
        server = {
            "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
            "listeners": [{
                "name": "In", "type": "hysteria2", "listen": LOOPBACK, "port": port,
                "certificate": certificate.read_text(), "private-key": key.read_text(), "users": {"test": password},
            }],
        }
        client = {
            "mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            "proxies": [{
                "type": "hysteria2", "name": "Relay", "server": LOOPBACK, "port": port,
                "password": password, "sni": "hy2-uot.test",
            }],
        }
        for side, source, sink in (("out", binary, reference), ("in", reference, binary)):
            with (
                running_service(sink, json.dumps(server), mixed),
                running_service(source, json.dumps(client), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
            ):
                wait_for_stream(mixed, ready)
                wait_for_stream(proxy, ready)
                results[f"hysteria2-utf8-{side}"] = stream_probe(proxy, LOOPBACK, ready_target, b"unicode")
        server["listeners"][0]["users"]["test"] = "fixture-uot"
        client["proxies"][0]["password"] = "fixture-uot"
        with (
            running_service(binary, json.dumps(server), mixed),
            running_service(reference, json.dumps(client), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
        ):
            wait_for_stream(mixed, ready)
            wait_for_stream(proxy, ready)
            for version, connected in (("v1", False), ("v2", False), ("v2", True)):
                host = "sp.udp-over-tcp.arpa" if version == "v1" else "sp.v2.udp-over-tcp.arpa"
                prefix = "hysteria2-uot-" + ("connected" if connected else version) + "-"
                with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as peer, peer.makefile("rb") as reader:
                    peer.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
                    assert reader.readline().split()[1:2] == [b"200"]
                    while reader.readline() not in (b"", b"\r\n"):
                        pass
                    if version == "v2":
                        peer.sendall(bytes([connected]) + socks_address(*echo.getsockname()))
                    for label, sock, data in (
                        ("first", echo, b"datagram"), ("ipv6", echo6, b"v6"),
                        ("empty", echo, b""), ("large", echo, bytes(range(256)) * 32),
                    ):
                        if connected and sock is echo6:
                            continue
                        address = b"" if connected else bytes([sock is echo6]) + socks_address(*sock.getsockname()[:2])[1:]
                        frame = address + len(data).to_bytes(2, "big") + data
                        peer.sendall(frame)
                        got, sender = sock.recvfrom(65535)
                        sock.sendto(got, sender)
                        results[prefix + label] = got == data and reader.read(len(frame)) == frame
    return results
