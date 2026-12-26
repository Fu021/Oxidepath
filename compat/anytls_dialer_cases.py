import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from anytls_cases import PASSWORD
from connection_cases import wait_stream_closed
from controller_cases import LOOPBACK, SECRET, request
from health_cases import health_relay
from http_outbound_cases import definition
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_dialer_proxy_anytls(binary, reference, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "anytls-dialer",
            "subjectAltName=DNS:anytls.test\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        upstream, = available_ports(1)
        server = {
            "listeners": [{
                "name": "Server", "type": "anytls", "listen": LOOPBACK, "port": upstream,
                "users": {"test": PASSWORD}, "certificate": certificate.read_text(),
                "private-key": key.read_text(),
            }],
            "hosts": {"remote.dialer.test": LOOPBACK}, "rules": ["MATCH,DIRECT"],
        }
        with running_service(reference, json.dumps(server), upstream):
            for label, fingerprint, no_reuse in (
                ("standard", "", False), ("chrome", "chrome", False), ("no-reuse", "", True),
            ):
                with (
                    health_relay(LOOPBACK) as relay, udp_socket(timeout=3) as target,
                    udp_socket(timeout=3) as client,
                ):
                    proxy, controller = available_ports(2, udp=True)
                    node = {
                        "name": "Last", "type": "anytls", "server": "anytls.dialer.test", "port": upstream,
                        "password": PASSWORD, "sni": "anytls.test", "udp": True, "dialer-proxy": "First",
                        "client-fingerprint": fingerprint, "disable-reuse": no_reuse,
                    }
                    config = {
                        "mixed-port": proxy, "secret": SECRET, "external-controller": f"{LOOPBACK}:{controller}",
                        "proxies": [definition(relay, "First"), node],
                        "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Last"],
                    }
                    with running_service(binary, json.dumps(config), proxy, environment=trust):
                        wait_for_controller(controller)
                        wait_for_stream(proxy, ready)
                        tcp = []
                        for payload in (b"start", b"next"):
                            tcp.append(finish_tcp(proxy, origin, payload))
                            wait_stream_closed(controller, "remote.dialer.test")
                        address = socks_address(*target.getsockname())
                        peer = round_trip(client, proxy, target, address, address)
                        empty = round_trip(client, proxy, target, address, address, b"") == peer
                        connects = []
                        while not relay.requests.empty():
                            connects.append(relay.requests.get_nowait())
                        results[f"dialer-proxy-anytls-{label}"] = {
                            "tcp": tcp, "udp-empty-same-session": empty,
                            "transports": len(connects),
                            "all-via-dialer": bool(connects) and set(connects) == {
                                ("CONNECT", f"anytls.dialer.test:{upstream}"),
                            },
                            "dialer": request(controller, "/proxies/Last")["body"]["dialer-proxy"],
                        }
    return results


def finish_tcp(proxy, origin, payload):
    address = f"remote.dialer.test:{origin}"
    with socket.create_connection((LOOPBACK, proxy), 3) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n".encode())
        if stream.readline().split()[1:2] != [b"200"]:
            return False
        while stream.readline() not in (b"", b"\r\n"):
            pass
        client.sendall(payload)
        if stream.read(len(payload)) != payload:
            return False
        client.shutdown(socket.SHUT_WR)
        return stream.read(1) == b""
