import json
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, request
from health_cases import health_relay
from http_outbound_cases import definition
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_cases import UUID as VLESS_UUID
from vmess_cases import UUID as VMESS_UUID


def exercise_v2ray_dialer(binary, reference, running_service, socks_address):
    results = {}
    for protocol, uuid in (("vmess", VMESS_UUID), ("vless", VLESS_UUID)):
        results.update(exercise_protocol(binary, reference, running_service, socks_address, protocol, uuid))
    return results


def exercise_protocol(binary, reference, running_service, socks_address, protocol, uuid):
    results = {}
    sni = f"{protocol}-dialer.test"
    server_name = f"{protocol}.dialer.test"
    path = f"/{protocol}"
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "v2ray-dialer",
            f"subjectAltName=DNS:{sni}\nextendedKeyUsage=serverAuth\n",
        )
        files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        trust = {"SSL_CERT_FILE": str(authority[0])}
        for label, listen, options in (
            ("tcp", {}, {"tls": False}),
            ("wss-fingerprint", {"ws-path": path}, {
                "network": "ws", "tls": True, "client-fingerprint": "chrome",
                "ws-opts": {"path": path, "headers": {"Host": sni}},
            }),
            ("grpc", {"grpc-service-name": "Oxidepath"}, {
                "network": "grpc", "tls": True, "packet-encoding": "xudp", "grpc-opts": {"grpc-service-name": "Oxidepath"},
            }),
        ):
            with (
                health_relay(LOOPBACK) as relay, udp_socket(timeout=3) as target,
                udp_socket(timeout=3) as sender,
            ):
                upstream, proxy, controller = available_ports(3, udp=True)
                node = {
                    "name": "Last", "type": protocol, "server": server_name, "port": upstream,
                    "uuid": uuid, "servername": sni, "udp": True, "dialer-proxy": "First",
                } | options
                if protocol == "vmess":
                    node |= {"alterId": 0, "cipher": "aes-128-gcm"}
                listener = {
                    "name": "Server", "type": protocol, "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": "client", "uuid": uuid}],
                    "allow-insecure": not options["tls"],
                } | listen
                if options["tls"]:
                    listener |= {"certificate": "server.pem", "private-key": "server-key.pem"}
                config = {
                    "mixed-port": proxy, "secret": SECRET, "external-controller": f"{LOOPBACK}:{controller}",
                    "proxies": [definition(relay, "First"), node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
                }
                server = {
                    "listeners": [listener], "hosts": {"remote.dialer.test": LOOPBACK},
                    "rules": ["MATCH,DIRECT"],
                }
                with (
                    running_service(reference, json.dumps(server), upstream, files=files),
                    running_service(binary, json.dumps(config), proxy, environment=trust),
                ):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    tcp = stream_probe(proxy, "remote.dialer.test", origin, b"v2ray" * 300)
                    request_tcp = relay.requests.get(timeout=2) if tcp else None
                    address = socks_address(*target.getsockname())
                    peer = round_trip(sender, proxy, target, address, address)
                    connect = ("CONNECT", f"{server_name}:{upstream}")
                    results[f"dialer-proxy-{protocol}-{label}"] = {
                        "tcp": tcp, "tcp-via-dialer": request_tcp == connect,
                        "udp-multiple-packets-same-session": round_trip(sender, proxy, target, address, address, b"again") == peer,
                        "udp-new-transport": not relay.requests.empty(),
                        "dialer": request(controller, "/proxies/Last")["body"]["dialer-proxy"],
                    }
    return results
