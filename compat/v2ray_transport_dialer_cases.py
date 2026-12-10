import json
from pathlib import Path
import ssl
import tempfile

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from health_cases import health_relay
from http_inbound_cases import forward_relay
from http_outbound_cases import definition
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from v2ray_h2_cases import H2TransportRelay
from v2ray_http_cases import HttpTransportRelay
from vmess_cases import UUID


def exercise_v2ray_transport_dialer(binary, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "h2-dialer",
            "subjectAltName=DNS:h2-dialer.test\nextendedKeyUsage=serverAuth\n",
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        tls.set_alpn_protocols(["h2"])
        trust = {"SSL_CERT_FILE": str(authority[0])}
        server_ready, vmess, vless = available_ports(3, udp=True)
        server = {
            "mixed-port": server_ready,
            "listeners": [{
                "name": protocol, "type": protocol, "listen": LOOPBACK, "port": port,
                "users": [{"username": "fixture", "uuid": UUID}],
            } | extra for protocol, port, extra in (
                ("vmess", vmess, {}), ("vless", vless, {"allow-insecure": True}),
            )],
            "hosts": {"remote.transport-dialer.test": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(reference, json.dumps(server), server_ready):
            for protocol, port, options in (
                ("vmess", vmess, {"alterId": 0, "cipher": "aes-128-gcm"}),
                ("vless", vless, {}),
            ):
                for transport, handler, settings in (
                    ("http", HttpTransportRelay, {"network": "http", "http-opts": {"path": ["/dialer"]}}),
                    ("h2", H2TransportRelay, {
                        "network": "h2", "tls": True, "servername": "h2-dialer.test",
                        "h2-opts": {"host": ["h2-dialer.test"], "path": "/dialer"},
                    }),
                ):
                    with (
                        forward_relay(handler) as edge, health_relay(LOOPBACK) as relay,
                        udp_socket(timeout=3) as target, udp_socket(timeout=3) as sender,
                    ):
                        edge.upstream = port
                        edge.tls = tls if transport == "h2" else None
                        proxy, controller = available_ports(2, udp=True)
                        server_name = f"{protocol}.transport-dialer.test"
                        edge_port = edge.server_address[1]
                        node = {
                            "name": "Last", "type": protocol, "server": server_name, "port": edge_port,
                            "uuid": UUID, "udp": True, "dialer-proxy": "First",
                        } | options | settings
                        config = {
                            "mixed-port": proxy, "secret": SECRET,
                            "external-controller": f"{LOOPBACK}:{controller}",
                            "proxies": [definition(relay, "First"), node],
                            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
                        }
                        with running_service(binary, json.dumps(config), proxy, environment=trust):
                            wait_for_controller(controller)
                            wait_for_stream(proxy, ready)
                            tcp = stream_probe(proxy, "remote.transport-dialer.test", origin, STREAM_PAYLOAD)
                            dialed = relay.requests.get(timeout=TIMEOUT) if tcp else None
                            result = {
                                "tcp": tcp,
                                "tcp-via-dialer": dialed == ("CONNECT", f"{server_name}:{edge_port}"),
                                "dialer": request(controller, "/proxies/Last")["body"]["dialer-proxy"],
                            }
                            # The single-stream H2 fixture cannot serve the extra stream mihomo opens for VLESS UDP.
                            if (protocol, transport) != ("vless", "h2"):
                                address = socks_address(*target.getsockname())
                                peer = round_trip(sender, proxy, target, address, address)
                                again = round_trip(sender, proxy, target, address, address, b"again")
                                result["udp-same-session"] = again == peer
                            results[f"dialer-proxy-{protocol}-{transport}"] = result
    return results
