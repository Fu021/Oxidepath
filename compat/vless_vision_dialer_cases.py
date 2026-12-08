import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK
from health_cases import health_relay
from http_outbound_cases import definition
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_cases import UUID
from vless_vision_cases import FLOW, SERVER_NAME, inner_tls_round_trip, tls_origin


def exercise_vision_dialer(binary, reference, running_service, socks_address):
    with (
        TemporaryDirectory() as temporary, health_relay(LOOPBACK) as relay,
        stream_origin() as origin, stream_origin() as ready,
        udp_socket(timeout=3) as target, udp_socket(timeout=3) as sender,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vision-dialer",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        upstream, proxy = available_ports(2, udp=True)
        server = {
            "listeners": [{
                "name": "Vision", "type": "vless", "listen": LOOPBACK, "port": upstream,
                "users": [{"uuid": UUID, "flow": FLOW}], "certificate": certificate.read_text(),
                "private-key": key.read_text(),
            }],
            "hosts": {"remote.dialer.test": LOOPBACK}, "rules": ["MATCH,DIRECT"],
        }
        node = {
            "name": "Last", "type": "vless", "server": "vision.dialer.test", "port": upstream,
            "uuid": UUID, "flow": FLOW, "tls": True, "servername": SERVER_NAME,
            "udp": True, "dialer-proxy": "First",
        }
        config = {
            "mixed-port": proxy, "proxies": [definition(relay, "First"), node],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
        }
        with (
            running_service(reference, json.dumps(server), upstream),
            running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
            tls_origin(certificate, key) as inner,
        ):
            wait_for_stream(proxy, ready)
            connect = ("CONNECT", f"vision.dialer.test:{upstream}")
            tcp = stream_probe(proxy, "remote.dialer.test", origin, b"vision" * 300)
            dialed_tcp = relay.requests.get(timeout=2) == connect
            inner_version = inner_tls_round_trip(proxy, inner, authority[0], ssl.TLSVersion.TLSv1_3)
            dialed_inner = relay.requests.get(timeout=2) == connect
            address = socks_address(*target.getsockname())
            peer = round_trip(sender, proxy, target, address, address)
            same = round_trip(sender, proxy, target, address, address, b"again") == peer
            dialed_udp = relay.requests.get(timeout=2) == connect
            return {"dialer-proxy-vless-vision": {
                "tcp": tcp and dialed_tcp, "inner-tls": inner_version, "inner-via-dialer": dialed_inner,
                "udp-reused": same, "udp-via-dialer": dialed_udp,
            }}
