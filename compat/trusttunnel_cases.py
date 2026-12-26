import json
from pathlib import Path
import socket
import tempfile

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from health_cases import health_relay
from http_outbound_cases import definition
from http_origin_idle_cases import CLIENT, receive
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


USERNAME = "fixture"
PASSWORD = "trusttunnel-fixture-password"
SERVER_NAME = "trusttunnel.test"


def node(port, **options):
    return {
        "name": "Relay", "type": "trusttunnel", "server": LOOPBACK, "port": port,
        "username": USERNAME, "password": PASSWORD, "sni": SERVER_NAME, "udp": True,
    } | options


def half_close_probe(proxy):
    """先确认双向通，再等源站读到 EOF 才回显，防止回显抢在半关闭之前到达。"""
    with socket.create_server((LOOPBACK, 0)) as origin, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as client, client.makefile("rb") as stream:
        origin.settimeout(TIMEOUT)
        target = f"{LOOPBACK}:{origin.getsockname()[1]}"
        payload = b"trusttunnel-half-close"
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode() + payload)
        assert stream.readline().split()[1:2] == [b"200"]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        peer, _ = origin.accept()
        with peer:
            peer.settimeout(TIMEOUT)
            assert receive(peer, payload) == payload
            peer.sendall(b"ready")
            assert stream.read(5) == b"ready"
            client.shutdown(socket.SHUT_WR)
            assert peer.recv(1) == b""
            try:
                peer.sendall(payload)
            except ConnectionError:
                pass
        answer = stream.read()
        assert answer in (b"", payload)
        return answer == payload


def exercise_trusttunnel(binary, reference, running_service, check_config, socks_address):
    results = {}
    for label, options in (
        ("default", {}), ("alpn-http1", {"alpn": ["http/1.1"]}), ("alpn-mixed", {"alpn": ["http/1.1", "h2"]}),
        ("quic-alpn-h2", {"quic": True, "alpn": ["h2"]}), ("udp-text", {"udp": "yes"}),
        ("no-credentials", {"username": "", "password": ""}), ("quic-default", {"quic": True}),
    ):
        results[f"trusttunnel-config-{label}"] = check_config(binary, json.dumps({"proxies": [node(443, **options)]}))
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin("::1") as origin6,
        stream_origin() as ready, udp_socket(timeout=3) as first, udp_socket("::1", timeout=3) as second,
        udp_socket(timeout=3) as sender, udp_socket(timeout=3) as other, health_relay(LOOPBACK) as relay,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trusttunnel-server",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        for prefix, carrier, listen in (
            ("trusttunnel-", {}, {}),
            ("trusttunnel-quic-", {"quic": True}, {"network": ["tcp", "udp"]}),
        ):
            upstream, server_ready, proxy, controller = available_ports(4, udp=True)
            server = {
                "mixed-port": server_ready,
                "listeners": [{
                    "name": "TrustTunnelIn", "type": "trusttunnel", "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": USERNAME, "password": PASSWORD}],
                    "certificate": certificate.read_text(), "private-key": key.read_text(),
                } | listen],
                "hosts": {"target.trusttunnel.invalid": LOOPBACK, "chained.invalid": LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [
                    node(upstream, **carrier), node(upstream, name="BadPassword", password="wrong", **carrier),
                    node(upstream, name="BadName", sni="wrong.invalid", **carrier),
                    node(upstream, name="NoUdp", udp=False, **carrier),
                    node(upstream, name="Chained", **{"dialer-proxy": "First"}, **carrier),
                    definition(relay, "First"),
                ],
                "rules": [
                    f"DST-PORT,{ready},DIRECT", "DOMAIN,bad-password.invalid,BadPassword",
                    "DOMAIN,bad-name.invalid,BadName", "DOMAIN,chained.invalid,Chained", "MATCH,Relay",
                ],
            }
            with (
                running_service(reference, json.dumps(server), server_ready),
                running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
            ):
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                for name in ("Relay", "NoUdp"):
                    view = request(controller, f"/proxies/{name}")["body"]
                    results[f"{prefix}view-{name.lower()}"] = {
                        field: view.get(field) for field in ("name", "type", "udp", "uot", "xudp", "tfo", "mptcp")
                    }
                results[prefix + "tcp-domain"] = stream_probe(proxy, "target.trusttunnel.invalid", origin, STREAM_PAYLOAD)
                results[prefix + "tcp-ipv4"] = stream_probe(proxy, LOOPBACK, origin, b"trusttunnel-ipv4")
                results[prefix + "tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"trusttunnel-ipv6")
                results[prefix + "tcp-half-close"] = half_close_probe(proxy)
                results[prefix + "reject-password"] = rejects(proxy, "bad-password.invalid", origin)
                results[prefix + "reject-name"] = rejects(proxy, "bad-name.invalid", origin)
                if not carrier:
                    chained = stream_probe(proxy, "chained.invalid", origin, b"trusttunnel-chained")
                    results[prefix + "dialer-proxy"] = {
                        "tcp": chained,
                        "via-dialer": relay.requests.get(timeout=TIMEOUT) == ("CONNECT", f"{LOOPBACK}:{upstream}"),
                    }
                to_first = socks_address(*first.getsockname())
                to_second = socks_address(*second.getsockname()[:2])
                peer = round_trip(sender, proxy, first, to_first, to_first)
                results[prefix + "udp-ipv6-source-port"] = (
                    round_trip(sender, proxy, second, to_second, to_second, b"ipv6")[1] == peer[1]
                )
                results[prefix + "udp-same-session"] = round_trip(sender, proxy, first, to_first, to_first, b"again") == peer
                results[prefix + "udp-client-isolation"] = round_trip(other, proxy, first, to_first, to_first) != peer
                results[prefix + "udp-empty"] = round_trip(sender, proxy, first, to_first, to_first, b"") == peer
    return results
