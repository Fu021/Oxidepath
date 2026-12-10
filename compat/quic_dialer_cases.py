import json
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, request
from dialer_proxy_cases import wait_snapshot
from hysteria2_cases import PASSWORD as HYSTERIA_PASSWORD
from hysteria2_obfs_cases import OBFS_PASSWORD
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tuic_cases import PASSWORD as TUIC_PASSWORD, UUID
from trusttunnel_cases import PASSWORD as TRUSTTUNNEL_PASSWORD, USERNAME as TRUSTTUNNEL_USERNAME
from tuic_v4_cases import TOKEN
from udp_cases import round_trip, udp_socket, wait_for_udp


def exercise_quic_dialer(binary, reference, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "quic-dialer",
            "subjectAltName=DNS:quic-dialer.test\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        hysteria_client = {"password": HYSTERIA_PASSWORD}
        hysteria_server = {"users": {"test": HYSTERIA_PASSWORD}}
        tuic_client = {"uuid": UUID, "password": TUIC_PASSWORD}
        tuic_server = {"users": {UUID: TUIC_PASSWORD}}
        cases = [
            ("hysteria2", "hysteria2", hysteria_client, hysteria_server),
            ("tuic-v4", "tuic", {"token": TOKEN}, {"token": [TOKEN]}),
            ("tuic-native", "tuic", tuic_client, tuic_server),
            ("tuic-quic", "tuic", tuic_client | {"udp-relay-mode": "quic"}, tuic_server),
            ("tuic-uot", "tuic", tuic_client | {"udp-over-stream": True, "udp-over-stream-version": 2}, tuic_server),
        ]
        cases.append((
            "trusttunnel-quic", "trusttunnel",
            {"username": TRUSTTUNNEL_USERNAME, "password": TRUSTTUNNEL_PASSWORD, "quic": True, "udp": True},
            {"users": [{"username": TRUSTTUNNEL_USERNAME, "password": TRUSTTUNNEL_PASSWORD}], "network": ["tcp", "udp"]},
        ))
        for name in ("salamander", "gecko"):
            obfs = {"obfs": name, "obfs-password": OBFS_PASSWORD}
            cases.append((f"hysteria2-{name}", "hysteria2", hysteria_client | obfs, hysteria_server | obfs))
        for label, protocol, options, server_options in cases:
            with (
                udp_socket(timeout=1) as dialer_ready, udp_socket(timeout=3) as target,
                udp_socket(timeout=3) as sender, udp_socket(timeout=1) as ready_sender,
            ):
                upstream, listener, first, internal, proxy, controller = available_ports(6, udp=True)
                node = {
                    "name": "Last", "type": protocol, "server": LOOPBACK, "port": upstream,
                    "sni": "quic-dialer.test", "dialer-proxy": "First",
                } | options
                first_config = {
                    "mixed-port": first, "external-controller": f"{LOOPBACK}:{internal}",
                    "secret": SECRET, "rules": ["MATCH,DIRECT"],
                }
                client = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET, "proxies": [
                        {"name": "First", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True},
                        node,
                    ],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
                }
                server = {
                    "mixed-port": listener, "listeners": [{
                        "name": "Server", "type": protocol, "listen": LOOPBACK, "port": upstream,
                        "certificate": certificate.read_text(), "private-key": key.read_text(),
                    } | server_options],
                    "hosts": {"remote.dialer.test": LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                with (
                    running_service(reference, json.dumps(server), listener),
                    running_service(reference, json.dumps(first_config), first),
                    running_service(binary, json.dumps(client), proxy, environment=trust),
                ):
                    wait_for_stream(listener, ready)
                    wait_for_controller(internal)
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    wait_for_udp(ready_sender, first, dialer_ready, socks_address(*dialer_ready.getsockname()))
                    tcp = stream_probe(proxy, "remote.dialer.test", origin, b"quic" * 600)
                    address = socks_address(*target.getsockname())
                    peer = round_trip(sender, proxy, target, address, address)
                    same = round_trip(sender, proxy, target, address, address, b"again") == peer

                    def relayed(state):
                        return any(
                            entry["metadata"]["network"] == "udp"
                            and entry["metadata"]["destinationPort"] == str(upstream)
                            for entry in state["connections"] or []
                        )

                    wait_snapshot(internal, relayed)
                    results[f"dialer-proxy-{label}"] = {
                        "tcp": tcp, "udp-same-session": same, "uses-dialer": True,
                        "dialer": request(controller, "/proxies/Last")["body"]["dialer-proxy"],
                    }
    return results
