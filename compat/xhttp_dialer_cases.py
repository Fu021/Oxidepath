from contextlib import ExitStack
import json
from queue import Empty

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET
from health_cases import health_relay
from http_outbound_cases import definition
from reality_cases import COVER_NAME, cover_site
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_xhttp_cases import PATH, SERVER_ENV, TARGET
from vless_xhttp_h3_cases import forwarder
from vmess_cases import UUID


def exercise_xhttp_dialer(binary, reference, fixture, running_service, socks_address):
    results = {}
    with (
        cover_site() as (_, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=1) as dialer_ready,
        udp_socket(timeout=1) as ready_sender, ExitStack() as stack,
    ):
        plain, secure, first, controller, proxy = available_ports(5, udp=True)
        listener = {
            "type": "vless", "listen": LOOPBACK, "users": [{"uuid": UUID}],
            "xhttp-config": {"path": PATH},
        }
        server = {
            "listeners": [
                listener | {"name": "Clear", "port": plain, "allow-insecure": True},
                listener | {"name": "TLS", "port": secure, "certificate": certificate.read_text(),
                            "private-key": key.read_text()},
            ],
            "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
        }
        first_config = {
            "mixed-port": first, "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET, "rules": ["MATCH,DIRECT"],
        }
        stack.enter_context(running_service(reference, json.dumps(server), plain, environment=SERVER_ENV))
        stack.enter_context(running_service(reference, json.dumps(first_config), first))
        h3 = stack.enter_context(forwarder(fixture, plain, certificate, key))
        wait_for_controller(controller)
        relay_address = socks_address(*dialer_ready.getsockname())
        wait_for_udp(ready_sender, first, dialer_ready, relay_address)
        trust = {"SSL_CERT_FILE": str(authority)}
        for label, alpn, upload, mode, reuse, split in (
            ("h1-one", "http/1.1", plain, "stream-one", False, False),
            ("h1-packet-pool", "http/1.1", secure, "packet-up", True, False),
            ("h2-stream-pool", "h2", secure, "stream-up", True, False),
            ("h2-split", "h2", plain, "packet-up", False, True),
            ("h3-pool", "h3", h3, "stream-up", True, False),
        ):
            with health_relay(LOOPBACK) as relay, udp_socket(timeout=3) as target, udp_socket(timeout=3) as sender:
                socks = {"name": "First", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True}
                node = {
                    "name": "Last", "type": "vless", "server": LOOPBACK if alpn == "h3" else "upload.dialer.test",
                    "port": upload, "uuid": UUID, "network": "xhttp", "udp": True, "alpn": [alpn],
                    "tls": upload != plain, "servername": COVER_NAME, "dialer-proxy": "First",
                }
                options = {"path": PATH, "mode": mode, "sc-min-posts-interval-ms": "1"}
                if reuse:
                    options["reuse-settings"] = {}
                if split:
                    options["download-settings"] = {
                        "server": "download.dialer.test", "port": plain, "alpn": ["http/1.1"],
                        "tls": False, "servername": COVER_NAME,
                    }
                config = {
                    "mixed-port": proxy, "proxies": [socks if alpn == "h3" else definition(relay, "First"), node | {
                        "xhttp-opts": options,
                    }],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
                }
                with running_service(binary, json.dumps(config), proxy, environment=trust):
                    wait_for_stream(proxy, ready)
                    tcp = stream_probe(proxy, TARGET, origin, b"xhttp-dialer" * 300)
                    address = socks_address(*target.getsockname())
                    peer = round_trip(sender, proxy, target, address, address)
                    same = round_trip(sender, proxy, target, address, address, b"again") == peer
                    if alpn == "h3":
                        def relayed(state):
                            return any(
                                entry["metadata"]["network"] == "udp"
                                and entry["metadata"]["destinationPort"] == str(upload)
                                for entry in state["connections"] or []
                            )
                        wait_snapshot(controller, relayed)
                        wire = "udp"
                    else:
                        seen = set()
                        while True:
                            try:
                                method, destination = relay.requests.get_nowait()
                            except Empty:
                                break
                            if method == "CONNECT" and destination == f"upload.dialer.test:{upload}":
                                seen.add("upload")
                            if method == "CONNECT" and destination == f"download.dialer.test:{plain}":
                                seen.add("download")
                        wire = sorted(seen)
                    results[f"dialer-proxy-vless-xhttp-{label}"] = {"tcp": tcp, "same-udp-session": same, "via-dialer": wire}
    return results
