from contextlib import contextmanager
import errno
import json
import socket

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET
from hysteria2_handshake_cases import start_connect
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from sniffer_cases import IP_OVERRIDE, SNIFF_HOST, sniff_log
from udp_cases import udp_socket, wait_for_udp


def initial_datagrams(reference, running_service, ready):
    with udp_socket(timeout=2) as wire:
        proxy, = available_ports(1, udp=True)
        client = {
            "mixed-port": proxy,
            "proxies": [{
                "name": "Initial", "type": "hysteria2", "server": LOOPBACK,
                "port": wire.getsockname()[1], "password": "fixture-quic-sniff",
                "sni": SNIFF_HOST, "skip-cert-verify": True,
            }],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Initial"],
        }
        with running_service(reference, json.dumps(client), proxy):
            wait_for_stream(proxy, ready)
            with start_connect(proxy, "fixture.invalid:80"):
                packet, _ = wire.recvfrom(65535)
                wire.settimeout(0.03)
                datagrams = [packet]
                try:
                    for _ in range(5):
                        datagrams.append(wire.recvfrom(65535)[0])
                except TimeoutError:
                    pass
                return datagrams


@contextmanager
def udp_origins():
    for _ in range(30):
        with udp_socket(timeout=4) as first, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
            try:
                second.bind((IP_OVERRIDE, first.getsockname()[1]))
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue
            second.settimeout(4)
            yield first, second
            return
    raise RuntimeError("could not bind two UDP origins to the same port")


def exercise_sniffer_quic(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as ready, udp_socket(timeout=1) as ready_target, udp_socket(timeout=1) as ready_sender:
        initial = initial_datagrams(reference, running_service, ready)
        assert len(initial) >= 2, "expected a ClientHello spread across two Initial packets"
        for label, override, skip, packets in (
            ("override", True, False, initial),
            ("rule-only", False, False, initial),
            ("skip", True, True, initial),
            ("other-udp", True, False, [b"ordinary datagram"]),
            ("reordered", True, False, list(reversed(initial[:2]))),
            ("coalesced", True, False, [b"".join(initial[:2])]),
        ):
            proxy, controller = available_ports(2)
            with udp_origins() as (original, alternate), udp_socket(timeout=4) as sender:
                port = original.getsockname()[1]
                address = socks_address(LOOPBACK, port)
                settings = {"enable": True, "sniff": {"QUIC": {
                    "ports": [port], "override-destination": override,
                }}}
                if skip:
                    settings["skip-domain"] = [SNIFF_HOST]
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                    "rules": [f"DOMAIN,{SNIFF_HOST},DIRECT", "MATCH,DIRECT"], "hosts": {SNIFF_HOST: IP_OVERRIDE},
                    "sniffer": settings, "log-level": "debug",
                }
                with running_service(binary, json.dumps(config), proxy) as directory:
                    wait_for_controller(controller)
                    wait_for_udp(ready_sender, proxy, ready_target, socks_address(*ready_target.getsockname()))
                    for packet in packets:
                        sender.sendto(b"\0\0\0" + address + packet, (LOOPBACK, proxy))
                    def matched(view):
                        return next((
                            entry for entry in view["connections"] or []
                            if entry["metadata"]["sourcePort"] == str(sender.getsockname()[1])
                        ), None)
                    observed = matched(wait_snapshot(controller, matched))
                    metadata = observed["metadata"]
                    selected = original if metadata["destinationIP"] == LOOPBACK else alternate
                    data, remote = selected.recvfrom(65535)
                    assert data == packets[0]
                    selected.sendto(b"response", remote)
                    reply, _ = sender.recvfrom(65535)
                    results[f"sniffer-quic-{label}"] = {
                        "host": metadata["host"], "sniff-host": metadata["sniffHost"], "rule": observed["rule"],
                        "destination": metadata["destinationIP"], "reply-original-address": reply == b"\0\0\0" + address + b"response",
                    }
                    results[f"sniffer-quic-log-{label}"] = sniff_log(directory, port)
    return results
