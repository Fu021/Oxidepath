from contextlib import contextmanager
import json
from pathlib import Path
from queue import Empty, Queue
from selectors import DefaultSelector, EVENT_READ
import tempfile
from threading import Event, Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from hysteria2_cases import PASSWORD
from hysteria2_handshake_cases import BASE, SNI, client_config, start_connect
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket


PAYLOAD = bytes(range(256)) * 1024


@contextmanager
def congestion_relay(upstream):
    with udp_socket() as incoming, udp_socket() as outgoing, DefaultSelector() as selector:
        hold = Event()
        stopped = Event()
        sizes = Queue()
        selector.register(incoming, EVENT_READ)
        selector.register(outgoing, EVENT_READ)

        def forward():
            peer = None
            while not stopped.is_set():
                for key, _ in selector.select(0.01):
                    packet, sender = key.fileobj.recvfrom(65535)
                    if key.fileobj is incoming:
                        peer = sender
                        if hold.is_set() and len(packet) >= 1000:
                            sizes.put(len(packet))
                        outgoing.sendto(packet, (LOOPBACK, upstream))
                    elif peer is not None and not hold.is_set():
                        incoming.sendto(packet, peer)

        worker = Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield incoming.getsockname()[1], hold, sizes
        finally:
            stopped.set()
            worker.join()


def upload_flight(proxy, origin, hold, sizes):
    with start_connect(proxy, f"{LOOPBACK}:{origin}") as client, client.makefile("rb") as stream:
        status = stream.readline().split()[1:2]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        assert status == [b"200"] and stream.read(5) == b"probe"
        time.sleep(0.04)
        hold.set()
        try:
            client.sendall(PAYLOAD)
            sent = sizes.get(timeout=TIMEOUT)
            deadline = time.monotonic() + 0.03
            while (remaining := deadline - time.monotonic()) > 0:
                try:
                    sent += sizes.get(timeout=remaining)
                except Empty:
                    break
        finally:
            hold.clear()
        return sent, stream.read(len(PAYLOAD)) == PAYLOAD


def exercise_hysteria2_congestion(binary, reference, running_service, check_config):
    results = {}
    for label, value in (
        ("null", None), ("negative", -1), ("hex", "0x20"), ("float", 64.75),
        ("invalid-text", "32 packets"), ("invalid-bool", True), ("invalid-list", [32]),
    ):
        results[f"hysteria2-cwnd-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [BASE | {"port": 443, "cwnd": value}]}),
        )
    for label, value in (
        ("null", None), ("standard", "standard"), ("conservative", "conservative"),
        ("aggressive", "aggressive"), ("unknown", "unknown"), ("integer", 1),
        ("float", 1.5), ("invalid-bool", True), ("invalid-list", ["standard"]),
        ("invalid-map", {"name": "standard"}),
    ):
        results[f"hysteria2-bbr-profile-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [BASE | {"port": 443, "bbr-profile": value}]}),
        )

    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "hysteria2-congestion",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        upstream, server_ready = available_ports(2, udp=True)
        server = {
            "mixed-port": server_ready,
            "listeners": [{
                "type": "hysteria2", "name": "Upstream", "listen": LOOPBACK,
                "port": upstream, "users": {"fixture": PASSWORD},
                "certificate": certificate.read_text(), "private-key": key.read_text(),
                "ignore-client-bandwidth": True,
            }],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(reference, json.dumps(server), server_ready):
            for label, options, lower, upper in (
                ("default", {}, 28_000, 64_000),
                ("small", {"cwnd": 4}, 2_000, 20_000),
                ("hex", {"cwnd": "0x20"}, 28_000, 64_000),
                ("auto-large", {"cwnd": 64.75, "up": "1 Mbps"}, 66_000, 115_000),
                ("profile-standard", {"bbr-profile": "standard"}, 28_000, 64_000),
                ("profile-conservative", {"bbr-profile": "conservative"}, 28_000, 64_000),
                ("profile-aggressive", {"bbr-profile": "aggressive"}, 28_000, 64_000),
                ("profile-unknown", {"bbr-profile": " AGGRESSIVE "}, 28_000, 64_000),
            ):
                with congestion_relay(upstream) as (port, hold, sizes):
                    proxy, = available_ports(1, udp=True)
                    config = client_config(proxy, [BASE | {"port": port} | options], ready)
                    with running_service(binary, json.dumps(config), proxy):
                        wait_for_stream(proxy, ready)
                        sent, forwarded = upload_flight(proxy, origin, hold, sizes)
                results[f"hysteria2-cwnd-wire-{label}"] = {
                    "initial-flight": lower <= sent <= upper, "forwarded": forwarded,
                }
    return results
