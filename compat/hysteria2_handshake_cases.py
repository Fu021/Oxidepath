from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Empty, Queue
from selectors import DefaultSelector, EVENT_READ
import socket
import tempfile
from threading import Event, Thread
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from health_cases import delay_query
from hysteria2_cases import PASSWORD
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_xhttp_h3_cases import forwarder


SNI = "hysteria2-handshake.test"
BASE = {
    "name": "Relay", "type": "hysteria2", "server": LOOPBACK,
    "password": PASSWORD, "sni": SNI, "skip-cert-verify": True,
}


@contextmanager
def handshake_relay(upstream, *, drop_first_peer):
    with udp_socket() as client, udp_socket() as server, DefaultSelector() as selector:
        first = Event()
        released = Event()
        halted = Event()
        attempts = {}
        selector.register(client, EVENT_READ)
        selector.register(server, EVENT_READ)

        def forward():
            peer = None
            pending_initial = None
            while not halted.is_set():
                if pending_initial is not None and released.is_set():
                    packet, peer = pending_initial
                    server.sendto(packet, (LOOPBACK, upstream))
                    pending_initial = None
                for key, _ in selector.select(0.05):
                    socket = key.fileobj
                    packet, sender = socket.recvfrom(65535)
                    if socket is client:
                        attempts.setdefault(sender, time.monotonic())
                        first.set()
                        if drop_first_peer and len(attempts) == 1:
                            continue
                        if not released.is_set():
                            if pending_initial is None:
                                pending_initial = packet, sender
                            continue
                        peer = sender
                        server.sendto(packet, (LOOPBACK, upstream))
                    elif peer is not None:
                        client.sendto(packet, peer)

        worker = Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield client.getsockname()[1], first, released, attempts
        finally:
            halted.set()
            worker.join()


class AuthCapture(BaseHTTPRequestHandler):
    def do_POST(self):
        password = self.headers.get("Hysteria-Auth")
        self.server.requests.put(
            (password, self.path, self.headers.get("Hysteria-CC-RX"), time.monotonic())
        )
        if password != "delayed" or self.server.delayed.is_set():
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.server.delayed.set()
            self.server.release.wait(TIMEOUT)

    def log_message(self, *_args):
        pass


@contextmanager
def auth_capture():
    with ThreadingHTTPServer((LOOPBACK, 0), AuthCapture) as server:
        server.requests = Queue()
        server.delayed = Event()
        server.release = Event()
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            worker.join()


def start_connect(proxy, target):
    client = socket.create_connection((LOOPBACK, proxy), TIMEOUT)
    try:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nprobe".encode())
    except OSError:
        client.close()
        raise
    return client


def next_auth(capture, label):
    deadline = time.monotonic() + TIMEOUT
    try:
        while (remaining := deadline - time.monotonic()) > 0:
            password, path, receive, received = capture.requests.get(timeout=remaining)
            if password == label:
                return path, receive, received
    except Empty as error:
        raise TimeoutError(f"Hysteria2 authorization for {label} was not observed") from error
    raise TimeoutError(f"Hysteria2 authorization for {label} was not observed")


def client_config(proxy, nodes, ready, controller=None):
    config = {
        "mixed-port": proxy, "proxies": nodes,
        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
    }
    if controller is not None:
        config |= {"external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET}
    return config


def exercise_hysteria2_handshake(binary, reference, fixture, running_service, check_config, socks_address):
    results = {}
    for label, options in (
        ("null", {"handshake-timeout": None, "down": None}),
        ("negative", {"handshake-timeout": -1}),
        ("text", {"handshake-timeout": "0x2"}),
        ("float", {"handshake-timeout": 1.5}),
        ("invalid-text", {"handshake-timeout": "2s"}),
        ("invalid-bool", {"handshake-timeout": True}),
        ("invalid-rate", {"down": "unlimited"}),
        ("invalid-rate-type", {"down": [100]}),
    ):
        results[f"hysteria2-handshake-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [BASE | {"port": 443} | options]}),
        )

    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin("::1") as origin,
        stream_origin() as ready,
    ):
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "hysteria2-handshake",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        upstream, server_ready = available_ports(2, udp=True)
        server = {
            "mixed-port": server_ready, "ipv6": True,
            "listeners": [{
                "type": "hysteria2", "name": "Upstream", "listen": LOOPBACK, "port": upstream,
                "users": {"fixture": PASSWORD},
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            }],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(reference, json.dumps(server), server_ready):
            for label, timeout in (("retry", 1), ("independent", 4)):
                with handshake_relay(upstream, drop_first_peer=label == "retry") as relay:
                    port, first, released, attempts = relay
                    proxy, controller = available_ports(2, udp=True)
                    node = BASE | {"port": port, "handshake-timeout": timeout}
                    if label == "retry":
                        node["down"] = "50 Mbps"
                    config = client_config(proxy, [node], ready, controller)
                    with running_service(binary, json.dumps(config), proxy):
                        wait_for_stream(proxy, ready)
                        if label == "retry":
                            released.set()
                            with (
                                ThreadPoolExecutor(max_workers=1) as workers,
                                udp_socket(timeout=TIMEOUT) as udp_client,
                                udp_socket("::1", timeout=TIMEOUT) as udp_origin,
                            ):
                                tcp = workers.submit(stream_probe, proxy, "::1", origin, b"retry")
                                assert first.wait(TIMEOUT), "initial Hysteria2 handshake not observed"
                                address = socks_address(*udp_origin.getsockname()[:2])
                                udp = round_trip(udp_client, proxy, udp_origin, address, address)
                                forwarded = tcp.result() and udp[0] == "::1"
                            starts = list(attempts.values())
                            results["hysteria2-handshake-retry"] = {
                                "tcp-udp": forwarded, "attempts": len(starts),
                                "shared-deadline": len(starts) == 2 and 0.8 <= starts[1] - starts[0] < 2.5,
                            }
                        else:
                            wait_for_controller(controller)
                            query = delay_query(f"http://[::1]:{origin}/", timeout=350)
                            expired = request(controller, "/proxies/Relay/delay" + query)["status"] != 200
                            assert first.is_set(), "health request did not start a QUIC handshake"
                            released.set()
                            results["hysteria2-handshake-independent"] = {
                                "probe-timed-out": expired,
                                "forwarded": stream_probe(proxy, "::1", origin, b"retained handshake"),
                                "attempts": len(attempts),
                            }

        with auth_capture() as capture, forwarder(
            fixture, capture.server_address[1], certificate, key,
        ) as port:
            rates = (
                ("default", {}), ("decimal", {"down": 20}), ("megabits", {"down": "12 Mbps"}),
                ("kilobytes", {"down": "240 KBps"}), ("bits", {"down": "19bps"}),
                ("terabytes", {"down": "2 TBps"}), ("lowercase", {"down": "12 mbps"}),
                ("invalid-fraction", {"down": "1.5 Mbps"}),
                ("delay", {"password": "delayed", "handshake-timeout": 1}),
            )
            proxy, = available_ports(1, udp=True)
            nodes = [
                BASE | {"name": f"Rate-{label}", "port": port, "password": label} | options
                for label, options in rates
            ]
            config = client_config(proxy, nodes, ready)
            config["rules"][-1:] = [
                f"DOMAIN,{label}.invalid,Rate-{label}" for label, _ in rates
            ] + ["MATCH,REJECT"]
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                for label, _ in rates:
                    with start_connect(proxy, f"{label}.invalid:{origin}"):
                        if label == "delay":
                            _, _, first = next_auth(capture, "delayed")
                            _, _, second = next_auth(capture, "delayed")
                            results["hysteria2-handshake-auth-deadline"] = 0.8 <= second - first < 2.5
                        else:
                            path, receive, _ = next_auth(capture, label)
                            results[f"hysteria2-bandwidth-{label}"] = [path, receive]
    return results
