from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import socket
from socketserver import BaseRequestHandler
import tempfile
from threading import Barrier
import time

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay, relay
from reality_cases import COVER_NAME, cover_site
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from vless_xhttp_cases import PATH, SERVER_ENV, TARGET
from vless_xhttp_h3_cases import forwarder
from vmess_cases import UUID


class ConnectionTap(BaseRequestHandler):
    def handle(self):
        with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
            self.server.requests.put(self.client_address)
            relay(self.request, upstream)


@contextmanager
def flow(proxy, target):
    authority = f"{TARGET}:{target}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\ncheck".encode())
        assert stream.readline().split()[1] == b"200"
        while stream.readline() not in (b"", b"\r\n"):
            pass
        assert stream.read(5) == b"check"
        yield


def exercise_xhttp_h1_reuse(binary, reference, running_service):
    results = {}
    with (
        stream_origin() as origin,
        stream_origin() as ready,
        cover_site() as (_, authority, certificate, key),
    ):
        plain, secure, proxy = available_ports(3, udp=True)
        listener = {
            "type": "vless", "listen": LOOPBACK, "users": [{"uuid": UUID}],
            "xhttp-config": {"path": PATH},
        }
        server = {
            "listeners": [
                listener | {"name": "Plain", "port": plain, "allow-insecure": True},
                listener | {"name": "TLS", "port": secure, "certificate": certificate.read_text(),
                            "private-key": key.read_text()},
            ],
            "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
        }
        variants = (
            ("absent", None, False, 0, "packet-up", False, False),
            ("empty", {}, False, 0, "packet-up", False, False),
            ("parallel-sessions", {}, True, 0, "packet-up", False, False),
            ("max-concurrency", {"max-concurrency": "1"}, True, 0, "packet-up", False, False),
            ("max-connections", {"max-connections": "2"}, True, 0, "packet-up", False, False),
            ("max-request-times", {"h-max-request-times": "2"}, False, 0, "packet-up", False, False),
            ("idle-expiry", {"h-max-reusable-secs": "1"}, False, 1.2, "packet-up", False, False),
            ("stream-one", {}, False, 0, "stream-one", False, False),
            ("stream-up", {}, False, 0, "stream-up", False, False),
            ("tls", {}, False, 0, "packet-up", True, False),
            ("split-h2", {}, True, 0, "packet-up", False, True),
        )
        with running_service(reference, json.dumps(server), plain, environment=SERVER_ENV):
            for label, reuse, overlap, delay, mode, tls, split in variants:
                with forward_relay(ConnectionTap) as tap, ExitStack() as flows:
                    tap.upstream = secure if tls else plain
                    options = {"path": PATH, "mode": mode, "sc-min-posts-interval-ms": "1"}
                    if reuse is not None:
                        options["reuse-settings"] = reuse
                    if split:
                        options["download-settings"] = {"port": plain, "alpn": ["h2"]}
                    node = {
                        "name": "Relay", "type": "vless", "server": LOOPBACK,
                        "port": tap.server_address[1], "uuid": UUID, "network": "xhttp",
                        "alpn": ["http/1.1"], "tls": tls, "servername": COVER_NAME,
                        "xhttp-opts": options,
                    }
                    config = {
                        "mixed-port": proxy, "proxies": [node],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    counts = []
                    flows.enter_context(running_service(binary, json.dumps(config), proxy, environment={
                        "SSL_CERT_FILE": str(authority),
                    }))
                    wait_for_stream(proxy, ready)
                    for position in range(3):
                        if overlap:
                            flows.enter_context(flow(proxy, origin))
                        else:
                            assert stream_probe(proxy, TARGET, origin, b"check")
                        counts.append(tap.requests.qsize())
                        time.sleep(delay if position == 0 and delay else 0.05)
                    results[f"vless-xhttp-reuse-h1-{label}"] = counts
    return results


def exercise_xhttp_reuse(binary, reference, fixture, running_service, check_config):
    results = exercise_xhttp_h1_reuse(binary, reference, running_service)
    with stream_origin() as origin, stream_origin() as ready:
        upstream, = available_ports(1, udp=True)
        listener = {
            "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID}], "allow-insecure": True, "xhttp-config": {"path": PATH},
        }
        server = {"listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"]}
        variants = (
            ("absent", None, True, 0, 4),
            ("empty", {}, True, 0, 4),
            ("max-concurrency", {"max-concurrency": "1"}, True, 0, 4),
            ("max-connections", {"max-connections": "2"}, True, 0, 4),
            ("max-request-times", {"h-max-request-times": "2"}, True, 0, 4),
            ("max-reuse-times", {"c-max-reuse-times": "1"}, True, 0, 4),
            ("concurrency-exceeds-connections", {"max-concurrency": "1", "max-connections": "1"}, True, 0, 2),
            ("active-past-expiry", {"h-max-reusable-secs": "1"}, True, 1.2, 2),
            ("idle-past-expiry", {"h-max-reusable-secs": "1"}, False, 1.2, 2),
            ("idle-control", {}, False, 1.2, 2),
        )
        with running_service(reference, json.dumps(server), upstream, environment=SERVER_ENV):
            for label, reuse, overlap, delay, size in variants:
                with forward_relay(ConnectionTap) as tap:
                    tap.upstream = upstream
                    proxy, = available_ports(1, udp=True)
                    options = {"path": PATH, "mode": "stream-up"}
                    if reuse is not None:
                        options["reuse-settings"] = reuse
                    node = {
                        "name": "Relay", "type": "vless", "server": LOOPBACK, "port": tap.server_address[1],
                        "uuid": UUID, "network": "xhttp", "alpn": ["h2"], "xhttp-opts": options,
                    }
                    config = {
                        "mixed-port": proxy, "proxies": [node],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    counts = []
                    with running_service(binary, json.dumps(config), proxy), ExitStack() as flows:
                        wait_for_stream(proxy, ready)
                        for position in range(size):
                            if overlap:
                                flows.enter_context(flow(proxy, origin))
                            else:
                                assert stream_probe(proxy, TARGET, origin, b"check")
                            counts.append(tap.requests.qsize())
                            if position == 0 and delay:
                                time.sleep(delay)
                    results[f"vless-xhttp-reuse-h2-{label}"] = counts
    node = {
        "name": "Relay", "type": "vless", "server": LOOPBACK, "port": 443,
        "uuid": UUID, "network": "xhttp",
    }
    for primary, download in ((False, True), (True, False), (True, True)):
        options = {"download-settings": {"reuse-settings": {"max-connections": "invalid"}}} if download else {}
        if primary:
            options["reuse-settings"] = {}
        label = f"primary-{primary}-download-{download}".lower()
        results[f"vless-xhttp-reuse-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [node | {"xhttp-opts": options}]}),
        )
    with (
        cover_site() as (_, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, tempfile.NamedTemporaryFile() as logs,
    ):
        upstream, = available_ports(1, udp=True)
        listener = {
            "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID}], "allow-insecure": True, "xhttp-config": {"path": PATH},
        }
        server = {"listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"]}
        with running_service(reference, json.dumps(server), upstream, environment=SERVER_ENV), forwarder(
            fixture, upstream, certificate, key, capture=logs,
        ) as quic:
            proxy, = available_ports(1, udp=True)
            log_path = Path(logs.name)

            def accepted():
                return log_path.read_text(encoding="utf-8").count("xhttp-h3-accept")

            for label, reuse, mode in (
                ("absent", None, "stream-up"),
                ("empty", {}, "stream-up"),
                ("max-connections", {"max-connections": "2"}, "stream-up"),
                ("max-concurrency", {"max-concurrency": "1"}, "stream-up"),
                ("max-request-times", {"h-max-request-times": "2"}, "stream-up"),
                ("stream-one", {}, "stream-one"),
                ("packet-up", {}, "packet-up"),
                ("parallel", {}, "stream-up"),
            ):
                options = {"path": PATH, "mode": mode, "sc-min-posts-interval-ms": "1"}
                if reuse is not None:
                    options["reuse-settings"] = reuse
                node = {
                    "name": "Relay", "type": "vless", "server": LOOPBACK, "port": quic,
                    "uuid": UUID, "network": "xhttp", "alpn": ["h3"], "tls": True,
                    "servername": COVER_NAME, "xhttp-opts": options,
                }
                config = {
                    "mixed-port": proxy, "proxies": [node],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                counts = []
                start = accepted()
                with running_service(binary, json.dumps(config), proxy, environment={
                    "SSL_CERT_FILE": str(authority),
                }), ExitStack() as flows:
                    wait_for_stream(proxy, ready)
                    if label == "parallel":
                        barrier = Barrier(4, timeout=TIMEOUT)

                        def concurrent_flow(_):
                            barrier.wait()
                            with flow(proxy, origin):
                                barrier.wait()

                        with ThreadPoolExecutor(max_workers=4) as workers:
                            list(workers.map(concurrent_flow, range(4)))
                        counts.append(accepted() - start)
                    else:
                        for _ in range(4):
                            flows.enter_context(flow(proxy, origin))
                            counts.append(accepted() - start)
                results[f"vless-xhttp-reuse-h3-{label}"] = counts
            with forward_relay(ConnectionTap) as tap:
                tap.upstream = upstream
                proxy, = available_ports(1, udp=True)
                for upload, download in (("h2", "h3"), ("h3", "h2")):
                    for label, primary, override in (
                        ("inherit", {"max-connections": "2"}, None),
                        ("override", {"max-connections": "2"}, {}),
                        ("disabled", None, {}),
                    ):
                        down = {
                            "port": quic if download == "h3" else tap.server_address[1],
                            "tls": download == "h3", "alpn": [download],
                        }
                        if override is not None:
                            down["reuse-settings"] = override
                        options = {"path": PATH, "mode": "stream-up", "download-settings": down}
                        if primary is not None:
                            options["reuse-settings"] = primary
                        node = {
                            "name": "Relay", "type": "vless", "server": LOOPBACK,
                            "port": quic if upload == "h3" else tap.server_address[1],
                            "uuid": UUID, "network": "xhttp", "alpn": [upload], "tls": upload == "h3",
                            "servername": COVER_NAME, "xhttp-opts": options,
                        }
                        config = {
                            "mixed-port": proxy, "proxies": [node],
                            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                        }
                        start = accepted()
                        tcp_start = tap.requests.qsize()
                        with running_service(binary, json.dumps(config), proxy, environment={
                            "SSL_CERT_FILE": str(authority),
                        }), ExitStack() as flows:
                            wait_for_stream(proxy, ready)
                            for _ in range(3):
                                flows.enter_context(flow(proxy, origin))
                            quic_count = accepted() - start
                            tcp_count = tap.requests.qsize() - tcp_start
                        results[f"vless-xhttp-reuse-download-{upload}-{download}-{label}"] = (
                            [quic_count, tcp_count] if upload == "h3" else [tcp_count, quic_count]
                        )
    return results
