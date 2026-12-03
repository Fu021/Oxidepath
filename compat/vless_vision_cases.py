from contextlib import contextmanager
from hashlib import sha256, shake_256
import json
from pathlib import Path
import socket
import socketserver
import ssl
import tempfile
from threading import Thread

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import (
    STREAM_PAYLOAD, StreamingOrigin, stream_origin, stream_probe, wait_for_stream,
)
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import START_TIMEOUT, round_trip, udp_socket
from vless_cases import UUID


FLOW = "xtls-rprx-vision"
SERVER_NAME = "vless-vision.test"


@contextmanager
def tls_origin(certificate, key, handler=StreamingOrigin):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)

    class Origin(socketserver.ThreadingTCPServer):
        daemon_threads = True

        def get_request(self):
            client, address = super().get_request()
            try:
                client.settimeout(TIMEOUT)
                return context.wrap_socket(client, server_side=True), address
            except OSError:
                client.close()
                raise

    with Origin((LOOPBACK, 0), handler) as server:
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


class AsymmetricOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        download = shake_256(b"vision-asymmetric-download").digest(2 * 1024 * 1024)
        upload_size = 1024 * 1024
        with self.request.makefile("rb") as stream:
            if stream.read(1) != b"D":
                return
            self.request.sendall(download)
            upload = stream.read(upload_size)
            if len(upload) == upload_size:
                self.request.sendall(sha256(upload).digest() + b"done")


def asymmetric_round_trip(proxy, origin, ca):
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    download = shake_256(b"vision-asymmetric-download").digest(2 * 1024 * 1024)
    upload = shake_256(b"vision-asymmetric-upload").digest(1024 * 1024)
    target = f"{LOOPBACK}:{origin}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        with client.makefile("rb") as stream:
            if stream.readline().split()[1:2] != [b"200"]:
                return False
            while stream.readline() not in (b"", b"\r\n"):
                pass
        with context.wrap_socket(client, server_hostname=SERVER_NAME) as connection:
            with connection.makefile("rb") as stream:
                connection.sendall(b"D")
                if stream.read(len(download)) != download:
                    return False
                connection.sendall(upload)
                return stream.read(36) == sha256(upload).digest() + b"done"


def inner_tls_round_trip(proxy, origin, ca, version):
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = context.maximum_version = version
    target = f"{LOOPBACK}:{origin}"
    payload = (
        shake_256(b"vless-vision-inner-tls").digest(512 * 1024)
        if version == ssl.TLSVersion.TLSv1_3 else STREAM_PAYLOAD
    )
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        with client.makefile("rb") as stream:
            if stream.readline().split()[1:2] != [b"200"]:
                return None
            while stream.readline() not in (b"", b"\r\n"):
                pass
        with context.wrap_socket(client, server_hostname=SERVER_NAME) as connection:
            with connection.makefile("rb") as stream:
                for message in (b"first", payload, b"last"):
                    connection.sendall(message)
                    if stream.read(len(message)) != message:
                        return None
            return connection.version()


def forwards(proxy, target, origin):
    try:
        return stream_probe(proxy, target, origin, b"vision echo", timeout=1)
    except (ConnectionError, TimeoutError):
        return False


def exercise_vless_vision(client, reference, running_service, check_config, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin() as ready,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-vision",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trusted = {"SSL_CERT_FILE": str(authority[0])}
        with (
            tls_origin(certificate, key) as inner,
            tls_origin(certificate, key, AsymmetricOrigin) as asymmetric,
        ):
            for name, flow, tls in (
                ("tls", FLOW, True),
                ("suffix", f"{FLOW}-udp443", True),
                ("plain", FLOW, False),
            ):
                upstream, proxy = available_ports(2, udp=True)
                listener = {
                    "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
                    "users": [{"uuid": UUID, "flow": FLOW}],
                }
                if tls:
                    listener |= {"certificate": certificate.read_text(), "private-key": key.read_text()}
                else:
                    listener["allow-insecure"] = True
                node = {
                    "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
                    "uuid": UUID, "flow": flow, "tls": tls, "servername": SERVER_NAME, "udp": True,
                }
                domain = "vless-vision-target.invalid"
                server = {
                    "log-level": "debug", "listeners": [listener],
                    "hosts": {domain: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                config = {
                    "mixed-port": proxy, "proxies": [node],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                encoded = json.dumps(config)
                prefix = f"vless-vision-{name}"
                results[f"{prefix}-config"] = check_config(client, encoded)
                if results[f"{prefix}-config"]["exit"] != 0:
                    continue
                with (
                    running_service(reference, json.dumps(server), upstream) as upstream_dir,
                    running_service(client, encoded, proxy, environment=trusted),
                    udp_socket(timeout=START_TIMEOUT) as sender,
                    udp_socket(timeout=START_TIMEOUT) as target,
                    udp_socket(timeout=START_TIMEOUT) as second,
                ):
                    wait_for_stream(proxy, ready)
                    results[f"{prefix}-plain-target"] = forwards(proxy, domain, origin)
                    if not tls:
                        continue
                    log = upstream_dir / "proxy.log"
                    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                        key_name = f"{prefix}-inner-{version.name}"
                        start = log.stat().st_size
                        results[key_name] = inner_tls_round_trip(
                            proxy, inner, authority[0], version,
                        )
                        with log.open("rb") as upstream_log:
                            upstream_log.seek(start)
                            trace = upstream_log.read()
                        results[f"{key_name}-direct"] = {
                            direction: f"XTLS Vision direct {direction} start".encode() in trace
                            for direction in ("read", "write")
                        }
                    results[f"{prefix}-inner-asymmetric"] = asymmetric_round_trip(
                        proxy, asymmetric, authority[0],
                    )
                    address = socks_address(*target.getsockname())
                    peer = round_trip(sender, proxy, target, address, address)
                    results[f"{prefix}-udp"] = round_trip(
                        sender, proxy, target, address, address, b"vision udp",
                    ) == peer
                    address = socks_address(*second.getsockname())
                    results[f"{prefix}-udp-second-target"] = round_trip(
                        sender, proxy, second, address, address, b"vision second target",
                    ) == peer
    return results
