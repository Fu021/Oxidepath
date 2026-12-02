import json
from pathlib import Path
import select
import socket
from socketserver import StreamRequestHandler
import ssl
import tempfile

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket, wait_for_udp
from vmess_cases import UUID


PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, SETTINGS, PING, GOAWAY, WINDOW_UPDATE = 0, 1, 4, 6, 7, 8
END_STREAM, END_HEADERS, PADDED = 1, 4, 8


class H2TransportRelay(StreamRequestHandler):
    rbufsize = 0

    def setup(self):
        self.request.settimeout(TIMEOUT)
        if self.server.tls is not None:
            self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def finish(self):
        try:
            super().finish()
        finally:
            self.connection.close()

    def send_frame(self, kind, flags=0, stream=0, payload=b""):
        packet = len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big")
        self.connection.sendall(packet + payload)

    def receive_frame(self):
        header = self.read_exact(9)
        size = int.from_bytes(header[:3], "big")
        stream = int.from_bytes(header[5:], "big") & 0x7fffffff
        return header[3], header[4], stream, self.read_exact(size)

    def read_exact(self, size):
        result = bytearray()
        while len(result) < size:
            chunk = self.rfile.read(size - len(result))
            if not chunk:
                raise EOFError
            result.extend(chunk)
        return bytes(result)

    def control_frame(self, kind, flags, payload):
        if kind == SETTINGS and flags == 0:
            self.send_frame(SETTINGS, flags=1)
        elif kind == PING and flags == 0:
            self.send_frame(PING, flags=1, payload=payload)

    def handle(self):
        try:
            if self.read_exact(len(PREFACE)) != PREFACE:
                return
            self.send_frame(SETTINGS)
            while True:
                kind, flags, stream, payload = self.receive_frame()
                if kind == HEADERS and flags & END_HEADERS:
                    break
                self.control_frame(kind, flags, payload)
            with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
                self.send_frame(HEADERS, END_HEADERS, stream, b"\x88")
                self.relay_stream(upstream, stream)
        except (BrokenPipeError, ConnectionResetError, EOFError):
            return

    def relay_stream(self, upstream, identity):
        while True:
            if self.server.tls is not None and self.connection.pending():
                ready = (self.connection,)
            else:
                ready = select.select((self.connection, upstream), [], [], TIMEOUT)[0]
            if not ready:
                return
            for source in ready:
                if source is upstream:
                    data = upstream.recv(16_384)
                    if not data:
                        self.send_frame(DATA, END_STREAM, identity)
                        return
                    self.send_frame(DATA, 0, identity, data)
                    continue
                kind, flags, stream, payload = self.receive_frame()
                if kind == GOAWAY:
                    return
                if kind != DATA or stream != identity:
                    self.control_frame(kind, flags, payload)
                    continue
                if payload:
                    if flags & PADDED:
                        upstream.sendall(payload[1:len(payload) - payload[0]])
                    else:
                        upstream.sendall(payload)
                    credit = len(payload).to_bytes(4, "big")
                    self.send_frame(WINDOW_UPDATE, payload=credit)
                    self.send_frame(WINDOW_UPDATE, stream=identity, payload=credit)
                if flags & END_STREAM:
                    upstream.shutdown(socket.SHUT_WR)


def exercise_v2ray_h2(client, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as target, udp_socket() as udp_origin, udp_socket() as sender,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "h2-edge",
            "subjectAltName=DNS:h2-edge.test\nextendedKeyUsage=serverAuth\n",
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        tls.set_alpn_protocols(["h2"])
        trust = {"SSL_CERT_FILE": str(authority[0])}
        ready, vmess, vless = available_ports(3, udp=True)
        domain = "h2.v2ray.invalid"
        server = {
            "mixed-port": ready,
            "listeners": [{
                "name": protocol, "type": protocol, "listen": LOOPBACK, "port": port,
                "users": [{"username": "fixture", "uuid": UUID}],
            } | extra for protocol, port, extra in (
                ("vmess", vmess, {}), ("vless", vless, {"allow-insecure": True}),
            )],
            "hosts": {domain: LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(reference, json.dumps(server), ready):
            for protocol, port, options in (
                ("vmess", vmess, {"alterId": 0, "cipher": "aes-128-gcm"}),
                ("vless", vless, {"h2-opts": {"host": ["edge.test"], "path": "/relay"}}),
            ):
                for security in ("cleartext", "tls"):
                    mixed, = available_ports(1, udp=True)
                    with forward_relay(H2TransportRelay) as upstream:
                        upstream.upstream = port
                        upstream.tls = tls if security == "tls" else None
                        node = {
                            "name": "Relay", "type": protocol, "server": LOOPBACK,
                            "port": upstream.server_address[1], "uuid": UUID,
                            "network": "h2", "udp": True,
                        } | options
                        if security == "tls":
                            node |= {"tls": True, "servername": "h2-edge.test", "alpn": ["http/1.1"]}
                        config = {
                            "mixed-port": mixed, "proxies": [node],
                            "rules": [f"DOMAIN,{domain},Relay", "NETWORK,udp,Relay", "MATCH,DIRECT"],
                        }
                        with running_service(client, json.dumps(config), mixed, environment=trust):
                            wait_for_stream(mixed, target)
                            prefix = f"{protocol}-h2-{security}"
                            results[f"{prefix}-tcp"] = stream_probe(
                                mixed, domain, target, bytes(range(256)) * 145,
                            )
                            if protocol == "vmess":
                                address = socks_address(*udp_origin.getsockname())
                                results[f"{prefix}-udp"] = bool(
                                    wait_for_udp(sender, mixed, udp_origin, address)
                                )
    return results
