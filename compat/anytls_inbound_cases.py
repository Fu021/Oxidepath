from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import socket
import socketserver
import ssl
from tempfile import TemporaryDirectory
from threading import Event
import time

from anytls_cases import FRAME, PADDING, PASSWORD
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from http_inbound_cases import FinalPayloadOrigin, forward_relay
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


TARGET = "anytls-inbound.invalid"
DEFAULT_PADDING = (
    b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000"
    b"\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"
)


def frame(command, stream, payload=b""):
    return FRAME.pack(command, stream, len(payload)) + payload


def read_frame(wire):
    raw = wire.read(FRAME.size)
    if not raw:
        return None
    command, stream, size = FRAME.unpack(raw)
    return [command, stream, wire.read(size)]


def auth(password):
    return hashlib.sha256(password.encode()).digest() + b"\x00\x14" + b"\x00" * 20


def settings(version, padding):
    md5 = hashlib.md5(padding).hexdigest()
    return frame(4, 0, f"v={version}\nclient=compat-inbound\npadding-md5={md5}".encode())


@contextmanager
def wire_port(port, tls=None):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as connection:
        sock = connection if tls is None else tls.wrap_socket(connection, server_hostname="anytls-inbound.test")
        with sock, sock.makefile("rb") as wire:
            yield sock, wire


def observe_closed(wire):
    try:
        return read_frame(wire) is None
    except ConnectionError:
        return True


def observe_connections(controller, origin):
    connections = request(controller, "/connections")["body"]["connections"] or []
    return [
        {field: entry["metadata"][field] for field in ("type", "network", "host", "inboundName", "inboundUser")}
        for entry in connections if entry["metadata"]["destinationPort"] == str(origin)
    ]


def frames_until(wire, command, sid):
    frames = []
    while len(frames) < 8:
        event = read_frame(wire)
        if event is None:
            raise AssertionError("unexpected AnyTLS session EOF")
        op, stream, data = event
        frames.append([op, stream, data.decode("ascii", errors="backslashreplace")])
        if (op, stream) == (command, sid):
            return frames
    raise AssertionError(f"missing frame {command}/{sid}: {frames}")


def stream_controls(port, origin, socks_address):
    target = socks_address(LOOPBACK, origin)
    results = {}
    for name, initial, update in (
        ("upgrade", 1, 2), ("repeat", 2, 2), ("legacy", 2, 1), ("wrap", 2, 256),
    ):
        with wire_port(port) as (sock, wire):
            # 目标地址跨两个 PUSH，在两段之间重新协商版本。
            sock.sendall(auth(PASSWORD) + settings(initial, PADDING) + frame(1, 21) + frame(2, 21, target[:2]))
            if initial == 2 and read_frame(wire) != [10, 0, b"v=2"]:
                raise AssertionError("missing initial AnyTLS server settings")
            sock.sendall(settings(update, PADDING) + frame(8, 51))
            controls = frames_until(wire, 9, 51)
            sock.sendall(frame(2, 21, target[2:] + b"ready"))
            results[f"anytls-inbound-pending-{name}"] = controls + frames_until(wire, 2, 21)
    with wire_port(port) as (sock, wire):
        sock.sendall(auth(PASSWORD) + settings(2, PADDING))
        if read_frame(wire) != [10, 0, b"v=2"]:
            raise AssertionError("missing AnyTLS server settings")
        for sid in (31, 32):
            sock.sendall(frame(1, sid) + frame(2, sid, target + b"open"))
            if frames_until(wire, 2, sid) != [[7, sid, ""], [2, sid, "open"]]:
                raise AssertionError(f"AnyTLS stream {sid} did not open")
        # 带错误的 SYN_ACK 应在心跳前关闭对应流。检查其他流和复用同一编号的新流。
        for name, sid, data in (
            ("empty", 31, b""), ("unknown", 47, b"error"), ("active", 31, b"error"),
            ("closed", 31, b"error"),
        ):
            sock.sendall(frame(7, sid, data) + frame(8, 52))
            results[f"anytls-inbound-ack-{name}"] = frames_until(wire, 9, 52)
        sock.sendall(frame(2, 31, b"late") + frame(2, 32, b"kept"))
        results["anytls-inbound-ack-isolation"] = frames_until(wire, 2, 32)
        sock.sendall(frame(1, 31) + frame(2, 31, target + b"again"))
        results["anytls-inbound-ack-reopen"] = frames_until(wire, 2, 31)
        sock.sendall(frame(1, 35) + frame(7, 35, b"cancelled") + frame(8, 53))
        results["anytls-inbound-ack-pending"] = frames_until(wire, 9, 53)
    with forward_relay(UploadSink) as sink, wire_port(port) as (sock, wire):
        sock.sendall(auth(PASSWORD) + settings(2, PADDING))
        if read_frame(wire) != [10, 0, b"v=2"]:
            raise AssertionError("missing AnyTLS server settings")
        address = socks_address(LOOPBACK, sink.server_address[1])
        # 在收到确认前一次写入开流、目标、数据和 FIN，等源站读到 EOF 再检查回复。
        for sid, size in enumerate((1, 512, 32768, 65535 - len(address)), 41):
            payload = bytes([sid]) * size
            sock.sendall(frame(1, sid) + frame(2, sid, address + payload) + frame(3, sid))
            delivered = sink.requests.get(timeout=TIMEOUT)
            sock.sendall(frame(8, sid))
            results[f"anytls-inbound-first-fin-{size}"] = {
                "delivered": delivered == payload, "responses": frames_until(wire, 9, sid),
            }
    return results


class UploadSink(socketserver.StreamRequestHandler):
    timeout = TIMEOUT

    def handle(self):
        self.server.requests.put(self.rfile.read())


def final_payloads(port, controller, socks_address):
    results = {}
    with forward_relay(FinalPayloadOrigin) as origin, wire_port(port) as (sock, wire):
        sock.sendall(auth(PASSWORD) + settings(2, PADDING))
        if read_frame(wire) != [10, 0, b"v=2"]:
            raise AssertionError("missing AnyTLS server settings")
        target = socks_address(LOOPBACK, origin.server_address[1])
        for sid, size in enumerate((128, 512, 8192, 32768, 65535), 1):
            if sid == 1:
                # 保持源站连接，检查代理是否仍在等待对端关闭。
                origin.release = Event()
            sock.sendall(frame(1, sid) + frame(2, sid, target + b"ping"))
            if read_frame(wire) != [7, sid, b""] or read_frame(wire) != [2, sid, b"pong"]:
                raise AssertionError(f"AnyTLS stream {sid} did not open")
            if sid == 1 and not observe_connections(controller, origin.server_address[1]):
                raise AssertionError("AnyTLS stream missing before FIN")
            payload = bytes([sid]) * size
            # 同次写入 FIN 两侧的数据。用心跳确认旧流不再回写且会话仍能接收新流。
            sock.sendall(frame(2, sid, payload) + frame(3, sid) + frame(2, sid, b"ignored"))
            final = origin.requests.get(timeout=TIMEOUT)
            if sid == 1:
                deadline = time.monotonic() + 2
                while observe_connections(controller, origin.server_address[1]) and time.monotonic() < deadline:
                    time.sleep(0.02)
                results["anytls-inbound-fin-release"] = not observe_connections(controller, origin.server_address[1])
                origin.release.set()
                del origin.release
            sock.sendall(frame(8, 1000 + sid))
            results[f"anytls-inbound-fin-{size}"] = {
                "delivered": final == payload, "heartbeat": read_frame(wire) == [9, 1000 + sid, b""],
            }
    return results


def exercise_anytls_inbound(binary, reference, running_service, socks_address):
    results = {}
    with (
        TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin("::1") as origin6,
        stream_origin() as ready, udp_socket(timeout=3) as udp4, udp_socket("::1", timeout=3) as udp6,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "anytls-inbound",
            "subjectAltName=DNS:anytls-inbound.test\nextendedKeyUsage=serverAuth\n",
        )
        client_certificate, client_key = issue_certificate(
            directory, authority, "anytls-client", "extendedKeyUsage=clientAuth\n",
        )
        clear_port, tls_port, mtls_port, controller, proxy = available_ports(5)
        common = {
            "name": "Incoming", "type": "anytls", "listen": LOOPBACK,
            "users": {"allowed": PASSWORD, "denied": "anytls-fixture-denied"},
        }
        tls_options = {"certificate": certificate.read_text(), "private-key": key.read_text()}
        config = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "listeners": [
                common | {"port": clear_port, "allow-insecure": True, "padding-scheme": PADDING.decode()},
                common | tls_options | {"name": "TLS", "port": tls_port},
                common | tls_options | {
                    "name": "Verified", "port": mtls_port, "client-auth-type": "require-and-verify",
                    "client-auth-cert": authority[0].read_text(),
                },
            ],
            "hosts": {TARGET: LOOPBACK, "blocked.anytls-inbound.invalid": LOOPBACK},
            "rules": [
                "IN-USER,denied,REJECT",
                "AND,((IN-TYPE,ANYTLS),(DOMAIN,blocked.anytls-inbound.invalid)),REJECT",
                "IN-NAME,Incoming/TLS/Verified,DIRECT", "MATCH,REJECT",
            ],
        }
        node = {
            "name": "TLS", "type": "anytls", "server": LOOPBACK, "port": tls_port,
            "password": PASSWORD, "sni": "anytls-inbound.test", "udp": True,
        }
        client_config = {
            "mixed-port": proxy, "proxies": [node],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,TLS"],
        }
        context = ssl.create_default_context(cafile=str(authority[0]))
        verified = ssl.create_default_context(cafile=str(authority[0]))
        verified.load_cert_chain(client_certificate, client_key)
        domain = socks_address(TARGET, origin)
        with (
            running_service(binary, json.dumps(config), clear_port),
            running_service(
                reference, json.dumps(client_config), proxy,
                environment={"SSL_CERT_FILE": str(authority[0])},
            ),
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            results.update(stream_controls(clear_port, origin, socks_address))
            results.update(final_payloads(clear_port, controller, socks_address))
            with wire_port(clear_port) as (sock, wire):
                sock.sendall(auth(PASSWORD) + settings(2, DEFAULT_PADDING) + frame(8, 41))
                results["anytls-inbound-settings"] = [
                    [command, stream, data.decode()] for command, stream, data in (read_frame(wire) for _ in range(3))
                ]
                sock.sendall(frame(1, 11) + frame(2, 11, domain + b"first"))
                results["anytls-inbound-first-stream"] = read_frame(wire) == [7, 11, b""] and read_frame(wire) == [2, 11, b"first"]
                results["anytls-inbound-metadata"] = observe_connections(controller, origin)
                sock.sendall(frame(1, 12) + frame(2, 12, socks_address("::1", origin6) + b"second"))
                results["anytls-inbound-second-stream"] = read_frame(wire) == [7, 12, b""] and read_frame(wire) == [2, 12, b"second"]
                sock.sendall(frame(3, 11) + frame(2, 12, b"still-open"))
                results["anytls-inbound-fin"] = read_frame(wire) == [2, 12, b"still-open"]
            with wire_port(clear_port) as (sock, wire):
                sock.sendall(auth(PASSWORD) + settings(1, PADDING) + frame(1, 1) + frame(2, 1, domain + b"v1"))
                results["anytls-inbound-version-one"] = read_frame(wire) == [2, 1, b"v1"]
            with wire_port(clear_port) as (sock, wire):
                sock.sendall(auth("wrong-password") + settings(2, PADDING))
                results["anytls-inbound-wrong-password"] = observe_closed(wire)
            with wire_port(clear_port) as (sock, wire):
                sock.sendall(auth(PASSWORD)[:32])
                results["anytls-inbound-short-first-read"] = observe_closed(wire)
            with wire_port(clear_port) as (sock, wire):
                sock.sendall(auth(PASSWORD) + frame(1, 1))
                results["anytls-inbound-missing-settings"] = read_frame(wire) == [5, 0, b"client did not send its settings"]
            with wire_port(clear_port) as (sock, wire):
                sock.sendall(auth("anytls-fixture-denied") + settings(2, PADDING) + frame(1, 1) + frame(2, 1, domain))
                results["anytls-inbound-user-rule"] = [read_frame(wire), read_frame(wire), read_frame(wire)] == [
                    [10, 0, b"v=2"], [7, 1, b""], [3, 1, b""],
                ]
            try:
                results["anytls-inbound-type-rule"] = not stream_probe(proxy, "blocked.anytls-inbound.invalid", origin, b"blocked", timeout=2)
            except (ConnectionError, TimeoutError):
                results["anytls-inbound-type-rule"] = True
            results["anytls-inbound-tls"] = stream_probe(proxy, TARGET, origin, b"anytls-tls")
            with wire_port(mtls_port, verified) as (sock, wire):
                sock.sendall(auth(PASSWORD) + settings(1, DEFAULT_PADDING) + frame(1, 1) + frame(2, 1, domain + b"verified"))
                results["anytls-inbound-mtls"] = read_frame(wire) == [2, 1, b"verified"]
            try:
                with wire_port(mtls_port, context) as (sock, wire):
                    sock.sendall(auth(PASSWORD) + settings(2, DEFAULT_PADDING))
                    results["anytls-inbound-mtls-reject"] = observe_closed(wire)
            except (ConnectionError, ssl.SSLError):
                results["anytls-inbound-mtls-reject"] = True
            with udp_socket(timeout=3) as sender:
                addr4 = socks_address(*udp4.getsockname())
                addr6 = socks_address(*udp6.getsockname()[:2])
                peer = round_trip(sender, proxy, udp4, addr4, addr4)
                results["anytls-inbound-uot-v2-ipv6"] = round_trip(sender, proxy, udp6, addr6, addr6)[0] == "::1"
                results["anytls-inbound-uot-v2-empty"] = round_trip(sender, proxy, udp4, addr4, addr4, b"") == peer
            with wire_port(clear_port) as (sock, wire):
                uot = socks_address("sp.udp-over-tcp.arpa", 0)
                packet = b"\x00" + addr4[1:] + b"\x00\x03udp"
                sock.sendall(auth(PASSWORD) + settings(1, PADDING) + frame(1, 8) + frame(2, 8, uot + packet))
                data, peer = udp4.recvfrom(64)
                udp4.sendto(data, peer)
                results["anytls-inbound-uot-v1"] = data == b"udp" and read_frame(wire) == [2, 8, packet]
            with wire_port(clear_port) as (sock, wire):
                uot = socks_address("sp.v2.udp-over-tcp.arpa", 0) + b"\x01" + addr4
                packet = b"\x00\x09connected"
                sock.sendall(auth(PASSWORD) + settings(2, PADDING) + frame(1, 9) + frame(2, 9, uot + packet))
                data, peer = udp4.recvfrom(64)
                udp4.sendto(data, peer)
                results["anytls-inbound-uot-v2-connected"] = (
                    data == b"connected" and [read_frame(wire) for _ in range(3)] == [
                        [10, 0, b"v=2"], [7, 9, b""], [2, 9, packet],
                    ]
                )
    return results
