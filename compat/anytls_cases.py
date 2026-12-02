from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
from queue import Queue
import socketserver
import ssl
import struct
import tempfile
from threading import Thread

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp


PASSWORD = "oxidepath-anytls-test"
PADDING = b"stop=4\n0=20-20\n1=90-90\n2=120-120\n3=160-160"
FRAME = struct.Struct("!BIH")


class AnyTlsWire(socketserver.StreamRequestHandler):
    def send(self, command, stream, payload=b""):
        self.wfile.write(FRAME.pack(command, stream, len(payload)) + payload)

    def handle(self):
        self.connection.settimeout(TIMEOUT)
        try:
            password = self.rfile.read(32)
            if password != hashlib.sha256(PASSWORD.encode()).digest():
                return
            length, = struct.unpack("!H", self.rfile.read(2))
            padding = self.rfile.read(length)
            label = None
            awaiting_destination = set()
            while raw := self.rfile.read(FRAME.size):
                command, stream, size = FRAME.unpack(raw)
                payload = self.rfile.read(size)
                if command == 4:
                    settings = dict(line.split("=", 1) for line in payload.decode().splitlines())
                    label = settings["client"]
                    self.server.settings.put((
                        label, length, not any(padding), settings["v"], settings["padding-md5"],
                    ))
                    self.send(10, 0, b"v=2")
                    self.send(6, 0, PADDING)
                elif command == 1:
                    awaiting_destination.add(stream)
                    self.server.streams.put((label, stream))
                elif command == 2 and stream in awaiting_destination:
                    awaiting_destination.remove(stream)
                    self.send(7, stream)
                elif command == 2:
                    self.send(2, stream, payload)
                elif command == 3 and label == "reuse":
                    self.send(8, stream)
                elif command == 9:
                    self.server.heartbeats.put(stream)
        except (ConnectionError, TimeoutError, ssl.SSLError):
            pass


@contextmanager
def wire_server(certificate, key, *, version=None, curve=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    if version is not None:
        context.minimum_version = context.maximum_version = version
    if curve is not None:
        context.set_ecdh_curve(curve)
    with socketserver.ThreadingTCPServer((LOOPBACK, 0), AnyTlsWire) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.daemon_threads = True
        server.settings = Queue()
        server.streams = Queue()
        server.heartbeats = Queue()
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def observe_sessions(binary, running_service, origin, certificate, key, authority):
    with wire_server(certificate, key) as wire:
        proxy, controller = available_ports(2)
        node = {
            "type": "anytls", "server": LOOPBACK, "port": wire.server_address[1],
            "password": PASSWORD, "sni": "anytls.test",
        }
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [
                node | {"name": "Reuse", "client-metadata": "reuse"},
                node | {"name": "Fresh", "client-metadata": "fresh", "disable-reuse": True},
            ],
            "rules": ["DOMAIN,reuse.invalid,Reuse", "DOMAIN,fresh.invalid,Fresh", "MATCH,DIRECT"],
        }
        with running_service(
            binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority)},
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, origin)
            for expected in (1, 2):
                assert stream_probe(proxy, "reuse.invalid", 1, b"reuse")
                assert wire.heartbeats.get(timeout=TIMEOUT) == expected
            for _ in range(2):
                assert stream_probe(proxy, "fresh.invalid", 1, b"fresh")
            return {
                "anytls-wire-streams": [list(wire.streams.get(timeout=TIMEOUT)) for _ in range(4)],
                "anytls-wire-settings": [
                    list(wire.settings.get(timeout=TIMEOUT)) for _ in range(3)
                ],
                "anytls-wire-heartbeat": True,
            }


def rejects(proxy, host, origin):
    try:
        return not stream_probe(proxy, host, origin, b"rejected", timeout=1)
    except (ConnectionError, TimeoutError):
        return True


def exercise_anytls(client, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin("::1") as origin6, udp_socket() as first, udp_socket("::1") as second,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "anytls-server",
            "subjectAltName=DNS:anytls.test\nextendedKeyUsage=serverAuth\n",
        )
        upstream, proxy, controller = available_ports(3)
        server_config = {
            "listeners": [{
                "name": "server", "type": "anytls", "listen": LOOPBACK, "port": upstream,
                "users": {"test": PASSWORD}, "certificate": certificate.read_text(),
                "private-key": key.read_text(),
                "padding-scheme": PADDING.decode(),
            }],
            "hosts": {
                "anytls-target.invalid": LOOPBACK, "anytls-wrong-password.invalid": LOOPBACK,
                "anytls-wrong-name.invalid": LOOPBACK, "anytls-no-reuse.invalid": LOOPBACK,
            },
            "rules": ["IN-NAME,server,DIRECT", "MATCH,REJECT"],
        }
        node = {
            "name": "Relay", "type": "anytls", "server": LOOPBACK, "port": upstream,
            "password": PASSWORD, "udp": True, "sni": "anytls.test", "alpn": ["h2", "http/1.1"],
            "client-metadata": "oxidepath-compat", "idle-session-check-interval": 10,
            "idle-session-timeout": 10, "min-idle-session": 1,
        }
        client_config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [
                node,
                node | {"name": "WrongPassword", "password": "wrong"},
                node | {"name": "WrongName", "sni": "wrong.invalid"},
                node | {"name": "NoReuse", "disable-reuse": True},
            ],
            "rules": [
                "DOMAIN,anytls-wrong-password.invalid,WrongPassword",
                "DOMAIN,anytls-wrong-name.invalid,WrongName",
                "DOMAIN,anytls-no-reuse.invalid,NoReuse",
                "MATCH,Relay",
            ],
        }
        with (
            running_service(reference, json.dumps(server_config), upstream),
            running_service(
                client, json.dumps(client_config), proxy,
                environment={"SSL_CERT_FILE": str(authority[0])},
            ),
            udp_socket() as udp,
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, origin)
            view = request(controller, "/proxies/Relay")["body"]
            results["anytls-inventory"] = {
                field: view[field] for field in ("name", "type", "udp", "uot", "alive")
            }
            results["anytls-tcp-domain"] = stream_probe(
                proxy, "anytls-target.invalid", origin, STREAM_PAYLOAD * 4,
            )
            results["anytls-tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"ipv6")
            results["anytls-tcp-two-streams"] = all(
                stream_probe(proxy, LOOPBACK, origin, payload) for payload in (b"first", b"second")
            )
            results["anytls-reject-password"] = rejects(proxy, "anytls-wrong-password.invalid", origin)
            results["anytls-reject-server-name"] = rejects(proxy, "anytls-wrong-name.invalid", origin)
            results["anytls-disable-reuse-tcp"] = stream_probe(
                proxy, "anytls-no-reuse.invalid", origin, b"disabled",
            )
            first_address = socks_address(*first.getsockname())
            second_address = socks_address(*second.getsockname()[:2])
            peer = wait_for_udp(udp, proxy, first, first_address)
            peer6 = round_trip(udp, proxy, second, second_address, second_address, b"ipv6-datagram")
            results["anytls-udp-multitarget"] = (
                peer6[0] == "::1" and
                round_trip(udp, proxy, first, first_address, first_address, b"") == peer
            )
        results.update(observe_sessions(client, running_service, origin, certificate, key, authority[0]))
    return results
