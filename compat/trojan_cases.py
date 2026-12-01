from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import queue
import socket
import socketserver
import ssl
import struct
import tempfile
import threading

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket, wait_for_udp


def read_address(stream):
    first = stream.read(1)
    if not first:
        raise EOFError
    address_type = first[0]
    if address_type == 3:
        host = stream.read(stream.read(1)[0]).decode()
    else:
        family, size = {1: (socket.AF_INET, 4), 4: (socket.AF_INET6, 16)}[address_type]
        host = socket.inet_ntop(family, stream.read(size))
    port, = struct.unpack("!H", stream.read(2))
    return address_type, host, port


def address_bytes(address_type, host, port):
    if address_type == 3:
        encoded = host.encode()
        address = bytes([len(encoded)]) + encoded
    else:
        address = socket.inet_pton({1: socket.AF_INET, 4: socket.AF_INET6}[address_type], host)
    return bytes([address_type]) + address + struct.pack("!H", port)


class TrojanUpstream(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        try:
            password = self.rfile.read(56)
            assert self.rfile.read(2) == b"\r\n"
            command = self.rfile.read(1)[0]
            address_type, host, port = read_address(self.rfile)
            assert self.rfile.read(2) == b"\r\n"
            self.server.requests.put({
                "password": password.decode(),
                "command": command,
                "address-type": address_type,
                "host": host,
                "port": port,
                "sni": getattr(self.connection, "observed_server_name", None),
                "alpn": self.connection.selected_alpn_protocol(),
            })
            if command == 3:
                while True:
                    address = read_address(self.rfile)
                    length, = struct.unpack("!H", self.rfile.read(2))
                    assert self.rfile.read(2) == b"\r\n"
                    data = self.rfile.read(length)
                    self.server.packets.put((address, data))
                    frame = address_bytes(*address) + struct.pack("!H", len(data)) + b"\r\n" + data
                    if data == b"fragment":
                        self.wfile.write(frame[:3])
                        self.wfile.flush()
                        self.server.fragment_started.set()
                        assert self.server.fragment_continue.wait(TIMEOUT)
                        self.wfile.write(frame[3:])
                    else:
                        self.wfile.write(frame)
            else:
                while data := self.rfile.read1(65536):
                    self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, EOFError, TimeoutError, ssl.SSLError):
            pass


@contextmanager
def trojan_upstream(context):
    with socketserver.ThreadingTCPServer((LOOPBACK, 0), TrojanUpstream) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.daemon_threads = True
        server.requests = queue.Queue()
        server.packets = queue.Queue()
        server.fragment_started = threading.Event()
        server.fragment_continue = threading.Event()
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def exercise_trojan(binary, running_service, echo_origin, wait_for_forwarding, probe, check_config, socks_address):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, echo_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan-proxy",
            "subjectAltName=DNS:proxy.test\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        context.set_alpn_protocols(["h2", "http/1.1"])
        context.set_servername_callback(
            lambda connection, name, _: setattr(connection, "observed_server_name", name)
        )
        with trojan_upstream(context) as upstream:
            password = "test-" + "password"
            base = {
                "name": "Trojan", "type": "trojan", "server": LOOPBACK,
                "port": upstream.server_address[1], "password": password, "sni": "proxy.test",
            }

            def configuration(options):
                proxy, controller = available_ports(2)
                config = (
                    f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
                    f"secret: {json.dumps(SECRET)}\nproxies: {json.dumps([base | options])}\n"
                    "hosts: {'trojan-udp.test': '127.0.0.1'}\n"
                    "proxy-groups: [{name: Out, type: select, proxies: [Trojan, DIRECT]}]\n"
                    f"rules: ['DST-PORT,{ready.server_address[1]},DIRECT', 'MATCH,Out', 'MATCH,DIRECT']\n"
                )
                return config, proxy, controller

            for name, options in (
                ("valid", {}),
                ("empty-password", {"password": ""}),
                ("unsupported-network", {"network": "invalid"}),
                ("udp", {"udp": True}),
            ):
                results[f"trojan-config-{name}"] = check_config(binary, configuration(options)[0])

            config, proxy, controller = configuration({})
            with running_service(binary, config, proxy, environment={"SSL_CERT_FILE": str(authority[0])}):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready.server_address[1])
                view = request(controller, "/proxies/Trojan")["body"]
                results["trojan-inventory"] = {
                    key: view[key] for key in ("name", "type", "udp", "alive", "provider-name")
                }
                for label, host, protocol in (
                    ("ipv4", LOOPBACK, "socks5"),
                    ("ipv6", "::1", "socks5"),
                    ("domain", "trojan-target.invalid", "1.1"),
                ):
                    response = probe(proxy, host, 10085, protocol, "DIRECT")
                    packet = upstream.requests.get(timeout=TIMEOUT)
                    packet["password"] = packet["password"] == hashlib.sha224(password.encode()).hexdigest()
                    packet["echoed"] = response["payload"] == b"oxidepath\x00\xff\r\n".hex()
                    results[f"trojan-connect-{label}"] = packet
                with udp_socket() as client, udp_socket() as origin:
                    wait_for_udp(client, proxy, origin, socks_address(*origin.getsockname()))
                    results["trojan-udp-disabled-falls-through"] = upstream.requests.empty()
            config, proxy, controller = configuration({"udp": True})
            with running_service(binary, config, proxy, environment={"SSL_CERT_FILE": str(authority[0])}):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready.server_address[1])
                view = request(controller, "/proxies/Trojan")["body"]
                results["trojan-udp-inventory"] = view["udp"]
                with udp_socket() as client:
                    client.settimeout(TIMEOUT)
                    for label, host, port, data in (
                        ("first", LOOPBACK, 10085, b"trojan\x00udp"),
                        ("second", "127.0.0.2", 10086, b"other"),
                        ("ipv6", "::1", 10087, b"ipv6"),
                        ("empty", LOOPBACK, 10085, b""),
                    ):
                        target = socks_address(host, port)
                        client.sendto(b"\0\0\0" + target + data, (LOOPBACK, proxy))
                        received, _ = client.recvfrom(65535)
                        address, payload = upstream.packets.get(timeout=TIMEOUT)
                        results[f"trojan-udp-{label}"] = {
                            "target": list(address),
                            "payload": payload.hex(),
                            "reply": received == b"\0\0\0" + target + data,
                        }
                    target = socks_address(LOOPBACK, 10085)
                    client.sendto(b"\0\0\0" + target + b"fragment", (LOOPBACK, proxy))
                    assert upstream.fragment_started.wait(TIMEOUT)
                    client.sendto(b"\0\0\0" + target + b"interleaved", (LOOPBACK, proxy))
                    upstream.fragment_continue.set()
                    replies = {client.recvfrom(65535)[0], client.recvfrom(65535)[0]}
                    results["trojan-udp-fragmented"] = replies == {
                        b"\0\0\0" + target + b"fragment",
                        b"\0\0\0" + target + b"interleaved",
                    }
                    for _ in range(2):
                        upstream.packets.get(timeout=TIMEOUT)
                    domain = socks_address("trojan-udp.test", 10085)
                    client.sendto(b"\0\0\0" + domain + b"domain", (LOOPBACK, proxy))
                    received, _ = client.recvfrom(65535)
                    address, payload = upstream.packets.get(timeout=TIMEOUT)
                    results["trojan-udp-domain"] = {
                        "target": list(address),
                        "payload": payload.hex(),
                        "reply": received == b"\0\0\0" + target + b"domain",
                    }
                    data = b"x" * 9001
                    client.sendto(b"\0\0\0" + target + data, (LOOPBACK, proxy))
                    replies = [client.recvfrom(65535)[0], client.recvfrom(65535)[0]]
                    packets = [upstream.packets.get(timeout=TIMEOUT) for _ in range(2)]
                    results["trojan-udp-split"] = {
                        "lengths": [len(payload) for _, payload in packets],
                        "target": all(address == (1, LOOPBACK, 10085) for address, _ in packets),
                        "reassembled": b"".join(reply[len(target) + 3:] for reply in replies) == data,
                    }
                    header = upstream.requests.get(timeout=TIMEOUT)
                    results["trojan-udp-header"] = {
                        **header,
                        "password": header["password"] == hashlib.sha224(password.encode()).hexdigest(),
                    }

            for label, options, environment in (
                ("untrusted", {}, {}),
                ("wrong-name", {"sni": "wrong.test"}, {"SSL_CERT_FILE": str(authority[0])}),
                ("skip", {"skip-cert-verify": True}, {}),
                ("pin", {"fingerprint": hashlib.sha256(
                    ssl.PEM_cert_to_DER_cert(certificate.read_text())
                ).hexdigest()}, {}),
                ("alpn", {"alpn": ["http/1.1"]}, {"SSL_CERT_FILE": str(authority[0])}),
            ):
                config, proxy, _ = configuration(options)
                with running_service(binary, config, proxy, environment=environment):
                    wait_for_forwarding(proxy, "socks5", LOOPBACK, ready.server_address[1])
                    response = probe(proxy, "secure.invalid", 10085, "1.1", "REJECT")
                observed = upstream.requests.get_nowait() if not upstream.requests.empty() else None
                results[f"trojan-tls-{label}"] = {
                    "echoed": response["payload"] == b"oxidepath\x00\xff\r\n".hex(),
                    "request": observed is not None,
                    "alpn": observed["alpn"] if observed else None,
                }
    return results
