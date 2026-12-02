from contextlib import contextmanager
import json
import socket
import socketserver
from threading import Thread
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from udp_cases import round_trip, udp_socket, wait_for_udp


CIPHERS = ("aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305")
PASSWORD = "oxidépath-test-password"
STREAM_PAYLOAD = bytes(range(256)) * 193


class StreamingOrigin(socketserver.BaseRequestHandler):
    greeting = b""

    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            if self.greeting:
                self.request.sendall(self.greeting)
            while payload := self.request.recv(65536):
                self.request.sendall(payload)
        except (ConnectionError, TimeoutError):
            pass


@contextmanager
def stream_origin(host=LOOPBACK, *, handler=StreamingOrigin):
    class Server(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        daemon_threads = True

    with Server((host, 0), handler) as server:
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


def stream_probe(proxy, host, port, payload, timeout=TIMEOUT, *, greeting=b"", half_close=False):
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    with socket.create_connection((LOOPBACK, proxy), timeout) as client, client.makefile("rb") as stream:
        request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
        client.sendall(request if greeting else request + payload)
        status = stream.readline().split()[1:2]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        if status != [b"200"] or (greeting and stream.read(len(greeting)) != greeting):
            return False
        if greeting:
            client.sendall(payload)
        if half_close:
            client.shutdown(socket.SHUT_WR)
            return stream.read() == payload
        return stream.read(len(payload)) == payload


def wait_for_stream(proxy, origin):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if stream_probe(proxy, LOOPBACK, origin, b"ready", timeout=0.2):
                return
        except (ConnectionError, TimeoutError):
            pass
        time.sleep(0.02)
    raise RuntimeError("Shadowsocks did not finish starting")


def exercise_shadowsocks(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {"name": "SS", "type": "ss", "server": LOOPBACK, "port": 12345, "password": PASSWORD}
    for label, options in (
        ("unknown-cipher", {"cipher": "invalid"}),
        ("missing-cipher", {}),
        ("empty-password", {"cipher": "aes-128-gcm", "password": ""}),
        ("chacha-alias", {"cipher": "chacha20-poly1305"}),
        ("disabled-uot", {"cipher": "aes-128-gcm", "udp-over-tcp": False}),
    ):
        results[f"shadowsocks-config-{label}"] = check_config(
            binary, f"proxies: {json.dumps([base | options])}\n"
        )

    with stream_origin() as origin, stream_origin("::1") as origin6:
        for cipher in CIPHERS:
            key = f"shadowsocks-{cipher}"
            upstream, proxy, controller = available_ports(3)
            inbound = {
                "name": "server", "type": "shadowsocks", "listen": LOOPBACK,
                "port": upstream, "cipher": cipher, "password": PASSWORD, "udp": True,
            }
            server_config = (
                f"listeners: {json.dumps([inbound])}\n"
                "hosts: {'only-upstream.invalid': '127.0.0.1'}\n"
                "rules: ['MATCH,DIRECT']\n"
            )
            outbound = base | {"port": upstream, "cipher": cipher, "udp": True}
            config = (
                f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
                f"secret: {json.dumps(SECRET)}\n"
                "hosts: {'ss-udp.test': '127.0.0.1'}\n"
                f"proxy-providers: {{Nodes: {{type: inline, payload: {json.dumps([outbound])}}}}}\n"
                "proxy-groups: [{name: Out, type: select, use: [Nodes]}]\n"
                "rules: ['MATCH,Out', 'MATCH,DIRECT']\n"
            )
            results[f"{key}-config"] = check_config(binary, config)
            if results[f"{key}-config"]["exit"] != 0:
                continue
            with running_service(reference, server_config, upstream), running_service(binary, config, proxy):
                wait_for_controller(controller)
                wait_for_stream(proxy, origin)
                view = request(controller, "/providers/proxies/Nodes")["body"]["proxies"][0]
                results[f"{key}-inventory"] = {
                    field: view[field] for field in ("name", "type", "udp", "alive", "provider-name")
                }
                for label, host, port, payload in (
                    ("tcp-ipv4", LOOPBACK, origin, STREAM_PAYLOAD),
                    ("tcp-ipv6", "::1", origin6, b"ipv6"),
                    ("tcp-domain", "only-upstream.invalid", origin, b"domain"),
                ):
                    results[f"{key}-{label}"] = stream_probe(proxy, host, port, payload)
                with (
                    udp_socket() as client,
                    udp_socket() as server,
                    udp_socket() as second_server,
                    udp_socket("::1") as server6,
                ):
                    address = socks_address(*server.getsockname())
                    peer = wait_for_udp(client, proxy, server, address)
                    empty = round_trip(client, proxy, server, address, address, payload=b"")
                    domain = socks_address("ss-udp.test", server.getsockname()[1])
                    named = round_trip(client, proxy, server, domain, address)
                    second_address = socks_address(*second_server.getsockname())
                    second = round_trip(client, proxy, second_server, second_address, second_address)
                    address6 = socks_address(*server6.getsockname()[:2])
                    ipv6 = round_trip(client, proxy, server6, address6, address6, payload=b"ipv6")
                    results[f"{key}-udp"] = {
                        "round-trip": True,
                        "same-upstream-association": peer == empty == named == second,
                        "ipv6-forwarded": ipv6[0] == "::1",
                    }

    with udp_socket() as client, udp_socket() as origin:
        proxy, = available_ports(1)
        config = (
            f"mixed-port: {proxy}\n"
            f"proxies: {json.dumps([base | {'cipher': 'aes-128-gcm'}])}\n"
            "rules: ['MATCH,SS', 'MATCH,DIRECT']\n"
        )
        with running_service(binary, config, proxy):
            wait_for_udp(client, proxy, origin, socks_address(*origin.getsockname()))
            results["shadowsocks-udp-disabled-falls-through"] = True
    return results
