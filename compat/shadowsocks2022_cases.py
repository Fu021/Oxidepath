from base64 import b64encode
from contextlib import contextmanager
import json
import socket
import socketserver
from threading import Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import round_trip, udp_socket, wait_for_udp


CIPHERS = (
    ("2022-blake3-aes-128-gcm", 16),
    ("2022-blake3-aes-256-gcm", 32),
    ("2022-blake3-chacha20-poly1305", 32),
    ("2022-blake3-chacha8-poly1305", 32),
)
BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


@contextmanager
def fragmented_response(upstream, key_size):
    class Fragmenter(socketserver.BaseRequestHandler):
        def handle(self):
            def forward_requests(remote):
                try:
                    with self.request.makefile("rb") as stream:
                        header = stream.read(key_size + 1 + 8 + 2 + 16)
                        remote.sendall(header)
                        while data := stream.read1(65536):
                            remote.sendall(data)
                    remote.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            with socket.create_connection((LOOPBACK, upstream), TIMEOUT) as remote:
                self.request.settimeout(TIMEOUT)
                self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                Thread(target=forward_requests, args=(remote,), daemon=True).start()
                try:
                    if first := remote.recv(1):
                        self.request.sendall(first)
                        time.sleep(0.1)
                    while data := remote.recv(65536):
                        self.request.sendall(data)
                except OSError:
                    pass

    with socketserver.ThreadingTCPServer((LOOPBACK, 0), Fragmenter) as relay:
        relay.daemon_threads = True
        worker = Thread(target=relay.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield relay.server_address[1]
        finally:
            relay.shutdown()
            worker.join()


def password(size, byte):
    return b64encode(bytes([byte]) * size).decode("ascii")


def forwards(proxy, host, target, payload, timeout=2):
    try:
        return stream_probe(proxy, host, target, payload, timeout=timeout)
    except (ConnectionError, TimeoutError):
        return False


def exercise_shadowsocks2022(client, reference, running_service, check_config, socks_address):
    base = {"name": "Relay", "type": "ss", "server": LOOPBACK, "port": 12345, "udp": True}
    results = {}
    for cipher, size in CIPHERS:
        key = password(size, 1)
        data = key.rstrip("=")
        alternate = BASE64_ALPHABET[BASE64_ALPHABET.index(data[-1]) + 1]
        for name, candidate in (
            ("key", key),
            ("short-key", password(size - 1, 1)),
            ("long-key", password(size + 1, 1)),
            ("invalid-base64", "?"),
            ("unpadded-key", data),
            ("trailing-bits", data[:-1] + alternate + key[len(data):]),
            ("newline-key", key[:4] + "\r\n" + key[4:]),
            ("identity-key", f"{key}:{password(size, 2)}"),
        ):
            node = base | {"cipher": cipher, "password": candidate}
            results[f"ss-{cipher}-config-{name}"] = check_config(client, json.dumps({"proxies": [node]}))
    with stream_origin() as target, stream_origin("::1") as target6:
        for cipher, size in CIPHERS:
            upstream, proxy = available_ports(2, udp=True)
            key = password(size, 1)
            domain = "ss2022-target.invalid"
            wrong = "ss2022-wrong.invalid"
            node = base | {"port": upstream, "cipher": cipher, "password": key}
            server = {
                "listeners": [{
                    "name": "Server", "type": "shadowsocks", "listen": LOOPBACK,
                    "port": upstream, "cipher": cipher, "password": key, "udp": True,
                }],
                "hosts": {domain: LOOPBACK, wrong: LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            config = {
                "mixed-port": proxy,
                "proxies": [node, node | {"name": "Wrong", "password": password(size, 2)}],
                "rules": [f"DOMAIN,{wrong},Wrong", "MATCH,Relay"],
            }
            with (
                running_service(reference, json.dumps(server), upstream),
                running_service(client, json.dumps(config), proxy),
                udp_socket() as sender, udp_socket() as origin, udp_socket() as other,
                udp_socket("::1") as origin6,
            ):
                prefix = f"ss-{cipher}"
                wait_for_stream(proxy, target)
                results[f"{prefix}-tcp-domain"] = forwards(
                    proxy, domain, target, bytes(range(256)) * 513,
                )
                results[f"{prefix}-tcp-ipv6"] = forwards(proxy, "::1", target6, b"ipv6")
                results[f"{prefix}-reject-key"] = not forwards(proxy, wrong, target, b"wrong", timeout=0.5)
                address = socks_address(*origin.getsockname())
                address6 = socks_address(*origin6.getsockname()[:2])
                peer = wait_for_udp(sender, proxy, origin, address)
                results[f"{prefix}-udp-repeat"] = round_trip(sender, proxy, origin, address, address) == peer
                results[f"{prefix}-udp-empty"] = round_trip(
                    sender, proxy, origin, address, address, payload=b"",
                ) == peer
                other_address = socks_address(*other.getsockname())
                results[f"{prefix}-udp-multitarget"] = round_trip(
                    sender, proxy, other, other_address, other_address,
                ) == peer
                results[f"{prefix}-udp-ipv6"] = round_trip(
                    sender, proxy, origin6, address6, address6,
                )[0] == "::1"
                with fragmented_response(upstream, size) as relay:
                    (split_proxy,) = available_ports(1, udp=True)
                    split_config = config | {
                        "mixed-port": split_proxy,
                        "proxies": [node | {"port": relay}],
                        "rules": ["IP-CIDR,127.0.0.1/32,DIRECT,no-resolve", "MATCH,Relay"],
                    }
                    with running_service(client, json.dumps(split_config), split_proxy):
                        wait_for_stream(split_proxy, target)
                        results[f"{prefix}-tcp-fragmented-header"] = forwards(
                            split_proxy, domain, target, b"fragmented response header",
                        )
        for cipher, size in CIPHERS[:2]:
            upstream, proxy = available_ports(2, udp=True)
            identity = password(size, 1)
            user = password(size, 2)
            domain = "eih.ss2022.invalid"
            wrong = "eih-wrong.ss2022.invalid"
            node = base | {"port": upstream, "cipher": cipher, "password": f"{identity}:{user}"}
            server = {
                "listeners": [{
                    "name": "Server", "type": "shadowsocks", "listen": LOOPBACK,
                    "port": upstream, "cipher": cipher, "password": identity,
                    "users": {"fixture": user}, "udp": True,
                }],
                "hosts": {domain: LOOPBACK, wrong: LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            config = {
                "mixed-port": proxy,
                "proxies": [
                    node, node | {"name": "Wrong", "password": f"{identity}:{password(size, 3)}"},
                ],
                "rules": [f"DOMAIN,{wrong},Wrong", "MATCH,Relay"],
            }
            with (
                running_service(reference, json.dumps(server), upstream),
                running_service(client, json.dumps(config), proxy),
                udp_socket() as sender, udp_socket() as origin,
            ):
                prefix = f"ss-{cipher}-eih"
                wait_for_stream(proxy, target)
                results[f"{prefix}-tcp"] = forwards(proxy, domain, target, b"identity header")
                results[f"{prefix}-reject-user"] = not forwards(proxy, wrong, target, b"wrong", timeout=0.5)
                address = socks_address(*origin.getsockname())
                results[f"{prefix}-udp"] = bool(wait_for_udp(sender, proxy, origin, address))
    return results
