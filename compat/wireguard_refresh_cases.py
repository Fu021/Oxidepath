from contextlib import contextmanager
import json
import select
import socket
from threading import Event, Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from dns_cases import dns_upstream, upstream_response
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket
from wireguard_cases import IPV4, IPV6, PRIVATE, PUBLIC, b64, echo_udp, wait_for_wireguard, wireguard_echo


ALIAS = "127.0.0.3"
NAME = "wireguard-endpoint-refresh.invalid."


@contextmanager
def relay(port):
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream,
    ):
        listener.bind((ALIAS, port))
        upstream.connect((LOOPBACK, port))
        stopping = Event()
        forwarded = Event()

        def serve():
            client = None
            while not stopping.is_set():
                ready, _, _ = select.select([listener, upstream], [], [], 0.05)
                for endpoint in ready:
                    if endpoint is listener:
                        packet, client = listener.recvfrom(65535)
                        upstream.send(packet)
                        forwarded.set()
                    else:
                        packet = upstream.recv(65535)
                        if client is not None:
                            listener.sendto(packet, client)

        thread = Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield forwarded
        finally:
            stopping.set()
            thread.join()


@contextmanager
def open_echo(proxy, echo):
    with (
        socket.create_connection((LOOPBACK, proxy), TIMEOUT) as stream,
        stream.makefile("rb") as reply,
    ):
        target = f"{IPV4}:{echo}"
        stream.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        assert reply.readline().split()[1:2] == [b"200"]
        while reply.readline() not in (b"", b"\r\n"):
            pass

        def exchange(payload):
            try:
                stream.sendall(payload)
                return reply.read(len(payload)) == payload
            except OSError:
                return False

        assert exchange(b"initial-connection")
        yield exchange


def exercise_wireguard_refresh(binary, fixture, running_service, socks_address):
    results = {}
    with stream_origin() as ready:
        for label, interval, updated in (
            ("follow", 1, ALIAS),
            ("disabled", 0, ALIAS),
            ("dns-failure", 1, None),
        ):
            record = {NAME: LOOPBACK}

            def respond(packet, queries, protocol):
                address = record[NAME]
                values = {(NAME, 1): (address, 1)} if address else {}
                return upstream_response(packet, queries, protocol, values)

            with (
                wireguard_echo(fixture) as (upstream, echo),
                relay(upstream) as forwarded,
                dns_upstream(respond) as nameserver,
                udp_socket(timeout=3) as sender,
            ):
                proxy, = available_ports(1, udp=True)
                dns_address = f"{LOOPBACK}:{nameserver.server_address[1]}"
                config = {
                    "mixed-port": proxy,
                    "dns": {
                        "enable": True,
                        "nameserver": [dns_address],
                        "proxy-server-nameserver": [dns_address],
                    },
                    "proxies": [{
                        "name": "Relay", "type": "wireguard", "server": NAME[:-1], "port": upstream,
                        "private-key": b64(PRIVATE), "public-key": b64(PUBLIC), "ip": "10.88.0.2",
                        "ipv6": "fd88::2", "udp": True, "persistent-keepalive": 3,
                        "refresh-server-ip-interval": interval,
                    }],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                prefix = f"wireguard-refresh-{label}"
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    wait_for_wireguard(proxy, echo)
                    with open_echo(proxy, echo) as existing:
                        address = socks_address(IPV6, echo)
                        assert echo_udp(sender, proxy, address, b"before-refresh")
                        results[f"{prefix}-initial-endpoint"] = not forwarded.is_set()
                        queries_before = sum(nameserver.queries.values())
                        record[NAME] = updated
                        time.sleep(1.3)
                        assert stream_probe(proxy, IPV4, echo, b"refresh-dns-cache")
                        assert existing(b"between-refreshes")
                        results[f"{prefix}-first-expired-uses-old-endpoint"] = not forwarded.is_set()
                        time.sleep(1.3)
                        results[f"{prefix}-new-tcp"] = stream_probe(proxy, IPV4, echo, b"after-refresh")
                        results[f"{prefix}-dns-queried-again"] = sum(nameserver.queries.values()) > queries_before
                        results[f"{prefix}-changed-endpoint"] = forwarded.is_set()
                        results[f"{prefix}-existing-tcp"] = existing(b"existing-connection")
                        results[f"{prefix}-existing-udp"] = echo_udp(sender, proxy, address, b"after-refresh")
    return results
