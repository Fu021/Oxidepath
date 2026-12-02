import json
import socket
from socketserver import StreamRequestHandler

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay, relay
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket, wait_for_udp
from vmess_cases import UUID


class HttpTransportRelay(StreamRequestHandler):
    rbufsize = 0

    def handle(self):
        self.connection.settimeout(TIMEOUT)
        method, path, version = self.rfile.readline().decode().split()
        headers = {}
        while (line := self.rfile.readline()) not in (b"\r\n", b""):
            name, value = line.decode().split(":", 1)
            headers[name.lower()] = value.strip()
        size = int(headers["content-length"])
        with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
            while size:
                data = self.rfile.read(size)
                if not data:
                    return
                size -= len(data)
                upstream.sendall(data)
            self.server.requests.put({
                "method": method, "path": path, "version": version,
                "host": headers.get("host"), "custom-header": headers.get("x-route"),
                "user-agent": headers.get("user-agent"),
            })
            self.connection.sendall(b"HTTP/1.0 418 Fixture\r\nX-Transport: http\r\n\r\n")
            relay(self.connection, upstream)


def exercise_v2ray_http(client, reference, running_service, socks_address):
    results = {}
    with stream_origin() as target, udp_socket() as upstream_udp, udp_socket() as sender:
        ready, vmess, vless = available_ports(3, udp=True)
        domain = "transport.v2ray.invalid"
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
                ("vless", vless, {"http-opts": {
                    "method": "POST", "path": ["/relay?mode=one"],
                    "headers": {"Host": ["edge.test"], "X-Route": ["custom"]},
                }}),
            ):
                mixed, = available_ports(1, udp=True)
                with forward_relay(HttpTransportRelay) as upstream:
                    upstream.upstream = port
                    node = {
                        "name": "Relay", "type": protocol, "server": LOOPBACK,
                        "port": upstream.server_address[1], "uuid": UUID,
                        "network": "http", "udp": True,
                    } | options
                    config = {
                        "mixed-port": mixed, "proxies": [node],
                        "rules": [f"DOMAIN,{domain},Relay", "NETWORK,udp,Relay", "MATCH,DIRECT"],
                    }
                    with running_service(client, json.dumps(config), mixed):
                        wait_for_stream(mixed, target)
                        results[f"{protocol}-http-tcp"] = stream_probe(
                            mixed, domain, target, STREAM_PAYLOAD,
                        )
                        results[f"{protocol}-http-request"] = upstream.requests.get(timeout=TIMEOUT)
                        results[f"{protocol}-http-udp"] = bool(
                            wait_for_udp(sender, mixed, upstream_udp, socks_address(*upstream_udp.getsockname()))
                        )
    return results
