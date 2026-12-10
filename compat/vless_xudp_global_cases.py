import json
import select
import socket
from socketserver import StreamRequestHandler
import time

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from udp_cases import round_trip, udp_socket
from vmess_cases import UUID


class UplinkTap(StreamRequestHandler):
    def handle(self):
        captured = bytearray()
        self.server.captures.append(captured)
        with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
            sockets = (self.connection, upstream)
            while ready := select.select(sockets, [], [], 2)[0]:
                for source in ready:
                    try:
                        data = source.recv(65536)
                    except OSError:
                        return
                    if not data:
                        return
                    if source is self.connection:
                        captured.extend(data)
                    (upstream if source is self.connection else self.connection).sendall(data)


def xudp_frames(data):
    position = 18 + data[17]
    command = data[position]
    position += 1
    frames = []
    while command == 3 and position + 2 <= len(data):
        length = int.from_bytes(data[position:position + 2], "big")
        meta = data[position + 2:position + 2 + length]
        position += 2 + length
        status, option = meta[2], meta[3]
        address_length = {1: 4, 3: 16}.get(meta[7]) if status in (1, 2) else None
        tail = meta[8 + address_length:] if address_length else b""
        frames.append({
            "status": status, "global-id-length": len(tail),
            "global-id-nonzero": any(tail),
        })
        if option & 1:
            position += 2 + int.from_bytes(data[position:position + 2], "big")
    return {"command": command, "frames": frames}


def global_ids(data):
    position = 19 + data[17]
    ids = []
    while position + 2 <= len(data):
        length = int.from_bytes(data[position:position + 2], "big")
        meta = data[position + 2:position + 2 + length]
        position += 2 + length
        if meta[2] == 1:
            ids.append(meta[8 + {1: 4, 3: 16}[meta[7]]:])
        if meta[3] & 1:
            position += 2 + int.from_bytes(data[position:position + 2], "big")
    return ids


def exercise_vless_xudp_global_id(binary, reference, running_service, socks_address):
    results = {}
    ready, vless = available_ports(2, udp=True)
    server = {
        "mixed-port": ready, "rules": ["MATCH,DIRECT"],
        "listeners": [{
            "name": "Backend", "type": "vless", "listen": LOOPBACK, "port": vless,
            "users": [{"username": "fixture", "uuid": UUID}], "allow-insecure": True,
        }],
    }
    with (
        stream_origin() as target, udp_socket(timeout=3) as first, udp_socket(timeout=3) as second,
        udp_socket(timeout=3) as sender, udp_socket(timeout=3) as other,
        running_service(reference, json.dumps(server), ready), forward_relay(UplinkTap) as tap,
    ):
        tap.upstream = vless
        tap.captures = []
        mixed, = available_ports(1, udp=True)
        node = {
            "name": "Relay", "type": "vless", "server": LOOPBACK, "port": tap.server_address[1],
            "uuid": UUID, "udp": True,
        }
        config = {"mixed-port": mixed, "proxies": [node], "rules": [f"DST-PORT,{target},DIRECT", "MATCH,Relay"]}
        with running_service(binary, json.dumps(config), mixed):
            wait_for_stream(mixed, target)
            to_first = socks_address(*first.getsockname())
            to_second = socks_address(*second.getsockname())
            round_trip(sender, mixed, first, to_first, to_first)
            round_trip(sender, mixed, second, to_second, to_second)
            round_trip(sender, mixed, first, to_first, to_first, b"again")
            round_trip(other, mixed, first, to_first, to_first)
            deadline = time.monotonic() + TIMEOUT
            while len(tap.captures) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
        captures = [bytes(captured) for captured in tap.captures]
        for index, captured in enumerate(captures):
            results[f"vless-xudp-session-{index}"] = xudp_frames(captured)
        ids = [identifier for captured in captures for identifier in global_ids(captured)]
        results["vless-xudp-global-id-distinct"] = len(ids) == len(set(ids))
    return results
