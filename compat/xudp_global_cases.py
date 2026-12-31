import json
import select
import socket
from socketserver import StreamRequestHandler
import time

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, TIMEOUT, request
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from transport_fixtures import protocols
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
                    try:
                        (upstream if source is self.connection else self.connection).sendall(data)
                    except OSError:
                        return


def read_frame(data, position):
    length = int.from_bytes(data[position:position + 2], "big")
    meta = data[position + 2:position + 2 + length]
    assert len(meta) == length and length >= 4, length
    position += 2 + length
    status, option = meta[2], meta[3]
    if status in (1, 2):
        address_length = {1: 4, 3: 16}[meta[7]]
        tail = meta[8 + address_length:]
    else:
        tail = b""
    if option & 1:
        position += 2 + int.from_bytes(data[position:position + 2], "big")
        assert position <= len(data), "incomplete XUDP payload"
    return {"status": status, "global-id-length": len(tail), "global-id-nonzero": any(tail)}, tail, position


def session(protocol, data, ports):
    frames = []
    identifier = b""
    result = {"frames": frames}
    if protocol == "vless":
        position = 18 + data[17]
        result["command"] = data[position]
        position += 1
    else:
        position = 0
    for index, port in enumerate(ports):
        if protocol == "vmess":
            # The zero cipher carries plaintext data frames. Locate the known UDP
            # destination so variable handshake and chunk sizes do not enter the result.
            marker = bytes([1 if index == 0 else 2, 1, 2]) + port.to_bytes(2, "big") + b"\x01" + socket.inet_aton(LOOPBACK)
            found = data.find(marker, position)
            assert found >= position + 4, f"missing VMess XUDP frame {index}"
            position = found - 4
        frame, tail, position = read_frame(data, position)
        frames.append(frame)
        if index == 0:
            identifier = tail
    if protocol == "vless":
        assert position == len(data), "unexpected VLESS XUDP frame"
    return result, identifier


def observe(binary, reference, running_service, socks_address, protocol):
    results = {}
    ready, backend = available_ports(2, udp=True)
    server = {
        "mixed-port": ready, "rules": ["MATCH,DIRECT"],
        "listeners": [{
            "name": "Backend", "type": protocol, "listen": LOOPBACK, "port": backend,
            "users": [{"username": "fixture", "uuid": UUID}],
        }],
    }
    if protocol == "vless":
        server["listeners"][0]["allow-insecure"] = True
    with (
        stream_origin() as target, udp_socket(timeout=3) as first, udp_socket(timeout=3) as second,
        udp_socket(timeout=3) as sender, udp_socket(timeout=3) as other,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as alias,
        running_service(reference, json.dumps(server), ready), forward_relay(UplinkTap) as tap,
    ):
        alias.bind(("127.0.0.2", sender.getsockname()[1]))
        alias.settimeout(3)
        tap.upstream = backend
        tap.captures = []
        mixed, controller = available_ports(2, udp=True)
        node = {
            "name": "Relay", "type": protocol, "server": LOOPBACK, "port": tap.server_address[1],
            "uuid": UUID, "udp": True,
        }
        if protocol == "vmess":
            node.update({"packet-encoding": "xudp", "alterId": 0, "cipher": "zero"})
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}",
            "proxies": [node], "rules": [f"DST-PORT,{target},DIRECT", "MATCH,Relay"],
        }
        with running_service(binary, json.dumps(config), mixed):
            wait_for_stream(mixed, target)
            to_first = socks_address(*first.getsockname())
            to_second = socks_address(*second.getsockname())
            round_trip(sender, mixed, first, to_first, to_first)
            round_trip(sender, mixed, second, to_second, to_second)
            round_trip(sender, mixed, first, to_first, to_first, b"again")
            round_trip(other, mixed, first, to_first, to_first)
            round_trip(alias, mixed, second, to_second, to_second, b"same-port")
            # Force a new tunnel while keeping the source socket open.
            closed = request(controller, "/connections", "DELETE")
            assert closed["status"] == 204, closed
            wait_snapshot(controller, lambda state: not state["connections"])
            round_trip(sender, mixed, second, to_second, to_second, b"reopened")
            deadline = time.monotonic() + TIMEOUT
            while len(tap.captures) < 4 and time.monotonic() < deadline:
                time.sleep(0.02)
        captures = [bytes(captured) for captured in tap.captures]
        one, two = first.getsockname()[1], second.getsockname()[1]
        destinations = ((one, two, one), (one,), (two,), (two,))
        ids = []
        for index, (captured, ports) in enumerate(zip(captures, destinations, strict=True)):
            details, identifier = session(protocol, captured, ports)
            results[f"{protocol}-xudp-session-{index}"] = details
            ids.append(identifier)
        results[f"{protocol}-xudp-global-id-distinct"] = len(set(ids[:3])) == 3
        results[f"{protocol}-xudp-global-id-reused"] = bool(ids[0]) and ids[0] == ids[3]

        # A dialer for an intermediate hop has no original client address.
        # Keep the two servers in different processes for loop detection.
        last, check, mixed = available_ports(3, udp=True)
        inbound, outbound = protocols("", "")["ss"]
        relay = {
            "mixed-port": check, "rules": ["MATCH,DIRECT"],
            "listeners": [inbound | {"name": "Last", "listen": LOOPBACK, "port": last, "udp": True}],
        }
        final = outbound | {
            "name": "Last", "server": LOOPBACK, "port": last, "udp": True, "dialer-proxy": "Relay",
        }
        config = {
            "mixed-port": mixed, "proxies": [node, final],
            "rules": [f"DST-PORT,{target},DIRECT", "MATCH,Last"],
        }
        tap.captures = []
        with running_service(reference, json.dumps(relay), check), running_service(binary, json.dumps(config), mixed):
            wait_for_stream(mixed, target)
            round_trip(sender, mixed, first, to_first, to_first, b"via-relay")
        captured, = tap.captures
        results[f"{protocol}-xudp-dialer"] = session(protocol, bytes(captured), (last,))[0]
    return results


def exercise_xudp_global_id(binary, reference, running_service, socks_address):
    results = {}
    for protocol in ("vless", "vmess"):
        results.update(observe(binary, reference, running_service, socks_address, protocol))
    return results
