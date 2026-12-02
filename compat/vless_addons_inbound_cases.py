import json
import socket
import time
import uuid

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin
from vless_cases import UUID
from vless_inbound_cases import request_header


def echoes(port, header, payload):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        with client.makefile("rb") as stream:
            try:
                client.sendall(header + payload)
                return stream.read(2 + len(payload)) == b"\0\0" + payload
            except ConnectionError:
                return False


def exercise_vless_addons_inbound(binary, running_service):
    results = {}
    with stream_origin() as origin:
        port, = available_ports(1)
        config = {
            "listeners": [{
                "name": "server", "type": "vless", "listen": LOOPBACK, "port": port,
                "allow-insecure": True, "users": [{"username": "test", "uuid": UUID}],
            }],
            "rules": ["MATCH,DIRECT"],
        }
        header = request_header(uuid.UUID(UUID), LOOPBACK, origin)
        with running_service(binary, json.dumps(config), port):
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                if echoes(port, header, b"ready"):
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError("VLESS add-on listener did not finish starting")
            for label, addons in (
                ("seed", b"\x12\x03abc"),
                ("empty-flow", b"\x0a\x00"),
                ("unknown-varint", b"\x18\x7b"),
                ("unknown-bytes", b"\x22\x03abc"),
                ("unknown-fixed32", b"\x25\x01\x02\x03\x04"),
                ("unknown-fixed64", b"\x29\x01\x02\x03\x04\x05\x06\x07\x08"),
                ("unknown-group", b"\x2b\x30\x01\x2c"),
                ("mixed", b"\x12\x03abc\x18\x01\x0a\x00"),
                ("unknown-flow", b"\x0a\x05other"),
                ("duplicate-flow-empty-last", b"\x0a\x05other\x0a\x00"),
                ("invalid-flow-utf8", b"\x0a\x01\xff"),
                ("wrong-wire-for-flow", b"\x08\x01"),
                ("invalid-field-zero", b"\x00\x00"),
                ("mismatched-group", b"\x2b\x34"),
                ("truncated", b"\x12\x03ab"),
                ("invalid-varint", b"\x18\x80"),
            ):
                request = header[:17] + bytes([len(addons)]) + addons + header[18:]
                results[f"vless-inbound-addons-{label}"] = echoes(port, request, b"addons")
    return results
