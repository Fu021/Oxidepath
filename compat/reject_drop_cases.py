import json
import socket
import time

from connection_cases import snapshot
from controller_cases import LOOPBACK, SECRET, request
from inbound_cases import http_handshake
from reload_cases import available_ports, update, wait_for_controller
from udp_cases import udp_socket

HOLD = 1.5


def exercise_reject_drop(binary, running_service, check_config, socks_address, echo_origin, wait_for_forwarding):
    """Compares REJECT-DROP, which holds rejected TCP connections open, with REJECT."""
    results = {}
    mixed, controller = available_ports(2)

    def config(rules, groups=()):
        return (
            f"mixed-port: {mixed}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nlog-level: silent\n"
            f"proxy-groups: {json.dumps(list(groups))}\nrules: {json.dumps(rules)}\n"
        )

    group = {"name": "Block", "type": "select", "proxies": ["REJECT-DROP", "REJECT", "DIRECT"]}
    for name, contents in (
        ("rule", config(["MATCH,REJECT-DROP"])),
        ("lowercase", config(["MATCH,reject-drop"])),
        ("group", config(["MATCH,Block"], [group])),
        ("proxy-name", config(["MATCH,DIRECT"]).replace(
            "proxy-groups:", "proxies: [{name: REJECT-DROP, type: socks5, server: 127.0.0.1, port: 9}]\nproxy-groups:",
        )),
    ):
        results[f"reject-drop-config-{name}"] = check_config(binary, contents)

    with socket.create_server((LOOPBACK, 0)) as origin, udp_socket() as udp_origin, echo_origin() as ready:
        origin.settimeout(0.3)
        target = origin.getsockname()[1]
        ready_port = ready.server_address[1]

        def rules(policy):
            return [f"DST-PORT,{ready_port},DIRECT", f"MATCH,{policy}"]

        def held(client, stream):
            """Reports whether the proxy keeps the connection open without data."""
            try:
                client.sendall(b"payload")
            except (BrokenPipeError, ConnectionResetError):
                return {"open": False}
            client.settimeout(HOLD)
            started = time.monotonic()
            try:
                data = stream.read1(64) if hasattr(stream, "read1") else client.recv(64)
            except TimeoutError:
                data = None
            except ConnectionResetError:
                data = b""
            try:
                origin.accept()[0].close()
                contacted = True
            except TimeoutError:
                contacted = False
            return {
                "open": data is None, "data": data.hex() if data else "",
                "closed-quickly": data is not None and time.monotonic() - started < HOLD / 2,
                "origin-contacted": contacted,
            }

        def socks(policy):
            with socket.create_connection((LOOPBACK, mixed), 5) as client, client.makefile("rb") as stream:
                client.sendall(b"\x05\x01\x00")
                stream.read(2)
                client.sendall(b"\x05\x01\x00" + socks_address(LOOPBACK, target))
                reply = stream.read(4)
                if reply[1:2] == b"\x00":
                    stream.read(6)
                tracked = tracked_connection(client)
                return {"reply": reply.hex()} | held(client, stream) | tracked

        def tracked_connection(client):
            source = str(client.getsockname()[1])
            deadline = time.monotonic() + 0.5
            entries = []
            while time.monotonic() < deadline:
                entries = [
                    entry for entry in snapshot(controller)["connections"] or []
                    if entry["metadata"]["sourcePort"] == source
                ]
                if entries:
                    break
                time.sleep(0.05)
            return {"tracked": [
                {"chains": entry["chains"], "rule": entry["rule"], "payload": entry["rulePayload"]}
                for entry in entries
            ]}

        def connect(policy):
            with socket.create_connection((LOOPBACK, mixed), 5) as client, client.makefile("rb") as stream:
                reply, _ = http_handshake(client, stream, target)
                return {"reply": reply} | held(client, stream)

        def datagram():
            with socket.create_connection((LOOPBACK, mixed), 5) as control, control.makefile("rb") as stream:
                control.sendall(b"\x05\x01\x00")
                stream.read(2)
                control.sendall(b"\x05\x03\x00" + socks_address(LOOPBACK, 0))
                reply = stream.read(10)
                with udp_socket() as client:
                    client.sendto(b"\0\0\0" + socks_address(*udp_origin.getsockname()) + b"drop", (LOOPBACK, mixed))
                    try:
                        udp_origin.recvfrom(65535)
                        forwarded = True
                    except TimeoutError:
                        forwarded = False
                    try:
                        client.recvfrom(65535)
                        replied = True
                    except TimeoutError:
                        replied = False
                    control.settimeout(0.3)
                    try:
                        control.recv(1)
                        control_open = False
                    except TimeoutError:
                        control_open = True
                    return {"reply": reply[:2].hex(), "forwarded": forwarded, "replied": replied,
                            "control-open": control_open}

        with running_service(binary, config(rules("REJECT-DROP"), [group]), mixed):
            wait_for_controller(controller)
            wait_for_forwarding(mixed, "socks5", LOOPBACK, ready_port)
            for policy in ("REJECT-DROP", "REJECT"):
                update(controller, payload=config(rules(policy), [group]))
                label = policy.lower()
                results[f"reject-drop-{label}-socks"] = socks(policy)
                results[f"reject-drop-{label}-connect"] = connect(policy)
                results[f"reject-drop-{label}-udp"] = datagram()
            update(controller, payload=config(rules("Block"), [group]))
            results["reject-drop-group-default"] = socks("Block")
            listing = request(controller, "/proxies")["body"]["proxies"]
            entry = listing.get("REJECT-DROP")
            results["reject-drop-proxies"] = entry and {
                field: entry.get(field) for field in ("name", "type", "udp", "xudp", "history", "alive")
            }
            results["reject-drop-group-members"] = listing["Block"]["all"]
            results["reject-drop-global-members"] = "REJECT-DROP" in listing["GLOBAL"]["all"]
            results["reject-drop-proxy"] = request(controller, "/proxies/REJECT-DROP")["status"]
            results["reject-drop-select-reject"] = request(
                controller, "/proxies/Block", "PUT", value={"name": "REJECT"},
            )["status"]
            results["reject-drop-selected-reject"] = socks("Block")
    return results
