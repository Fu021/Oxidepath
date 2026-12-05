import json
import socket
import time

from connection_cases import DOWN, UP, wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT
from reload_cases import available_ports, is_closed, update, wait_for_controller
from udp_cases import PAYLOAD, udp_socket

FIELDS = (
    "network", "type", "host", "destinationIP", "destinationPort", "inboundName",
    "specialProxy", "specialRules",
)


def exercise_tunnels(binary, running_service, check_config):
    results = {}
    with socket.create_server((LOOPBACK, 0)) as origin, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_origin:
        origin.settimeout(0.5)
        udp_origin.bind(origin.getsockname())
        udp_origin.settimeout(0.5)
        target = f"{LOOPBACK}:{origin.getsockname()[1]}"
        mixed, controller, ruled, bypass, rejected, refused, named, domain, added = available_ports(9)
        named_udp = available_ports(1, udp=True)[0]

        def common(tunnels, listeners=(), rules=None):
            rules = rules or [
                f"IN-PORT,{ruled},DIRECT", "IN-NAME,named-tunnel,DIRECT",
                "DOMAIN,tunnel.test,DIRECT", "MATCH,REJECT",
            ]
            return (
                f"mixed-port: {mixed}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
                f"secret: {json.dumps(SECRET)}\nlog-level: silent\n"
                "hosts: {tunnel.test: 127.0.0.1}\n"
                "proxies: [{name: relay, type: socks5, server: 127.0.0.1, port: 9}]\n"
                "proxy-groups: [{name: Choice, type: select, proxies: [DIRECT, relay]}]\n"
                f"tunnels: {json.dumps(tunnels)}\nlisteners: {json.dumps(list(listeners))}\n"
                f"rules: {json.dumps(rules)}\n"
            )

        for name, tunnels in (
            ("string", [f"tcp/udp,{LOOPBACK}:{ruled},{target}"]),
            ("string-proxy", [f" tcp , {LOOPBACK}:{ruled} , {target} , DIRECT "]),
            ("string-group", [f"tcp,{LOOPBACK}:{ruled},{target},Choice"]),
            ("string-domain", [f"udp,{LOOPBACK}:{ruled},tunnel.test:53"]),
            ("string-network", [f"sctp,{LOOPBACK}:{ruled},{target}"]),
            ("string-empty-network", [f"tcp/,{LOOPBACK}:{ruled},{target}"]),
            ("string-parts", [f"tcp,{LOOPBACK}:{ruled}"]),
            ("string-extra", [f"tcp,{LOOPBACK}:{ruled},{target},DIRECT,extra"]),
            ("string-address", [f"tcp,{LOOPBACK},{target}"]),
            ("string-target", [f"tcp,{LOOPBACK}:{ruled},{LOOPBACK}"]),
            ("missing-proxy", [f"tcp,{LOOPBACK}:{ruled},{target},Missing"]),
            ("map", [{"network": ["tcp"], "address": f"{LOOPBACK}:{ruled}", "target": target}]),
            ("map-network", [{"network": ["sctp"], "address": f"{LOOPBACK}:{ruled}", "target": target}]),
            ("map-target", [{"network": ["tcp"], "address": f"{LOOPBACK}:{ruled}", "target": "invalid"}]),
            ("map-missing-proxy", [{
                "network": ["tcp"], "address": f"{LOOPBACK}:{ruled}", "target": target, "proxy": "Missing",
            }]),
            ("map-unknown-field", [{
                "network": ["tcp"], "address": f"{LOOPBACK}:{ruled}", "target": target, "extra": 1,
            }]),
        ):
            results[f"tunnel-config-{name}"] = check_config(binary, common(tunnels))
        for name, listener in (
            ("listener", {"name": "t", "type": "tunnel", "port": named, "network": ["tcp"], "target": target}),
            ("listener-no-target", {"name": "t", "type": "tunnel", "port": named, "network": ["tcp"]}),
            ("listener-no-network", {"name": "t", "type": "tunnel", "port": named, "target": target}),
            ("listener-bad-target", {
                "name": "t", "type": "tunnel", "port": named, "network": ["tcp"], "target": "invalid",
            }),
            ("listener-missing-proxy", {
                "name": "t", "type": "tunnel", "port": named, "network": ["tcp"], "target": target,
                "proxy": "Missing",
            }),
            ("listener-users", {
                "name": "t", "type": "tunnel", "port": named, "network": ["tcp"], "target": target,
                "users": [{"username": "a", "password": "b"}],
            }),
        ):
            results[f"tunnel-config-{name}"] = check_config(binary, common([], [listener]))

        tunnels = [
            f"tcp/udp,{LOOPBACK}:{ruled},{target}",
            {"network": ["tcp"], "address": f"{LOOPBACK}:{bypass}", "target": target, "proxy": "DIRECT"},
            f"tcp,{LOOPBACK}:{rejected},{target}",
            {"network": ["tcp"], "address": f"{LOOPBACK}:{refused}", "target": target, "proxy": "REJECT"},
            f"tcp,{LOOPBACK}:{domain},tunnel.test:{origin.getsockname()[1]}",
            {"network": ["udp", "sctp"], "address": f"{LOOPBACK}:{bypass}", "target": target},
        ]
        listeners = [
            {
                "name": "named-tunnel", "type": "tunnel", "listen": LOOPBACK, "port": named,
                "network": ["tcp"], "target": target,
            },
            {
                "name": "named-udp", "type": "tunnel", "listen": LOOPBACK, "port": named_udp,
                "network": ["udp"], "target": target, "proxy": "DIRECT", "rule": "missing",
            },
        ]

        def forward(port):
            try:
                client = socket.create_connection((LOOPBACK, port), TIMEOUT)
            except ConnectionRefusedError:
                return "refused"
            with client, client.makefile("rb") as stream:
                client.settimeout(TIMEOUT)
                try:
                    client.sendall(UP)
                    peer = origin.accept()[0]
                except TimeoutError:
                    try:
                        return {"closed": stream.read() == b""}
                    except (ConnectionResetError, TimeoutError):
                        return {"closed": True}
                except (ConnectionResetError, BrokenPipeError):
                    return {"closed": True}
                with peer, peer.makefile("rb") as incoming:
                    peer.settimeout(TIMEOUT)
                    received = incoming.read(len(UP))
                    peer.sendall(DOWN)
                    reply = stream.read(len(DOWN))
                    state = wait_snapshot(controller, lambda snapshot: any(
                        int(entry["metadata"]["sourcePort"]) == client.getsockname()[1]
                        for entry in snapshot["connections"] or []
                    ))
                    entry = next(entry for entry in state["connections"]
                                 if int(entry["metadata"]["sourcePort"]) == client.getsockname()[1])
                    metadata = {field: entry["metadata"][field] for field in FIELDS}
                    metadata["inbound-port-matches"] = entry["metadata"]["inboundPort"] == str(port)
                    metadata["destinationPort"] = metadata["destinationPort"] == str(origin.getsockname()[1])
                    rule_payload = entry["rulePayload"]
                    return {
                        "payload": received == UP and reply == DOWN, "metadata": metadata,
                        "chains": entry["chains"], "rule": entry["rule"],
                        "payload-rule": "<port>" if rule_payload == str(port) else rule_payload,
                    }

        def datagram(port, client, payload=PAYLOAD):
            client.sendto(payload, (LOOPBACK, port))
            try:
                received, peer = udp_origin.recvfrom(65535)
            except TimeoutError:
                return "dropped"
            udp_origin.sendto(b"echo\x00" + received, peer)
            try:
                reply, source = client.recvfrom(65535)
            except TimeoutError:
                return {"forwarded": received == payload, "reply": None}
            return {
                "forwarded": received == payload, "reply": reply == b"echo\x00" + payload,
                "reply-from-listener": source == (LOOPBACK, port),
            }

        def udp_metadata(client):
            state = wait_snapshot(controller, lambda snapshot: any(
                int(entry["metadata"]["sourcePort"]) == client.getsockname()[1]
                for entry in snapshot["connections"] or []
            ))
            entry = next(entry for entry in state["connections"]
                         if int(entry["metadata"]["sourcePort"]) == client.getsockname()[1])
            metadata = {field: entry["metadata"][field] for field in FIELDS}
            metadata["destinationPort"] = metadata["destinationPort"] == str(origin.getsockname()[1])
            return metadata | {"chains": entry["chains"], "rule": entry["rule"]}

        def wait_ready(port):
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                result = forward(port)
                if isinstance(result, dict) and result.get("payload"):
                    return
                time.sleep(0.05)
            raise RuntimeError("tunnel listener did not become ready")

        with running_service(binary, common(tunnels, listeners), mixed):
            wait_for_controller(controller)
            wait_ready(ruled)
            for name, port in (
                ("rules", ruled), ("proxy", bypass), ("rejected-by-rules", rejected),
                ("proxy-reject", refused), ("domain-target", domain), ("listener", named),
            ):
                results[f"tunnel-tcp-{name}"] = forward(port)
            with udp_socket() as first, udp_socket() as second:
                results["tunnel-udp-rules"] = datagram(ruled, first)
                results["tunnel-udp-rules-metadata"] = udp_metadata(first)
                results["tunnel-udp-second-client"] = datagram(ruled, second, b"second")
                results["tunnel-udp-first-again"] = datagram(ruled, first, b"again")
                results["tunnel-udp-empty"] = datagram(ruled, first, b"")
            with udp_socket() as client:
                results["tunnel-udp-map-rejected-by-rules"] = datagram(bypass, client)
            with udp_socket() as client:
                results["tunnel-udp-listener"] = datagram(named_udp, client)
                results["tunnel-udp-listener-metadata"] = udp_metadata(client)

            replacement = [
                f"tcp,{LOOPBACK}:{ruled},{target}",
                f"tcp,{LOOPBACK}:{added},{target},DIRECT",
                {"network": ["tcp"], "address": f"{LOOPBACK}:{bypass}", "target": target, "proxy": "REJECT"},
            ]
            results["tunnel-reload"] = update(controller, payload=common(replacement, listeners[:1]))
            wait_ready(added)
            results["tunnel-reload-added"] = forward(added)["payload"]
            results["tunnel-reload-kept"] = forward(ruled)["payload"]
            results["tunnel-reload-changed-proxy"] = forward(bypass)
            results["tunnel-reload-removed"] = all(is_closed(port) for port in (rejected, refused, domain))
            with udp_socket() as client:
                results["tunnel-reload-removed-udp"] = datagram(ruled, client)
            results["tunnel-reload-listener-kept"] = forward(named)["payload"]
    return results
