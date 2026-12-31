from http.client import HTTPConnection
import json
import socket

from controller_cases import LOOPBACK, SECRET, TIMEOUT
from http_inbound_cases import forward, forward_origin
from inbound_cases import (
    accepted,
    basic,
    connect_request,
    http_handshake,
    socks_auth,
    socks_greeting,
    wait_for_tunnel,
)
from reload_cases import available_ports, is_closed, update, wait_for_controller
from udp_cases import PAYLOAD, dropped, udp_socket, wait_for_udp


def exercise_named_listeners(binary, running_service, check_config, socks_address):
    mixed, alternate, http, socks, moved, controller = available_ports(6)
    listeners = [
        {
            "name": "local-mixed",
            "type": "mixed",
            "listen": LOOPBACK,
            "port": f"{mixed},{alternate}",
            "users": [{"username": "operator", "password": "local"}],
        },
        {
            "name": "open-http",
            "type": "http",
            "listen": LOOPBACK,
            "port": http,
            "users": [],
            "proxy": "DIRECT",
            "rule": "missing-sub-rule",
        },
        {
            "name": "inherited-socks",
            "type": "socks",
            "listen": LOOPBACK,
            "port": socks,
            "udp": False,
        },
    ]
    common = (
        f"external-controller: '{LOOPBACK}:{controller}'\nsecret: {json.dumps(SECRET)}\n"
        "log-level: silent\n"
        "authentication: ['operator:global']\n"
        "lan-allowed-ips: [127.0.0.1/32, 127.0.0.2/32]\n"
        "skip-auth-prefixes: [127.0.0.2/32]\n"
        "rules: ['IN-NAME,local-mixed/inherited-socks,DIRECT', 'MATCH,REJECT']\n"
    )
    results = {}
    for name, invalid in (
        ("duplicate-name", [listeners[0], listeners[0] | {"port": moved}]),
        ("invalid-address", [listeners[0] | {"listen": "localhost"}]),
        ("invalid-port", [listeners[0] | {"port": "invalid"}]),
        ("wrapped-port", [listeners[0] | {"port": "65536"}]),
        ("numeric-overflow", [listeners[0] | {"port": 65536}]),
    ):
        results[f"named-listener-{name}"] = check_config(
            binary, common + f"listeners: {json.dumps(invalid)}\n",
        )

    with socket.create_server((LOOPBACK, 0)) as origin, udp_socket() as udp_origin:
        origin.settimeout(TIMEOUT)
        target = origin.getsockname()[1]
        address = socks_address(LOOPBACK, target)
        udp_address = socks_address(*udp_origin.getsockname())
        fields = ("inboundName", "inboundUser", "type", "specialProxy", "specialRules")
        starting = common + f"listeners: {json.dumps(listeners)}\n"
        with running_service(binary, starting, mixed):
            wait_for_controller(controller)
            wait_for_tunnel(LOOPBACK, mixed, basic("local"))
            for name, port, source, authorization in (
                ("mixed-http", mixed, LOOPBACK, basic("local")),
                ("second-port", alternate, LOOPBACK, basic("local")),
                ("http-user-override", http, "127.0.0.3", None),
            ):
                with socket.create_connection((LOOPBACK, port), TIMEOUT, (source, 0)) as client:
                    with client.makefile("rb") as stream:
                        results[f"named-listener-{name}"] = [
                            http_handshake(client, stream, target, authorization),
                            accepted(client, stream, origin, controller, fields=fields),
                        ]
            with socket.create_connection((LOOPBACK, mixed), TIMEOUT, ("127.0.0.2", 0)) as client:
                with client.makefile("rb") as stream:
                    results["named-listener-local-users-ignore-skip-auth"] = http_handshake(
                        client, stream, target,
                    )
            for name, port, password in (("mixed-socks", mixed, "local"), ("inherited-socks", socks, "global")):
                with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
                    with client.makefile("rb") as stream:
                        results[f"named-listener-{name}"] = [
                            socks_auth(client, stream, password),
                            connect_request(client, stream, address),
                            accepted(client, stream, origin, controller, fields=fields),
                        ]
            results["named-listener-inherited-skip-auth"] = socks_greeting(socks, "127.0.0.2")
            results["named-listener-inherited-source-filter"] = socks_greeting(socks, "127.0.0.3")

            with udp_socket() as client:
                wait_for_udp(client, mixed, udp_origin, udp_address)
                results["named-listener-udp-default"] = True
                results["named-listener-udp-disabled"] = dropped(
                    client, socks, udp_origin, b"\0\0\0" + udp_address + PAYLOAD,
                )

            replacement = [
                listeners[0] | {
                    "port": moved, "users": [{"username": "operator", "password": "new"}],
                },
                listeners[2],
            ]
            results["named-listener-unforced-reload"] = update(
                controller, payload=common + f"listeners: {json.dumps(replacement)}\n",
            )
            wait_for_tunnel(LOOPBACK, moved, basic("new"))
            with socket.create_connection((LOOPBACK, moved), TIMEOUT) as client:
                with client.makefile("rb") as stream:
                    results["named-listener-reload-old-user"] = http_handshake(
                        client, stream, target, basic("local"),
                    )
            results["named-listener-reload-closes-old-ports"] = all(
                is_closed(port) for port in (mixed, alternate, http)
            )
    results.update(exercise_listener_sub_rules(binary, running_service, check_config))
    return results


def exercise_listener_sub_rules(binary, running_service, check_config):
    ports = dict(zip(("scoped", "missing", "empty"), available_ports(3), strict=True))
    listeners = [
        {"name": name, "type": "http", "listen": LOOPBACK, "port": port, "rule": name}
        for name, port in ports.items()
    ]
    results = {
        "named-listener-sub-rule-empty-name": check_config(
            binary, 'sub-rules: {"": ["MATCH,DIRECT"]}\n',
        ),
        "named-listener-sub-rule-unknown-policy": check_config(
            binary, 'sub-rules: {scoped: ["MATCH,missing"]}\n',
        ),
    }
    with forward_origin() as origin:
        sub_rules = {"scoped": [f"DST-PORT,{origin.server_port},DIRECT"], "empty": []}
        config = (
            f"log-level: silent\nlisteners: {json.dumps(listeners)}\n"
            f"sub-rules: {json.dumps(sub_rules)}\nrules: ['MATCH,REJECT']\n"
        )
        target = f"http://{LOOPBACK}:{origin.server_port}/get"
        with running_service(binary, config, ports["scoped"]):
            wait_for_tunnel(LOOPBACK, ports["scoped"])
            for name, port in ports.items():
                client = HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
                try:
                    results[f"named-listener-sub-rule-{name}"] = forward(
                        client, "GET", target,
                    )["status"]
                finally:
                    client.close()
    return results
