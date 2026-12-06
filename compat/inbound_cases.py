import base64
import json
import socket
import time

from connection_cases import DOWN, UP, wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, config_fields, request
from reload_cases import available_ports, is_closed, update, wait_for_controller
from udp_cases import round_trip, udp_socket


def credentials(password):
    return f"authentication: {json.dumps([f'operator:{password}'])}\n"


def http_handshake(client, stream, target, authorization=None, version="1.1", retry=False):
    authority = f"{LOOPBACK}:{target}"
    headers = [f"CONNECT {authority} HTTP/{version}", f"Host: {authority}"]
    if authorization is not None:
        headers.append(f"Proxy-Authorization: {authorization}")
    if retry:
        headers.append("Proxy-Connection: keep-alive")
    client.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())
    reply = stream.readline().decode().rstrip("\r\n")
    fields = {}
    while (line := stream.readline()) not in (b"", b"\r\n"):
        name, value = line.decode().split(":", 1)
        fields[name.lower()] = value.strip()
    return [reply, fields.get("proxy-authenticate")]


def basic(password, scheme="Basic"):
    encoded = base64.b64encode(f"operator:{password}".encode()).decode()
    return f"{scheme} {encoded}"


def socks_auth(client, stream, password, methods=b"\x00\x02", *, username=b"operator"):
    client.sendall(bytes([5, len(methods)]) + methods)
    method = stream.read(2)
    if method != b"\x05\x02":
        return [method.hex()]
    password = password.encode()
    client.sendall(bytes([1, len(username)]) + username + bytes([len(password)]) + password)
    return [method.hex(), stream.read(2).hex()]


def connect_request(client, stream, address, command=1):
    client.sendall(bytes([5, command, 0]) + address)
    header = stream.read(4)
    if header == b"\x05\x00\x00\x01":
        stream.read(6)
    return header.hex()


def accepted(client, stream, origin, controller, *, fields=("inboundUser",)):
    client.sendall(UP)
    with origin.accept()[0] as peer, peer.makefile("rb") as incoming:
        peer.settimeout(TIMEOUT)
        assert incoming.read(len(UP)) == UP
        peer.sendall(DOWN)
        assert stream.read(len(DOWN)) == DOWN
        state = wait_snapshot(controller, lambda snapshot: any(
            int(entry["metadata"]["sourcePort"]) == client.getsockname()[1]
            for entry in snapshot["connections"] or []
        ))
        metadata = next(entry["metadata"] for entry in state["connections"]
                        if int(entry["metadata"]["sourcePort"]) == client.getsockname()[1])
        if len(fields) == 1:
            return metadata[fields[0]]
        return {field: metadata[field] for field in fields}


def socks_greeting(port, source):
    with socket.create_connection((LOOPBACK, port), TIMEOUT, (source, 0)) as client:
        try:
            client.sendall(b"\x05\x01\x00")
            return client.recv(2).hex()
        except (ConnectionResetError, BrokenPipeError):
            return ""


def wait_for_tunnel(host, port, authorization=None):
    deadline = time.monotonic() + TIMEOUT
    with socket.create_server((LOOPBACK, 0)) as ready:
        ready.settimeout(0.2)
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((host, port), 0.2) as client, client.makefile("rb") as stream:
                    reply, _ = http_handshake(client, stream, ready.getsockname()[1], authorization)
                    if " 200 " in reply:
                        client.sendall(UP)
                        with ready.accept()[0] as peer:
                            peer.settimeout(0.2)
                            if peer.recv(len(UP), socket.MSG_WAITALL) == UP:
                                return
            except (ConnectionError, TimeoutError):
                pass
            time.sleep(0.02)
    raise RuntimeError("Authenticated inbound did not finish starting")


def exercise_inbound_rules(binary, running_service, check_config, socks_address):
    results = {}
    for label, rule in (
        ("unknown-type", "IN-TYPE,mixed,DIRECT"),
        ("empty-type", "IN-TYPE,HTTP//SOCKS,DIRECT"),
        ("empty-user", "IN-USER,operator/,DIRECT"),
    ):
        results[f"inbound-rule-{label}"] = check_config(binary, json.dumps({"rules": [rule]}))
    mixed, controller = available_ports(2, udp=True)
    config = {
        "mixed-port": mixed,
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "authentication": ["operator:password", "Operator:password", "legacy:"],
        "rule-providers": {
            "udp-inbound": {"type": "inline", "behavior": "classical", "payload": ["IN-TYPE,socks5"]},
        },
        "rules": [
            "IN-TYPE,http / https,DIRECT",
            "AND,((NETWORK,UDP),(RULE-SET,udp-inbound)),DIRECT",
            "IN-USER,invalid / Operator,REJECT",
            "AND,((IN-TYPE,socks),(IN-USER,operator / legacy)),DIRECT",
            "MATCH,REJECT",
        ],
    }
    with (
        socket.create_server((LOOPBACK, 0)) as origin,
        udp_socket() as datagrams,
        running_service(binary, json.dumps(config), mixed),
    ):
        origin.settimeout(TIMEOUT)
        target = origin.getsockname()[1]
        wait_for_controller(controller)
        wait_for_tunnel(LOOPBACK, mixed, basic("password"))
        with socket.create_connection((LOOPBACK, mixed), TIMEOUT) as client, client.makefile("rb") as stream:
            assert " 200 " in http_handshake(client, stream, target, basic("password"))[0]
            results["inbound-rule-connect"] = accepted(client, stream, origin, controller)
        with socket.create_connection((LOOPBACK, mixed), TIMEOUT) as client, client.makefile("rb") as stream:
            client.sendall(b"\x04\x01" + target.to_bytes(2, "big") + socket.inet_aton(LOOPBACK) + b"legacy\0")
            assert stream.read(8)[:2] == b"\x00\x5a"
            results["inbound-rule-socks4"] = accepted(client, stream, origin, controller)
        for username in (b"operator", b"Operator"):
            with socket.create_connection((LOOPBACK, mixed), TIMEOUT) as client, client.makefile("rb") as stream:
                assert socks_auth(client, stream, "password", username=username) == ["0502", "0100"]
                assert connect_request(client, stream, socks_address(LOOPBACK, target)) == "05000001"
                if username == b"operator":
                    results["inbound-rule-socks5"] = accepted(client, stream, origin, controller)
                else:
                    try:
                        client.sendall(UP)
                        results["inbound-rule-user-rejected"] = stream.read(1) == b""
                    except (ConnectionResetError, BrokenPipeError):
                        results["inbound-rule-user-rejected"] = True
        with udp_socket() as client:
            address = socks_address(*datagrams.getsockname())
            round_trip(client, mixed, datagrams, address, address)
            results["inbound-rule-socks5-udp"] = True
        rules = request(controller, "/rules")["body"]["rules"]
        results["inbound-rule-display"] = [
            [rules[index]["type"], rules[index]["payload"]] for index in (0, 2)
        ]
    return results


def exercise_socks4(binary, running_service):
    results = {}
    mixed, socks, controller = available_ports(3)
    common = (
        f"mixed-port: {mixed}\nsocks-port: {socks}\n"
        f"external-controller: '{LOOPBACK}:{controller}'\nsecret: '{SECRET}'\n"
        "hosts: {socks4.test: 127.0.0.1}\nlog-level: silent\n"
        "rules: ['DOMAIN,socks4.test,DIRECT', 'IP-CIDR,127.0.0.1/32,DIRECT', 'MATCH,REJECT']\n"
    )
    with socket.create_server((LOOPBACK, 0)) as origin:
        origin.settimeout(TIMEOUT)
        target = origin.getsockname()[1]
        ipv4 = target.to_bytes(2, "big") + socket.inet_aton(LOOPBACK)
        domain = target.to_bytes(2, "big") + b"\0\0\0\1"
        config = common + "authentication: ['ignored', 'operator:password', 'legacy:']\n"
        with running_service(binary, config, mixed):
            wait_for_controller(controller)
            wait_for_tunnel(LOOPBACK, mixed, basic("password"))
            for name, port, address, user, hostname in (
                ("mixed-ip", mixed, ipv4, b"legacy", b""),
                ("socks-domain", socks, domain, b"legacy", b"socks4.test\0"),
                ("wrong-password", mixed, ipv4, b"operator", b""),
            ):
                with socket.create_connection((LOOPBACK, port), TIMEOUT) as client, client.makefile("rb") as stream:
                    client.sendall(b"\x04\x01" + address + user + b"\0" + hostname)
                    reply = stream.read(8)
                    results[f"inbound-socks4-{name}"] = {
                        "reply": reply[:2].hex(), "address-echoed": reply[2:] == address,
                    }
                    if reply[:2] == b"\x00\x5a":
                        results[f"inbound-socks4-{name}"]["metadata"] = accepted(
                            client, stream, origin, controller, fields=("inboundUser", "type", "host"),
                        )
            results["inbound-socks4-unforced-reload"] = update(controller, payload=common)
            for name, command, user in (
                ("anonymous", b"\x01", b""), ("bind", b"\x02", b"legacy"),
                ("overlong-user", b"\x01", b"a" * 257),
            ):
                with socket.create_connection((LOOPBACK, mixed), TIMEOUT) as client, client.makefile("rb") as stream:
                    client.sendall(b"\x04" + command + ipv4 + user + b"\0")
                    try:
                        reply = stream.read(8)
                    except ConnectionResetError:
                        reply = b""
                    results[f"inbound-socks4-{name}"] = reply[:2].hex()
                    if reply[:2] == b"\x00\x5a":
                        results[f"inbound-socks4-{name}-user"] = accepted(client, stream, origin, controller)
    return results


def exercise_inbound(binary, running_service, socks_address):
    results = {}
    with socket.create_server((LOOPBACK, 0)) as origin, udp_socket() as udp_origin:
        origin.settimeout(TIMEOUT)
        target = origin.getsockname()[1]
        address = socks_address(LOOPBACK, target)
        udp_address = socks_address(*udp_origin.getsockname())
        mixed, http, socks, controller = available_ports(4, udp=True)
        common = (
            f"mixed-port: {mixed}\nport: {http}\nsocks-port: {socks}\n"
            f"external-controller: '{LOOPBACK}:{controller}'\nsecret: '{SECRET}'\n"
            "skip-auth-prefixes: [127.0.0.2/32]\nlog-level: silent\nrules: ['MATCH,DIRECT']\n"
        )
        password = "test:pass"
        with running_service(binary, common + credentials(password), mixed):
            wait_for_controller(controller)
            wait_for_tunnel(LOOPBACK, mixed, basic(password))
            for name, port, scheme, version in (
                ("mixed", mixed, "basic", "1.1"), ("http", http, "Basic", "1.0"),
            ):
                with socket.create_connection((LOOPBACK, port), TIMEOUT) as client, client.makefile("rb") as stream:
                    results[f"inbound-auth-{name}-http"] = [
                        http_handshake(client, stream, target, basic(password, scheme), version),
                        accepted(client, stream, origin, controller),
                    ]
            for name, authorization in (
                ("missing", None), ("wrong", basic("wrong")),
                ("invalid", "Basic ?"), ("scheme", "Bearer ignored"),
            ):
                with socket.create_connection((LOOPBACK, mixed), TIMEOUT) as client, client.makefile("rb") as stream:
                    results[f"inbound-auth-http-{name}"] = http_handshake(client, stream, target, authorization)
            with socket.create_connection((LOOPBACK, mixed), TIMEOUT) as client, client.makefile("rb") as stream:
                results["inbound-auth-http-retry"] = [
                    http_handshake(client, stream, target, retry=True),
                    http_handshake(client, stream, target, basic(password)),
                    accepted(client, stream, origin, controller),
                ]
            for name, port in (("mixed", mixed), ("socks", socks)):
                with socket.create_connection((LOOPBACK, port), TIMEOUT) as client, client.makefile("rb") as stream:
                    results[f"inbound-auth-{name}-socks"] = [
                        socks_auth(client, stream, password),
                        connect_request(client, stream, address),
                        accepted(client, stream, origin, controller),
                    ]
            with socket.create_connection((LOOPBACK, socks), TIMEOUT) as client, client.makefile("rb") as stream:
                results["inbound-auth-socks-wrong"] = socks_auth(client, stream, "wrong")
            results["inbound-auth-socks-no-password-method"] = socks_greeting(socks, LOOPBACK)
            with socket.create_connection((LOOPBACK, mixed), TIMEOUT, ("127.0.0.2", 0)) as client:
                with client.makefile("rb") as stream:
                    results["inbound-auth-skip-http"] = [
                        http_handshake(client, stream, target),
                        accepted(client, stream, origin, controller),
                    ]
            results["inbound-auth-skip-socks"] = socks_greeting(mixed, "127.0.0.2")
            with socket.create_connection((LOOPBACK, socks), TIMEOUT, ("127.0.0.2", 0)) as client:
                with client.makefile("rb") as stream:
                    results["inbound-auth-skip-socks-password-only"] = [
                        socks_auth(client, stream, "ignored", methods=b"\x02"),
                        connect_request(client, stream, address),
                        accepted(client, stream, origin, controller),
                    ]
            for port_hint in (True, False):
                with udp_socket() as udp_client, socket.create_connection((LOOPBACK, mixed), TIMEOUT) as client:
                    with client.makefile("rb") as stream:
                        associate = socks_address(*udp_client.getsockname()) if port_hint else socks_address("0.0.0.0", 0)
                        results[f"inbound-auth-udp-{'port' if port_hint else 'wildcard'}"] = [
                            socks_auth(client, stream, password),
                            connect_request(client, stream, associate, 3),
                        ]
                        round_trip(udp_client, mixed, udp_origin, udp_address, udp_address)
            with udp_socket() as udp_client:
                round_trip(udp_client, mixed, udp_origin, udp_address, udp_address)
                results["inbound-auth-udp-no-association"] = True
            results["inbound-auth-reload"] = update(controller, payload=common + credentials("replacement"))
            for name, offered in (("old", password), ("new", "replacement")):
                with socket.create_connection((LOOPBACK, socks), TIMEOUT) as client, client.makefile("rb") as stream:
                    results[f"inbound-auth-reload-{name}"] = socks_auth(client, stream, offered)

        mixed, controller = available_ports(2, udp=True, dualstack=True)
        allowed = (
            f"mixed-port: {mixed}\nallow-lan: true\nbind-address: '*'\n"
            "lan-allowed-ips: [127.0.0.1/32, 127.0.0.2/32, 127.0.0.3/32, '::1/128']\n"
            "lan-disallowed-ips: [127.0.0.3/32]\n"
            f"external-controller: '{LOOPBACK}:{controller}'\nsecret: '{SECRET}'\n"
            "log-level: silent\nrules: ['MATCH,DIRECT']\n"
        )
        with running_service(binary, allowed, mixed):
            wait_for_controller(controller)
            wait_for_tunnel(LOOPBACK, mixed)
            results["inbound-lan-config"] = config_fields(controller, mixed)
            for host in ("127.0.0.2", "::1"):
                with socket.create_connection((host, mixed), TIMEOUT) as client, client.makefile("rb") as stream:
                    results[f"inbound-lan-{host}"] = [
                        http_handshake(client, stream, target),
                        accepted(client, stream, origin, controller),
                    ]
            results["inbound-lan-denied"] = socks_greeting(mixed, "127.0.0.3")
            results["inbound-lan-outside-allowed"] = socks_greeting(mixed, "127.0.0.4")
            with udp_socket("127.0.0.3") as udp_client:
                round_trip(udp_client, mixed, udp_origin, udp_address, udp_address)
                results["inbound-lan-udp-from-denied-source"] = True
            explicit = allowed.replace("bind-address: '*'", "bind-address: 127.0.0.2")
            results["inbound-bind-unforced"] = update(controller, payload=explicit)
            results["inbound-bind-unforced-config"] = config_fields(controller, mixed)
            results["inbound-bind-unforced-keeps-listener"] = socks_greeting(mixed, LOOPBACK)
            results["inbound-bind-force"] = request(
                controller, "/configs?force=true", "PUT", value={"payload": explicit},
            )
            wait_for_tunnel("127.0.0.2", mixed)
            with socket.create_connection(("127.0.0.2", mixed), TIMEOUT) as client, client.makefile("rb") as stream:
                results["inbound-bind-config"] = config_fields(controller, mixed)
                results["inbound-bind-http"] = [
                    http_handshake(client, stream, target),
                    accepted(client, stream, origin, controller),
                ]
            results["inbound-bind-other-address"] = not is_closed(mixed)
            results["inbound-bind-restore-wildcard"] = request(
                controller, "/configs?force=true", "PUT", value={"payload": allowed},
            )
            wait_for_tunnel("::1", mixed)
            with udp_socket() as udp_client:
                round_trip(udp_client, mixed, udp_origin, udp_address, udp_address)
                results["inbound-bind-restored-udp"] = True
    return results
