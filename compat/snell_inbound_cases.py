import json
import socket

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from http_inbound_cases import forward_relay
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from snell_cases import PSK, REUSE_TARGETS, SnellOrigin, TARGET_NAME, WRONG_KEY_TARGET, reuse_probes, snell_probe
from udp_cases import dropped, round_trip, udp_socket
from vless_xhttp_reuse_cases import ConnectionTap


def accepted(proxy, host, origin):
    try:
        return snell_probe(proxy, host, origin, b"snell auth", timeout=1)
    except (ConnectionError, TimeoutError):
        return False


def observe_metadata(proxy, controller, origin):
    endpoint = f"{TARGET_NAME}:{origin}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as conn, conn.makefile("rb") as stream:
        conn.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode())
        assert stream.readline().split()[1:2] == [b"200"]
        while stream.readline() not in (b"\r\n", b""):
            pass
        assert stream.read(len(SnellOrigin.greeting)) == SnellOrigin.greeting
        conn.sendall(b"check")
        assert stream.read(5) == b"check"
        return snell_metadata(controller)


def snell_metadata(controller):
    connections = request(controller, "/connections")["body"]["connections"] or []
    return [
        {key: entry["metadata"][key] for key in ("type", "host", "inboundName", "inboundUser")}
        for entry in connections if entry["metadata"]["host"] == TARGET_NAME
    ]


def snell_record(payload):
    return b"\x04\0\0\0\0" + len(payload).to_bytes(2, "big") + payload


def read_record(reader):
    head = reader.read(7)
    assert head[:5] == b"\x04\0\0\0\0", head
    return reader.read(int.from_bytes(head[5:], "big"))


def snell_connect(host, port):
    name = host.encode()
    return b"\x01\x01\x07fixture" + bytes([len(name)]) + name + port.to_bytes(2, "big")


def observe_raw(upstream, origin, controller):
    with socket.create_connection((LOOPBACK, upstream), TIMEOUT) as sock, sock.makefile("rb") as reader:
        sock.sendall(snell_record(b"\x01\x00"))
        pong = read_record(reader) == b"\x01" and reader.read(1) == b""
    with socket.create_connection((LOOPBACK, upstream), TIMEOUT) as sock, sock.makefile("rb") as reader:
        sock.sendall(snell_record(snell_connect(TARGET_NAME, origin)))
        assert read_record(reader) == b"\0" + SnellOrigin.greeting
        user = snell_metadata(controller)
    with socket.create_connection((LOOPBACK, upstream), TIMEOUT) as sock, sock.makefile("rb") as reader:
        sock.sendall(snell_record(snell_connect("snell-blocked.invalid", origin)))
        error = read_record(reader) == b"\x02\x65\x0aRemote EOF"
    return {"pong": pong, "user": user, "error": error}


def exercise_snell_inbound(binary, reference, running_service, socks_address):
    results = {}
    with (
        stream_origin(handler=SnellOrigin) as origin, stream_origin("::1", handler=SnellOrigin) as origin6,
        stream_origin() as ready, udp_socket(timeout=2) as udp4, udp_socket("::1", timeout=2) as udp6,
    ):
        for label, version, listener_options, node_options in (
            ("v1", 1, {}, {}),
            ("v2", 2, {}, {}),
            ("v3", 3, {}, {}),
            ("default", 4, {"version": 0}, {}),
            ("v5", 5, {}, {}),
            ("v6", 6, {}, {}),
            ("v6-unshaped", 6, {"mode": "unshaped"}, {"mode": "unshaped"}),
            ("v6-unsafe-raw", 6, {"mode": "unsafe-raw"}, {"mode": "unsafe-raw"}),
            # Since v1.19.35 the v6 client sends `userkey` as the request's client ID.
            ("v6-userkey", 6, {}, {"userkey": "alice"}),
            ("obfs-http", 4, {"obfs-opts": {"mode": "http", "host": "cover.test"}},
                {"obfs-opts": {"mode": "http", "host": "cover.test"}}),
            ("obfs-tls", 4, {"obfs-opts": {"mode": "tls", "host": "cover.test"}},
                {"obfs-opts": {"mode": "tls", "host": "cover.test"}}),
        ):
            prefix = f"snell-inbound-{label}"
            upstream, proxy, controller = available_ports(3, udp=True)
            has_udp = version >= 3 and not label.startswith("obfs")
            listener = {
                "name": "Incoming", "type": "snell", "listen": LOOPBACK, "port": upstream,
                "version": version, "psk": PSK, "udp": has_udp,
            } | listener_options
            server = {
                "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "listeners": [listener],
                "hosts": {host: LOOPBACK for host in (TARGET_NAME, WRONG_KEY_TARGET, "snell-blocked.invalid", *REUSE_TARGETS)},
                "rules": [
                    "AND,((IN-TYPE,SNELL),(DOMAIN,snell-blocked.invalid)),REJECT",
                    "IN-NAME,Incoming,DIRECT", "MATCH,REJECT",
                ],
            }
            node = {
                "name": "Relay", "type": "snell", "server": LOOPBACK, "port": upstream,
                "version": version, "psk": PSK, "udp": version >= 3,
            } | node_options
            with forward_relay(ConnectionTap) as tap:
                tap.upstream = upstream
                relay = node | {
                    "name": "Reuse", "port": tap.server_address[1], "reuse": True,
                }
                client = {
                    "mixed-port": proxy,
                    "proxies": [node, node | {"name": "BadKey", "psk": PSK + "-wrong"}, relay],
                    "rules": [
                        f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                        f"DOMAIN,{WRONG_KEY_TARGET},BadKey",
                        *(f"DOMAIN,{host},Reuse" for host in REUSE_TARGETS), "MATCH,Relay",
                    ],
                }
                if label == "default":
                    client_controller, = available_ports(1)
                    client |= {"external-controller": f"{LOOPBACK}:{client_controller}", "secret": SECRET}
                with (
                    running_service(binary, json.dumps(server), upstream),
                    running_service(reference, json.dumps(client), proxy),
                    udp_socket(timeout=2) as sender,
                ):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    results[f"{prefix}-tcp"] = [
                        snell_probe(proxy, TARGET_NAME, origin, b"Snell" * 192),
                        snell_probe(proxy, "::1", origin6, b"6"),
                    ]
                    results[f"{prefix}-bad-key"] = accepted(proxy, WRONG_KEY_TARGET, origin)
                    if label == "default":
                        results[f"{prefix}-metadata"] = observe_metadata(proxy, controller, origin)
                        results[f"{prefix}-type-rule"] = not accepted(proxy, "snell-blocked.invalid", origin)
                        echoed = reuse_probes(proxy, client_controller, origin, b"reuse")
                        results[f"{prefix}-reuse"] = {"echo": echoed, "connections": tap.requests.qsize()}
                    if label == "v6-userkey":
                        results[f"{prefix}-metadata"] = observe_metadata(proxy, controller, origin)
                    if label == "v6-unsafe-raw":
                        results[f"{prefix}-commands"] = observe_raw(upstream, origin, controller)
                    if label == "obfs-http":
                        with udp_socket(timeout=0.35) as receiver:
                            target = socks_address(*receiver.getsockname())
                            results[f"{prefix}-udp-disabled"] = dropped(sender, proxy, receiver, b"\0\0\0" + target + b"blocked")
                    if has_udp:
                        addr4 = socks_address(*udp4.getsockname())
                        addr6 = socks_address(*udp6.getsockname()[:2])
                        first_peer = round_trip(sender, proxy, udp4, addr4, addr4)
                        second_peer = round_trip(sender, proxy, udp6, addr6, addr6, b"v6" * 2000)
                        results[f"{prefix}-udp"] = [first_peer[0] == LOOPBACK, second_peer[0] == "::1"]
                        if label == "default":
                            results[f"{prefix}-udp-empty"] = round_trip(sender, proxy, udp4, addr4, addr4, b"") == first_peer
    return results
