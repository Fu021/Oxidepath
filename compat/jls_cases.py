"""双向 TCP JLS 互通，含认证前的原始流回退。"""
import json
import socket
import ssl

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import PASSWORD, STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from shadowsocks_inbound_cases import KEY_128
from snell_cases import PSK
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_cases import UUID


HOST = "cover.test"
USER = {"username": "second", "password": "jls-key"}
USERS = [{"username": "first", "password": "another"}, USER]
BASE = {"enable": True, "users": USERS, "sni": HOST}
SS = {"cipher": "aes-128-gcm", "password": PASSWORD}
SNELL = {"version": 4, "psk": PSK}
SS2022 = {"cipher": "2022-blake3-aes-128-gcm", "password": KEY_128}
UUID_USERS = {"users": [{"username": "inner", "uuid": UUID}]}
TLS_NODES = (
    ("anytls", {"users": {"inner": PASSWORD}}, {"password": PASSWORD}),
    ("trojan", {"users": [{"username": "inner", "password": PASSWORD}]}, {"password": PASSWORD}),
    ("vmess", UUID_USERS, {"uuid": UUID, "tls": True, "cipher": "auto", "alterId": 0}),
    ("vless", UUID_USERS, {"uuid": UUID, "tls": True}),
)


def client_options(protocol, options):
    if protocol == "ss":
        return {"plugin": "jls", "plugin-opts": options}
    if protocol == "snell":
        return {"obfs-opts": {"mode": "jls"} | options}
    sni = "servername" if protocol in ("vmess", "vless") else "sni"
    return {
        sni: options["host"],
        "jls-opts": {k: options[k] for k in ("username", "password")},
    } | ({"alpn": options["alpn"]} if "alpn" in options else {})


def config_cases(binary, check_config):
    results = {}
    for protocol, fields in (("ss", SS), ("snell", SNELL)):
        base = {"name": "Relay", "type": protocol, "server": LOOPBACK, "port": 12345} | fields
        for label, change in (
            ("valid", {}), ("no-host", {"host": ""}), ("no-user", {"username": ""}),
            ("no-password", {"password": ""}), ("alpn-string", {"alpn": "http/1.1"}),
            ("alpn-empty", {"alpn": []}), ("numeric", {"username": 23, "password": 456}),
        ):
            options = USER | {"host": HOST} | change
            config = {"proxies": [base | client_options(protocol, options)]}
            results[f"jls-config-{protocol}-{label}"] = check_config(binary, json.dumps(config))
    for label, change in (
        ("valid", {}), ("no-dest", {"dest": ""}), ("no-users", {"users": []}),
        ("bad-user", {"users": [{}]}), ("disabled", {"enable": False}),
        ("invalid-dest", {"dest": "bad"}), ("rate", {"rate-limit": 800000}),
    ):
        options = BASE | {"dest": "127.0.0.1:443"} | change
        listener = {"name": "Entry", "type": "shadowsocks", "port": 12345, "jls-config": options} | SS
        results[f"jls-config-listener-{label}"] = check_config(binary, json.dumps({"listeners": [listener]}))
    return results


def tls_hello():
    output = ssl.MemoryBIO()
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(ssl.MemoryBIO(), output, server_hostname=HOST)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        return output.read()
    raise AssertionError("expected ClientHello")


def fallback_echo(port, first):
    try:
        with socket.create_connection((LOOPBACK, port), TIMEOUT) as sock, sock.makefile("rb") as reader:
            for payload in (first, b"next\0" * 333):
                sock.sendall(payload)
                if reader.read(len(payload)) != payload:
                    return False
            return True
    except (ConnectionError, TimeoutError):
        return False


def metadata(proxy, origin, controller):
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as sock, sock.makefile("rb") as reader:
        endpoint = f"{LOOPBACK}:{origin}"
        sock.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\ncheck".encode())
        assert reader.readline().split()[1:2] == [b"200"]
        while reader.readline() not in (b"", b"\r\n"):
            pass
        assert reader.read(5) == b"check"
        connections = request(controller, "/connections")["body"]["connections"] or []
        return [entry["metadata"]["inboundUser"] for entry in connections
                if str(entry["metadata"]["destinationPort"]) == str(origin)]


def probe(proxy, host, origin):
    try:
        return stream_probe(proxy, host, origin, b"verify", timeout=1)
    except (ConnectionError, TimeoutError):
        return False


def listener_cases(binary, running_service, check_config):
    results = {}
    with stream_origin() as origin:
        base = BASE | {"dest": f"{LOOPBACK}:{origin}"}
        listener = {"name": "Entry", "listen": LOOPBACK, "port": 12345, "type": "shadowsocks"} | SS
        for key in ("users", "dest", "enable", "sni"):
            opts = {k: v for k, v in base.items() if k != key}
            results[f"jls-config-listener-omit-{key}"] = check_config(
                binary, json.dumps({"listeners": [listener | {"jls-config": opts}]}))
        for label, change in (
            ("bad-dest", {"dest": "invalid"}), ("empty-users", {"users": []}),
            ("empty-user", {"users": [{"username": "", "password": "k"}]}),
            ("disabled", {"enable": False, "dest": ""}),
            ("reject", {"proxy": "REJECT"}), ("direct", {"proxy": "DIRECT"}),
            ("rule", {}),
        ):
            proxy, port = available_ports(2)
            config = {
                "mixed-port": proxy,
                "listeners": [listener | {"port": port, "jls-config": base | change}],
                "rules": ["MATCH,REJECT" if label in ("direct", "rule") else "MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(config), proxy):
                with socket.socket() as sock:
                    results[f"jls-listen-{label}"] = sock.connect_ex((LOOPBACK, port)) == 0
                if label in ("direct", "reject", "rule"):
                    results[f"jls-fallback-{label}"] = fallback_echo(port, tls_hello())
    return results


def exercise_jls(binary, reference, running_service, check_config, socks_address):
    results = config_cases(binary, check_config)
    results.update(listener_cases(binary, running_service, check_config))
    cases = (
        ("ss", "ss", SS, SS, {}),
        ("ss2022", "ss", SS2022, SS2022 | {"udp-over-tcp": True}, {"alpn": ["custom"]}),
        ("snell", "snell", SNELL, SNELL, {"rate-limit": 800000}),
    )
    results.update(interop(binary, reference, running_service, socks_address, cases))
    results.update(exercise_jls_transports(binary, reference, running_service, check_config, socks_address))
    results.update(exercise_jls_layers(binary, reference, running_service, socks_address))
    return results


def exercise_jls_transports(binary, reference, running_service, check_config, socks_address):
    results = {}
    cases = []
    for protocol, listener, node in TLS_NODES:
        options = client_options(protocol, USER | {"host": HOST})
        base = {"name": "Relay", "type": protocol, "server": LOOPBACK, "port": 12345} | node | options
        for label, change in (
            ("valid", {}), ("empty", {"jls-opts": {}}),
            ("disabled", {"jls-opts": {"username": "", "password": ""}}),
            ("partial", {"jls-opts": {"username": "user"}}),
            ("no-password", {"jls-opts": USER | {"password": ""}}),
            ("shadow", {"shadow-tls-opts": {"version": 2, "password": "test"}}),
            ("no-tls", {"tls": False}),
        ):
            results[f"jls-transport-config-{protocol}-{label}"] = check_config(
                binary, json.dumps({"proxies": [base | change]}))
        cases.append((f"transport-{protocol}", protocol, listener, node, {}))
    results.update(interop(binary, reference, running_service, socks_address, cases))
    return results


def exercise_jls_layers(binary, reference, running_service, socks_address):
    cases = []
    for protocol, listener, node in TLS_NODES:
        if protocol == "anytls":
            continue
        for network, incoming, outgoing in (
            ("ws", {"ws-path": "/stream"}, {"ws-opts": {"path": "/stream"}}),
            ("grpc", {"grpc-service-name": "Relay"}, {"grpc-opts": {"grpc-service-name": "Relay"}}),
        ):
            base = node | {"network": network} | outgoing
            cases.append((f"transport-{protocol}-{network}", protocol, listener | incoming, base, {}))
            if network == "grpc":
                cases.append((f"transport-{protocol}-grpc-chrome", protocol, listener | incoming,
                              base | {"client-fingerprint": "chrome"}, {}))
    for protocol, listener, node in (*TLS_NODES, ("ss", SS, SS), ("snell", SNELL, SNELL)):
        cases.append((f"transport-{protocol}-dialer", protocol, listener, node | {"dialer-proxy": "DIRECT"}, {}))
    return interop(binary, reference, running_service, socks_address, cases, test_errors=False)


def interop(binary, reference, running_service, socks_address, cases, *, test_errors=True):
    results = {}
    # The previous TCP transfer may still be in /connections after its client
    # closes. Match the live metadata probe by its own destination port.
    with (
        stream_origin() as origin, stream_origin() as ready, stream_origin() as fallback,
        stream_origin() as tracked,
    ):
        for label, protocol, fields, node, security in cases:
            for direction, client_bin, server_bin in (
                ("out", binary, reference), ("in", reference, binary),
            ):
                prefix = f"jls-{label}-{direction}"
                upstream, proxy, controller = available_ports(3, udp=True)
                listener = {
                    "name": "Entry", "listen": LOOPBACK, "port": upstream,
                    "type": "shadowsocks" if protocol == "ss" else protocol,
                    "jls-config": BASE | {"dest": f"{LOOPBACK}:{fallback}"} | security,
                } | fields
                if protocol in ("ss", "snell"):
                    listener["udp"] = True
                server = {
                    "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                    "listeners": [listener], "rules": ["MATCH,DIRECT"],
                }
                base = {"server": LOOPBACK, "port": upstream, "type": protocol, "udp": True} | node
                options = USER | {"host": HOST} | ({"alpn": security["alpn"]} if "alpn" in security else {})
                variants = {
                    "Relay": {}, "First": USERS[0], "Bad": {"password": "wrong"},
                    "Name": {"host": "wrong.test"}, "Alpn": {"alpn": ["unrelated"]},
                }
                if not test_errors:
                    variants = {"Relay": {}}
                client = {
                    "mixed-port": proxy,
                    "proxies": [base | {"name": name} | client_options(protocol, options | change)
                                for name, change in variants.items()],
                    "rules": [f"DST-PORT,{ready},DIRECT",
                              *(f"DOMAIN,{name.lower()}.test,{name}" for name in variants), "MATCH,Relay"],
                }
                server["hosts"] = {f"{name.lower()}.test": LOOPBACK for name in variants}
                with (
                    running_service(server_bin, json.dumps(server), upstream),
                    running_service(client_bin, json.dumps(client), proxy),
                    udp_socket(timeout=3) as sender, udp_socket(timeout=3) as receiver,
                ):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    if node.get("network") == "grpc":
                        results[f"{prefix}-tcp"] = probe(proxy, LOOPBACK, origin)
                        continue
                    results[f"{prefix}-tcp"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
                    results[f"{prefix}-metadata"] = metadata(proxy, tracked, controller)
                    target = socks_address(*receiver.getsockname())
                    peer = wait_for_udp(sender, proxy, receiver, target)
                    results[f"{prefix}-udp"] = round_trip(sender, proxy, receiver, target, target, b"again") == peer
                    if not test_errors:
                        continue
                    for name in ("First", "Bad", "Name", "Alpn"):
                        results[f"{prefix}-{name.lower()}"] = probe(proxy, f"{name.lower()}.test", origin)
                    if direction == "in":
                        results[f"{prefix}-plaintext"] = fallback_echo(upstream, b"GET / HTTP/1.0\r\n\r\n")
                        results[f"{prefix}-tls"] = fallback_echo(upstream, tls_hello())
    return results
