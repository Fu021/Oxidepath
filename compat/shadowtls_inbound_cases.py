"""用官方客户端检查 ShadowTLS 入站的配置、转发、回退和用户身份。"""
import json
from pathlib import Path
import socket
import ssl
import time
from tempfile import TemporaryDirectory

from anytls_shadowtls_cases import OUTER_PASSWORD, SERVER_NAME, exercise_anytls_shadowtls, handshake_origin
from controller_cases import LOOPBACK, SECRET
from jls_cases import HOST, SNELL, SS, TLS_NODES, fallback_echo, metadata, tls_hello
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from shadowsocks_plugin_cases import exercise_shadowsocks_plugins
from snell_shadowtls_cases import exercise_snell_shadowtls
from tls_fixtures import certificate_authority, issue_certificate
from transport_shadowtls_cases import exercise_transport_shadowtls


def listener_cases(binary, running_service):
    results = {}
    with stream_origin() as origin:
        dest = {"dest": f"{LOOPBACK}:{origin}"}
        user = {"name": "tester", "password": "key"}
        default = {"enable": True, "version": 3, "users": [user], "handshake": dest}
        for label, change in (
            ("off", {"enable": False}), ("zero", {"version": 0}), ("invalid", {"version": 4}),
            ("no-users", {"users": []}), ("empty-user", {"users": [{}]}), ("no-handshake", {"handshake": {"dest": ""}}),
            ("authed", {"handshake": {"dest": ""}, "wildcard-sni": "authed"}),
            ("v2-missing", {"version": 2, "handshake": {"dest": ""}, "wildcard-sni": "all"}),
            ("bad-map", {"handshake-for-server-name": {"": dest}}),
            ("v1-bad-map", {"version": 1, "handshake-for-server-name": {"": dest}}),
            ("normal", {}), ("v2", {"version": 2}), ("direct", {"handshake": dest | {"proxy": "DIRECT"}}),
            ("reject", {"handshake": dest | {"proxy": "REJECT"}}),
            ("map", {"handshake": dest | {"proxy": "REJECT"}, "handshake-for-server-name": {HOST: dest}}),
        ):
            proxy, port = available_ports(2)
            listener = {"name": "Entry", "type": "shadowsocks", "listen": LOOPBACK, "port": port} | SS
            config = {"mixed-port": proxy, "listeners": [listener | {"shadow-tls": default | change}],
                      "rules": ["MATCH,REJECT" if label == "direct" else "MATCH,DIRECT"]}
            with running_service(binary, json.dumps(config), proxy):
                with socket.socket() as sock:
                    results[f"shadowtls-inbound-listen-{label}"] = sock.connect_ex((LOOPBACK, port)) == 0
                if label in ("normal", "direct", "reject", "map"):
                    results[f"shadowtls-inbound-fallback-{label}"] = fallback_echo(port, tls_hello())
    return results


def identity_cases(binary, reference, running_service):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, SERVER_NAME, f"subjectAltName=DNS:{SERVER_NAME}\n")
        with (
            handshake_origin(cert, key, ssl.TLSVersion.TLSv1_3) as tls13,
            handshake_origin(cert, key, ssl.TLSVersion.TLSv1_2) as tls12,
        ):
            for protocol, fields, node in (("ss", SS, SS), ("snell", SNELL, SNELL), *TLS_NODES):
                upstream, strict, proxy, controller = available_ports(4)
                shadow = {
                    "enable": True, "version": 3, "strict-mode": True,
                    "users": [{"name": "first", "password": "another"}, {"name": "second", "password": OUTER_PASSWORD}],
                    "handshake": {"dest": f"{LOOPBACK}:{tls12}", "proxy": "DIRECT"},
                }
                listener = {"type": "shadowsocks" if protocol == "ss" else protocol, "listen": LOOPBACK} | fields
                by_name = {"handshake-for-server-name": {SERVER_NAME: {"dest": f"{LOOPBACK}:{tls13}"}}}
                server = {
                    "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                    "listeners": [
                        listener | {"name": "Entry", "port": upstream, "shadow-tls": shadow | by_name},
                        listener | {"name": "Strict", "port": strict, "shadow-tls": shadow},
                    ], "hosts": {"strict.invalid": LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                opts = {"version": 3, "password": OUTER_PASSWORD}
                if protocol == "ss":
                    layer = {"plugin": "shadow-tls", "plugin-opts": opts | {"host": SERVER_NAME}}
                elif protocol == "snell":
                    layer = {"obfs-opts": opts | {"mode": "shadow-tls", "host": SERVER_NAME}}
                else:
                    sni = "servername" if protocol in ("vmess", "vless") else "sni"
                    layer = {"shadow-tls-opts": opts, sni: SERVER_NAME}
                relay = {"type": protocol, "server": LOOPBACK} | node | layer
                client = {
                    "mixed-port": proxy,
                    "proxies": [relay | {"name": "Relay", "port": upstream}, relay | {"name": "Strict", "port": strict}],
                    "rules": [f"DST-PORT,{ready},DIRECT", "DOMAIN,strict.invalid,Strict", "MATCH,Relay"],
                }
                with (
                    running_service(binary, json.dumps(server), upstream),
                    running_service(reference, json.dumps(client), proxy, environment={"SSL_CERT_FILE": str(ca[0])}),
                ):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    prefix = "shadowtls-inbound-" + protocol
                    results[prefix + "-user"] = metadata(proxy, origin, controller)
                    try:
                        result = stream_probe(proxy, "strict.invalid", origin, b"probe", timeout=1)
                    except (ConnectionError, TimeoutError):
                        result = False
                    results[prefix + "-strict-tls12"] = result
    return results


def other_listener_cases(binary, running_service, check_config):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        for protocol in ("http", "mixed", "socks"):
            proxy, port = available_ports(2)
            listener = {"type": protocol, "name": "Entry", "listen": LOOPBACK, "port": port}
            for name, options in (("invalid", True), ("empty", {}), ("enabled", {"enable": True, "version": 3})):
                entry = listener | {"shadow-tls": options}
                config = {"mixed-port": proxy, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
                results[f"shadowtls-inbound-other-{protocol}-{name}"] = check_config(binary, json.dumps(config))
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                with socket.socket() as sock:
                    results[f"shadowtls-inbound-other-{protocol}-listen"] = sock.connect_ex((LOOPBACK, port)) == 0
                if protocol != "socks":
                    results[f"shadowtls-inbound-other-{protocol}-echo"] = stream_probe(port, LOOPBACK, origin, b"test")
    return results


def disabled_cases(binary, running_service, check_config):
    results = {}
    with stream_origin() as ready:
        for protocol, fields, _ in TLS_NODES:
            for name, change in (
                ("absent", {}), ("disabled", {"shadow-tls": {"enable": False}}),
                ("insecure", {"shadow-tls": {"enable": False}, "allow-insecure": True}),
                ("invalid", {"shadow-tls": {"enable": True, "version": 4}}),
            ):
                proxy, port = available_ports(2)
                listener = {"type": protocol, "name": "Entry", "listen": LOOPBACK, "port": port} | fields | change
                config = {"mixed-port": proxy, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
                prefix = f"shadowtls-inbound-startup-{protocol}-{name}"
                results[prefix + "-test"] = check_config(binary, json.dumps(config))
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    # Invalid TLS configurations may briefly bind before the listener is closed.
                    time.sleep(0.1)
                    with socket.socket() as sock:
                        results[prefix + "-listen"] = sock.connect_ex((LOOPBACK, port)) == 0
    return results


def config_cases(binary, check_config):
    results = {}
    dest = {"dest": f"{LOOPBACK}:443"}
    users = [{"name": "outer", "password": "outer-password"}]
    base = {"enable": True, "handshake": dest}
    for protocol, fields, _ in (("shadowsocks", SS, {}), ("snell", SNELL, {}), *TLS_NODES):
        listener = {"name": "Entry", "type": protocol, "listen": LOOPBACK, "port": 23456} | fields
        for label, change in (
            ("default", {}), ("v1", {"version": 1}), ("v2", {"version": 2, "password": "two"}),
            ("v3", {"version": 3, "users": users}), ("no-users", {"version": 3}),
            ("invalid", {"version": 4}), ("no-handshake", {"version": 2, "handshake": {}}),
            ("disabled", {"version": 4, "enable": False}), ("bad-type", {"version": "bad"}),
            ("wildcard", {"version": 3, "users": users, "handshake": {}, "wildcard-sni": "authed"}),
            ("jls", {"version": 2}), ("missing-enable", {}), ("missing-handshake", {"version": 2}),
            ("bad-host-map", {"version": 2, "handshake-for-server-name": {"": dest}}),
        ):
            entry = listener | {"shadow-tls": base | change}
            if label == "jls":
                entry["jls-config"] = {"enable": True, "dest": dest["dest"],
                                       "users": [{"username": "outer", "password": "password"}]}
            if label.startswith("missing-"):
                del entry["shadow-tls"][label.removeprefix("missing-")]
            results[f"shadowtls-inbound-config-{protocol}-{label}"] = check_config(
                binary, json.dumps({"listeners": [entry]}),
            )
    return results


def exercise_shadowtls_inbound(binary, reference, running_service, check_config, socks_address):
    results = config_cases(binary, check_config)
    results.update(listener_cases(binary, running_service))
    results.update(disabled_cases(binary, running_service, check_config))
    results.update(other_listener_cases(binary, running_service, check_config))
    results.update(identity_cases(binary, reference, running_service))
    # Run the existing fixtures in reverse. Only retain listener interactions,
    # excluding standalone client configuration and ClientHello inspections.
    for exercise, prefix in (
        (exercise_transport_shadowtls, "transport-shadowtls-"),
        (exercise_snell_shadowtls, "snell-shadowtls-"),
        (exercise_shadowsocks_plugins, "ss-shadowtls-"),
        (exercise_anytls_shadowtls, "anytls-shadowtls-"),
    ):
        observations = exercise(reference, binary, running_service, check_config, socks_address)
        results.update({
            "shadowtls-inbound-" + key.removeprefix("transport-").replace("shadowtls-", ""): value
            for key, value in observations.items()
            if key.startswith(prefix) and isinstance(value, bool)
        })
    return results
