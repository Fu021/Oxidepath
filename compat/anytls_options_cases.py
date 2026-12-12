import hashlib
import json
from pathlib import Path
from queue import Queue
import tempfile

from anytls_cases import AnyTlsWire, PASSWORD, rejects, server_credentials, wire_server
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream


def option_checks(binary, check_config):
    node = {"name": "Relay", "type": "anytls", "server": LOOPBACK, "port": 443, "password": PASSWORD}
    results = {}

    def check(label, options):
        config = {"proxies": [options], "rules": ["MATCH,DIRECT"]}
        results["anytls-options-" + label] = check_config(binary, json.dumps(config))

    check("default", node)
    for field in ("name", "server", "port", "password"):
        check(field + "-missing", {key: value for key, value in node.items() if key != field})
        for label, value in (("empty", ""), ("null", None), ("int", 123), ("bool", True), ("list", [])):
            check(f"{field}-{label}", node | {field: value})

    integers = {"quoted": "7", "empty": "", "bool": True, "fraction": 1.5, "negative": -4, "null": None}
    flags = {"one": 1, "zero": 0, "negative": -1, "quoted": "true", "fraction": 1.5, "null": None}
    for field, variants in {
        "port": {"zero": 0, "negative": -1, "max": 65535, "over": 65536, "quoted": "443",
                 "space": " 443", "hex": "0x01bb", "octal": "08", "text": "abc", "fraction": 443.7},
        "min-idle-session": integers, "idle-session-timeout": integers, "idle-session-check-interval": integers,
        "disable-reuse": flags, "udp": flags, "skip-cert-verify": flags,
        "client-metadata": {"bool": True, "int": 987, "null": None, "map": {},
                            "max": "A" * 65479, "oversize": "A" * 65536},
        "alpn": {"string": "h2", "null": None, "mixed": ["h2", 1], "empty": [], "bool": [True]},
    }.items():
        for label, value in variants.items():
            check(f"{field}-{label}", node | {field: value})
    return results


class OptionsWire(AnyTlsWire):
    def authenticate(self):
        digest = self.rfile.read(32)
        password = next((label for label, text in (
            ("empty", ""), ("integer", "123"), ("float", "1.25E+01"), ("default", PASSWORD),
        ) if digest == hashlib.sha256(text.encode()).digest()), "unknown")
        self.server.auth.put([password, self.connection.selected_alpn_protocol()])
        return self.rfile.read(int.from_bytes(self.rfile.read(2), "big"))


def option_streams(binary, running_service, wire, ready, ca):
    proxy, controller = available_ports(2)
    port = wire.server_address[1]
    nodes = {
        "quoted": {"port": str(port), "password": 123, "client-metadata": "reuse", "udp": 2, "disable-reuse": 0},
        "hex": {"port": hex(port), "alpn": [77], "password": 12.5, "client-metadata": 12.5,
                "udp": 0, "disable-reuse": -1},
        "fraction": {"port": port + 0.75, "client-metadata": None, "password": None, "udp": None},
        "over": {"port": port + 65536}, "under": {"port": port - 65536},
        "numeric": {"name": 123, "udp": -1, "client-metadata": 987},
        "large": {"client-metadata": "A" * 65479},
        "empty-server": {"server": ""},
    }
    base = {"type": "anytls", "server": LOOPBACK, "port": port, "password": PASSWORD, "sni": "anytls.test"}
    proxies = [base | {"name": "Route-" + name, "client-metadata": name} | opts for name, opts in nodes.items()]
    config = {
        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "proxies": proxies,
        "rules": [f"DOMAIN,{host}.invalid,{node['name']}" for host, node in zip(nodes, proxies)] + ["MATCH,DIRECT"],
    }
    with running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(ca)}):
        wait_for_controller(controller)
        wait_for_stream(proxy, ready)
        info = request(controller, "/proxies")["body"]["proxies"]
        results = {}
        for host, node in zip(nodes, proxies):
            key = "anytls-options-wire-" + host
            target = host + ".invalid"
            if host == "empty-server":
                results[key] = rejects(proxy, target, 1)
                continue
            streams = []
            for _ in range(2 if host in ("quoted", "hex") else 1):
                assert stream_probe(proxy, target, 1, b"hello")
                metadata, sid = wire.streams.get(timeout=TIMEOUT)
                if host == "quoted":
                    assert wire.heartbeats.get(timeout=TIMEOUT) == sid
                identity = wire.auth.get(timeout=TIMEOUT) if sid == 1 else None
                streams.append([len(metadata) if host == "large" else metadata, sid, identity])
            results[key] = {"udp": info[str(node["name"])]["udp"], "streams": streams}
        return results


def exercise_anytls_options(binary, running_service, check_config):
    results = option_checks(binary, check_config)
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready:
        authority, certificate, key = server_credentials(Path(temporary))
        with wire_server(certificate, key, handler=OptionsWire) as wire:
            wire.socket.context.set_alpn_protocols(["77", "http/1.1"])
            wire.auth = Queue()
            return results | option_streams(binary, running_service, wire, ready, authority[0])
