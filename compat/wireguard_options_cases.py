import json

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller
from udp_cases import udp_socket
from wireguard_cases import (
    IPV4, IPV6, PRIVATE, PUBLIC, b64, capture_datagrams, echo_udp, wait_for_wireguard, wireguard_echo,
)


NODE = {
    "name": "Relay", "type": "wireguard", "server": LOOPBACK, "port": 51820,
    "private-key": b64(PRIVATE), "public-key": b64(PUBLIC),
    "ip": "10.88.0.2", "ipv6": "fd88::2", "udp": True,
}
PEER = {k: NODE[k] for k in ("server", "port", "public-key")} | {"allowed-ips": ["10.88.0.0/24", "fd88::/64"]}


def configurations():
    for field in ("name", "private-key", "public-key", "server", "port", "ip", "ipv6", "udp"):
        yield field + "-missing", {key: value for key, value in NODE.items() if key != field}

    text = {"null": None, "int": 123, "bool": True, "float": 1.25, "list": []}
    number = {
        "null": None, "fraction": 1.75, "zero": 0, "quoted": "2", "base": "0x11",
        "padded": " 1", "invalid": "bad", "negative": -1, "bool": False, "list": [],
    }
    flag = {"null": None, "one": 1, "zero": 0, "negative": -1, "quoted": "true", "fraction": 1.5, "list": []}
    reserved = {
        "null": None, "strings": ["1", "2", "3"], "hex": ["0x11", "0x22", "0x33"],
        "negative": [-1, -2, -3], "null-item": [None, 1, 2], "quoted-negative": ["-1", 1, 2],
        "quoted-over": ["256", 1, 2], "fraction": [1.75, 2.2, 3.9], "invalid": [True, 1, 2],
        "base64": "AQID", "bad-base64": "!!", "short-base64": "AQI=", "empty": "", "newline": "AQ\nID",
    }
    prefixes = {"null": None, "mixed": [1, "hello"], "bool": [True], "string": "10.88.0.0/24", "item": [None]}
    fields = {
        "name": text, "server": text, "port": number, "ip": text, "ipv6": text,
        "workers": number, "mtu": number, "persistent-keepalive": number, "refresh-server-ip-interval": number,
        "udp": flag, "remote-dns-resolve": flag, "reserved": reserved, "allowed-ips": prefixes,
        "ip-stack": {
            "null": None, "empty": {}, "null-mode": {"mode": None}, "null-cc": {"congestion-controller": None},
            "caps": {"mode": "GVISOR", "congestion-controller": "ReNo"},
            "extra": {"unused": 1}, "bool": False, "string": "auto",
        },
        "peers": {"null": None, "empty": [], "item": [None], "single": [PEER], "invalid": "bad", "object": PEER},
        "dns": {"null": None, "mixed": [1, "hello"], "bool": [True], "string": "127.0.0.1", "item": [None]},
    }
    for key in ("private-key", "public-key", "pre-shared-key"):
        fields[key] = text | {"int4": 1234}
    for field, choices in fields.items():
        for label, value in choices.items():
            yield f"{field}-{label}", NODE | {field: value}
            if field in ("server", "port", "reserved", "allowed-ips"):
                yield f"peer-{field}-{label}", NODE | {"peers": [PEER | {field: value}]}


def wire_values(binary, fixture, running_service, socks_address, setting, expected, explicit, port_value):
    with (
        wireguard_echo(fixture, reserved=expected) as (port, echo),
        capture_datagrams(port) as (relay, trace),
        udp_socket(timeout=3) as client,
    ):
        proxy, controller = available_ports(2, udp=True)
        node = NODE | {"udp": -1, "workers": "1", "mtu": "0x580", "persistent-keepalive": "0"}
        endpoint = {"port": port_value(relay), "reserved": setting}
        if explicit:
            node = {key: value for key, value in node.items() if key not in PEER}
            node["peers"] = [PEER | endpoint]
        else:
            node.update(endpoint)
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [node], "rules": ["MATCH,Relay"],
        }
        with running_service(binary, json.dumps(config), proxy):
            wait_for_controller(controller)
            wait_for_wireguard(proxy, echo)
            udp = request(controller, "/proxies/Relay")["body"]["udp"]
            echoed = [echo_udp(client, proxy, socks_address(ip, echo), b"wireguard-options") for ip in (IPV4, IPV6)]
    return {"udp": udp, "echo": echoed} | {
        stage: sorted({frame[1:4].hex() for direction, frame in trace
                       if direction == "out" and len(frame) >= 4 and frame[0] == kind})
        for stage, kind in (("initiation", 1), ("transport", 4))
    }


def exercise_wireguard_options(binary, fixture, running_service, check_config, socks_address):
    results = {
        "wireguard-options-" + label: check_config(binary, json.dumps({"proxies": [node], "rules": ["MATCH,DIRECT"]}))
        for label, node in configurations()
    }
    for label, setting, expected, port_value in (
        ("base64", "AQID", bytes((1, 2, 3)), str),
        ("hex", ["0x11", "0x22", "0x33"], bytes((17, 34, 51)), hex),
        ("wrap", [-1, 256, 257], bytes((255, 0, 1)), lambda port: port + 65536),
        ("fraction", [None, 1.9, 2.5], bytes((0, 1, 2)), lambda port: port + 0.75),
    ):
        for explicit in (False, True):
            prefix = "peer" if explicit else "top"
            results[f"wireguard-options-wire-{prefix}-{label}"] = wire_values(
                binary, fixture, running_service, socks_address, setting, expected, explicit, port_value,
            )
    return results
