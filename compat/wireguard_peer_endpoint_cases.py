"""WireGuard peers whose endpoint is missing or cannot be resolved."""

import json

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from wireguard_cases import IPV4, PRIVATE, PUBLIC, SECOND_PUBLIC, b64, wireguard_echo


def exercise_wireguard_peer_endpoint(binary, fixture, running_service, check_config):
    results = {}
    node = {"name": "Relay", "type": "wireguard", "private-key": b64(PRIVATE), "ip": "10.88.0.2", "udp": True}
    for label, endpoint in (
        ("no-server", {"port": 51820}),
        ("empty-server", {"server": "", "port": 51820}),
        ("no-port", {"server": LOOPBACK}),
        ("unresolvable", {"server": "wireguard-peer-missing.invalid", "port": 51820}),
    ):
        second = {"public-key": b64(SECOND_PUBLIC), "allowed-ips": ["10.99.0.0/24"]} | endpoint
        with stream_origin() as ready, wireguard_echo(fixture) as (port, echo):
            proxy, = available_ports(1)
            first = {"server": LOOPBACK, "port": port, "public-key": b64(PUBLIC), "allowed-ips": [IPV4 + "/32"]}
            config = {
                "mixed-port": proxy, "proxies": [node | {"peers": [first, second]}],
                "dns": {"enable": True, "nameserver": ["rcode://name_error"]},
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
            }
            prefix = f"wireguard-peer-endpoint-{label}"
            results[f"{prefix}-config"] = check_config(binary, json.dumps(config))
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                outcomes = []
                for _ in range(2):
                    try:
                        outcomes.append(stream_probe(proxy, IPV4, echo, b"peer-endpoint", timeout=3))
                    except (ConnectionError, TimeoutError):
                        outcomes.append(False)
                results[f"{prefix}-tcp"] = outcomes
    return results
