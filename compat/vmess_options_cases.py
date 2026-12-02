import json

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket, wait_for_udp
from vmess_cases import UUID


def exercise_vmess_options(client, reference, running_service, check_config, socks_address):
    node = {
        "name": "Relay", "type": "vmess", "server": LOOPBACK, "port": 4443,
        "uuid": UUID, "cipher": "aes-128-gcm", "udp": True,
    }
    results = {"vmess-config-missing-alter-id": check_config(client, json.dumps({"proxies": [node]}))}
    with stream_origin() as target, udp_socket() as udp_origin, udp_socket() as sender:
        domain = "options.vmess.invalid"
        payload = bytes(range(256)) * 129
        address = socks_address(*udp_origin.getsockname())
        for listener_options, cases in (
            ({}, (
                ("auth-length-aes", {"cipher": "aes-128-gcm", "authenticated-length": True}),
                ("auth-length-chacha-padded", {
                    "cipher": "chacha20-poly1305", "authenticated-length": True,
                    "global-padding": True,
                }),
                ("cfb-aead", {"cipher": "aes-128-cfb"}),
                ("alter-id-aes", {"alterId": 4}),
                ("alter-id-cfb", {"alterId": 4, "cipher": "aes-128-cfb"}),
                ("alter-id-none", {"alterId": 4, "cipher": "none"}),
            )),
            ({"grpc-service-name": "Oxidepath"}, (
                ("grpc-cleartext", {
                    "network": "grpc", "grpc-opts": {"grpc-service-name": "Oxidepath"},
                }),
            )),
            ({"ws-path": "/vmess"}, (
                ("http-upgrade-fast-open", {
                    "network": "ws", "ws-opts": {
                        "path": "/vmess", "v2ray-http-upgrade": True,
                        "v2ray-http-upgrade-fast-open": True,
                    },
                }),
                ("ws-early-data", {
                    "network": "ws", "ws-opts": {"path": "/vmess?ed=32&mode=options"},
                }),
            )),
        ):
            upstream, ready = available_ports(2, udp=True)
            listener = {
                "name": "upstream", "type": "vmess", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "fixture", "uuid": UUID, "alterId": 4}],
            } | listener_options
            server = {
                "mixed-port": ready, "listeners": [listener],
                "hosts": {domain: LOOPBACK}, "rules": ["MATCH,DIRECT"],
            }
            with running_service(reference, json.dumps(server), ready):
                for name, options in cases:
                    proxy, = available_ports(1, udp=True)
                    config = {
                        "mixed-port": proxy,
                        "proxies": [node | {"port": upstream, "alterId": 0} | options],
                        "rules": ["MATCH,Relay"],
                    }
                    with running_service(client, json.dumps(config), proxy):
                        wait_for_stream(proxy, target)
                        results[f"vmess-{name}-tcp"] = stream_probe(proxy, domain, target, payload)
                        results[f"vmess-{name}-udp"] = bool(
                            wait_for_udp(sender, proxy, udp_origin, address)
                        )
    return results
