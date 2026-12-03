import json

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks2022_cases import password
from shadowsocks_cases import PASSWORD, stream_origin, wait_for_stream
from udp_cases import round_trip, udp_socket, wait_for_udp


def exercise_shadowsocks_uot(client, reference, running_service, check_config, socks_address):
    base = {
        "name": "Relay", "type": "ss", "server": LOOPBACK, "port": 12345,
        "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True, "udp-over-tcp": True,
    }
    results = {}
    for version in (0, 1, 2, 3, -1, 256):
        for uot in (True, False):
            node = base | {"udp-over-tcp": uot, "udp-over-tcp-version": version}
            enabled = "enabled" if uot else "disabled"
            results[f"ss-uot-config-{enabled}-{version}"] = check_config(
                client, json.dumps({"proxies": [node]}),
            )

    with stream_origin() as tcp_target:
        for cipher, key in (("aes-128-gcm", PASSWORD), ("2022-blake3-aes-128-gcm", password(16, 1))):
            for version in (None, 1, 2):
                upstream, proxy, controller = available_ports(3, udp=True)
                listener = {
                    "name": "Server", "type": "shadowsocks", "listen": LOOPBACK,
                    "port": upstream, "cipher": cipher, "password": key, "udp": False,
                }
                node = base | {"port": upstream, "cipher": cipher, "password": key}
                if version is not None:
                    node["udp-over-tcp-version"] = version
                config = {
                    "mixed-port": proxy,
                    "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET,
                    "proxies": [node, node | {"name": "NoUDP", "udp": False}],
                    "rules": ["MATCH,Relay"],
                }
                prefix = f"ss-uot-{cipher}-{version if version is not None else 'default'}"
                server = {"listeners": [listener], "rules": ["MATCH,DIRECT"]}
                with (
                    running_service(reference, json.dumps(server), upstream),
                    running_service(client, json.dumps(config), proxy),
                    udp_socket(timeout=TIMEOUT) as sender, udp_socket(timeout=TIMEOUT) as alternate,
                    udp_socket(timeout=TIMEOUT) as origin, udp_socket("::1", timeout=TIMEOUT) as origin6,
                ):
                    wait_for_stream(proxy, tcp_target)
                    wait_for_controller(controller)
                    for name in ("Relay", "NoUDP"):
                        body = request(controller, f"/proxies/{name}")["body"]
                        results[f"{prefix}-inventory-{name}"] = {
                            field: body[field] for field in ("type", "udp", "uot")
                        }
                    address = socks_address(*origin.getsockname())
                    address6 = socks_address(*origin6.getsockname()[:2])
                    peer = wait_for_udp(sender, proxy, origin, address)
                    results[f"{prefix}-udp-empty"] = round_trip(
                        sender, proxy, origin, address, address, payload=b"",
                    ) == peer
                    results[f"{prefix}-udp-large"] = round_trip(
                        sender, proxy, origin, address, address, payload=bytes(range(256)) * 32,
                    ) == peer
                    results[f"{prefix}-udp-ipv6"] = round_trip(
                        sender, proxy, origin6, address6, address6,
                    )[0] == "::1"
                    try:
                        results[f"{prefix}-udp-isolation"] = round_trip(
                            alternate, proxy, origin, address, address,
                        ) != peer
                    except (AssertionError, OSError) as error:
                        error.add_note(f"{prefix}: second client UDP round trip")
                        raise
    return results
