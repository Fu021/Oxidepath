import json

from controller_cases import LOOPBACK
from hysteria2_cases import rejects
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket
from wireguard_cases import DNS_PORT, IPV4, IPV6, PRIVATE, PUBLIC, b64, wireguard_echo


DNS4 = "wireguard-dns4.invalid"
DNS6 = "wireguard-dns6.invalid"


def probe_udp(sender, proxy, address, source):
    payload = b"wireguard-resolved-udp"
    sender.sendto(b"\0\0\0" + address + payload, (LOOPBACK, proxy))
    try:
        return sender.recvfrom(65535) == (b"\0\0\0" + source + payload, (LOOPBACK, proxy))
    except TimeoutError:
        return False


def exercise_wireguard_dns(binary, fixture, running_service, check_config, socks_address):
    results = {}
    basic = {
        "name": "Relay", "type": "wireguard", "server": LOOPBACK, "port": 51820,
        "private-key": b64(PRIVATE), "public-key": b64(PUBLIC),
        "ip": "10.88.0.2", "ipv6": "fd88::2", "udp": True,
    }
    for label, enabled, servers in (
        ("bad-url", True, ["udp://["]),
        ("unsupported-scheme", True, ["ftp://10.88.0.1"]),
        ("disabled-bad-url", False, ["udp://["]),
    ):
        node = basic | {"remote-dns-resolve": enabled, "dns": servers}
        results[f"wireguard-remote-dns-config-{label}"] = check_config(binary, json.dumps({"proxies": [node]}))
    with stream_origin() as ready:
        for label, nameserver in (
            ("udp", f"udp://{IPV4}:{DNS_PORT}"),
            ("tcp", f"tcp://{IPV4}:{DNS_PORT}"),
            ("udp-v6", f"udp://[{IPV6}]:{DNS_PORT}"),
        ):
            with wireguard_echo(fixture) as (endpoint, echo), udp_socket(timeout=3) as sender:
                proxy, = available_ports(1, udp=True)
                node = basic | {"port": endpoint, "persistent-keepalive": 3, "remote-dns-resolve": True, "dns": [nameserver]}
                config = {
                    "mixed-port": proxy, "proxies": [node], "ipv6": True,
                    "hosts": {"wireguard-local.invalid": IPV4},
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                prefix = f"wireguard-remote-dns-{label}"
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    assert stream_probe(proxy, IPV4, echo, b"wireguard-ready")
                    for family, name, ip in ((4, DNS4, IPV4), (6, DNS6, IPV6)):
                        results[f"{prefix}-tcp-ipv{family}"] = stream_probe(proxy, name, echo, b"wireguard-resolved-tcp")
                        results[f"{prefix}-udp-ipv{family}"] = probe_udp(
                            sender, proxy, socks_address(name, echo), socks_address(ip, echo),
                        )
                    if label == "udp":
                        results[f"{prefix}-nxdomain"] = rejects(proxy, "wireguard-dns-missing.invalid", echo)
                        results[f"{prefix}-static-host"] = stream_probe(proxy, "wireguard-local.invalid", echo, b"static-host")
    return results
