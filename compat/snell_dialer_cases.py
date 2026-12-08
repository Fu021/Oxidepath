import json
import time

from controller_cases import LOOPBACK, SECRET, request
from health_cases import health_relay
from http_outbound_cases import definition
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from snell_cases import PSK, SnellOrigin, snell_probe
from udp_cases import round_trip, udp_socket


def exercise_dialer_proxy_snell(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin(handler=SnellOrigin) as origin, stream_origin() as ready:
        for label, version, tuning, listener_tuning in (
            ("v2", 2, {}, {}),
            ("v4-obfs-reuse", 4, {"obfs-opts": {"mode": "http"}, "reuse": True},
                {"obfs-opts": {"mode": "http", "host": "bing.com"}}),
            ("v6", 6, {}, {}),
        ):
            with health_relay(LOOPBACK) as relay, udp_socket(timeout=3) as source, udp_socket(timeout=3) as target:
                upstream, proxy, controller = available_ports(3, udp=True)
                node = {
                    "name": "Last", "type": "snell", "server": "snell.dialer.test", "port": upstream,
                    "psk": PSK, "version": version, "udp": version >= 3, "dialer-proxy": "First",
                } | tuning
                config = {
                    "mixed-port": proxy, "secret": SECRET, "external-controller": f"{LOOPBACK}:{controller}",
                    "proxies": [definition(relay, "First"), node],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
                }
                server = {
                    "listeners": [{
                        "name": "Server", "type": "snell", "listen": LOOPBACK, "port": upstream,
                        "version": version, "psk": PSK, "udp": version >= 3,
                    } | listener_tuning],
                    "hosts": {"remote.dialer.test": LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                with (
                    running_service(reference, json.dumps(server), upstream),
                    running_service(binary, json.dumps(config), proxy),
                ):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    tcp = []
                    for payload in (b"start", b"again"):
                        tcp.append(snell_probe(proxy, "remote.dialer.test", origin, payload, half_close=version < 6))
                        time.sleep(0.05)
                    connect = ("CONNECT", f"snell.dialer.test:{upstream}")
                    connects = []
                    while not relay.requests.empty():
                        connects.append(relay.requests.get_nowait())
                    result = {
                        "tcp": tcp, "tcp-connections": len(connects),
                        "uses-dialer": bool(connects) and set(connects) == {connect},
                        "dialer": request(controller, "/proxies/Last")["body"]["dialer-proxy"],
                    }
                    if version >= 3:
                        address = socks_address(*target.getsockname())
                        peer = round_trip(source, proxy, target, address, address)
                        result["udp-reused"] = round_trip(source, proxy, target, address, address, b"again") == peer
                        result["udp-via-dialer"] = relay.requests.get(timeout=2) == connect
                    results[f"dialer-proxy-snell-{label}"] = result
    return results
