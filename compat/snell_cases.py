import json
import re
import socket
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from udp_cases import START_TIMEOUT, round_trip, udp_socket


PSK = "oxidepath-snell-fixture-key"
TARGET_NAME = "snell-target.invalid"
WRONG_KEY_TARGET = "snell-auth.invalid"
REUSE_TARGETS = ("snell-first.invalid", "snell-second.invalid")


def half_close_probe(proxy, host, port):
    payload = b"snell half-close"
    target = f"{host}:{port}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        status = stream.readline().split()[1:2]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        client.sendall(payload)
        client.shutdown(socket.SHUT_WR)
        return status == [b"200"] and stream.read() == payload


def exercise_snell(binary, reference, running_service, check_config, socks_address):
    base = {"name": "Relay", "type": "snell", "server": LOOPBACK, "port": 12345, "psk": PSK}
    results = {}
    for label, options in (
        ("unknown-version", {"version": 7}),
        ("v1-udp", {"version": 1, "udp": True}),
        ("v2-udp", {"version": 2, "udp": True}),
        ("empty-legacy-psk", {"psk": ""}),
        ("legacy-mode", {"version": 5, "mode": "default"}),
        ("v6-short-psk", {"version": 6, "psk": "short"}),
        ("v6-long-psk", {"version": 6, "psk": "x" * 256}),
        ("v6-unknown-mode", {"version": 6, "mode": "unknown"}),
        ("v6-incompatible-obfs", {"version": 6, "obfs-opts": {"mode": "http"}}),
    ):
        results[f"snell-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | options]}),
        )

    with stream_origin() as origin, stream_origin() as ready, stream_origin("::1") as origin6:
        for label, version, outbound_options, listener_options in (
            ("default", 1, {}, {}),
            ("v2", 2, {"version": 2}, {}),
            ("v3", 3, {"version": 3}, {}),
            ("v4", 4, {"version": 4}, {}),
            ("v4-reuse", 4, {"version": 4, "reuse": True}, {}),
            ("v5", 5, {"version": 5}, {}),
            ("v6", 6, {"version": 6}, {}),
            ("v6-unshaped", 6, {"version": 6, "mode": "unshaped"}, {"mode": "unshaped"}),
            ("v6-unsafe-raw", 6, {"version": 6, "mode": "unsafe-raw"}, {"mode": "unsafe-raw"}),
        ):
            upstream, proxy, controller = available_ports(3, udp=True)
            udp = version >= 3
            listener = {
                "name": "Server", "type": "snell", "listen": LOOPBACK, "port": upstream,
                "version": version, "psk": PSK, "udp": udp,
            } | listener_options
            server = {
                "listeners": [listener],
                "hosts": {name: LOOPBACK for name in (TARGET_NAME, WRONG_KEY_TARGET, *REUSE_TARGETS)},
                "rules": ["MATCH,DIRECT"],
            }
            outbound = base | {"port": upstream, "udp": udp} | outbound_options
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "proxies": [outbound, outbound | {"name": "BadKey", "psk": PSK + "-wrong"}],
                "rules": [f"DST-PORT,{ready},DIRECT", f"DOMAIN,{WRONG_KEY_TARGET},BadKey", "MATCH,Relay"],
            }
            if label in ("v2", "v4-reuse"):
                config["proxies"].append(outbound | {"name": "Reuse"})
                config["rules"][-1:-1] = [f"DOMAIN,{host},Reuse" for host in REUSE_TARGETS]
            encoded = json.dumps(config)
            prefix = f"snell-{label}"
            results[f"{prefix}-config"] = check_config(binary, encoded)
            if results[f"{prefix}-config"]["exit"] != 0:
                continue
            with (
                running_service(reference, json.dumps(server), upstream) as upstream_state,
                running_service(binary, encoded, proxy),
                udp_socket(timeout=START_TIMEOUT) as sender,
                udp_socket(timeout=START_TIMEOUT) as first,
                udp_socket("::1", timeout=START_TIMEOUT) as second,
            ):
                wait_for_stream(proxy, ready)
                wait_for_controller(controller)
                relay = request(controller, "/proxies/Relay")["body"]
                results[f"{prefix}-inventory"] = {
                    field: relay[field] for field in ("type", "udp", "uot")
                }
                for target, host, port, payload in (
                    ("domain", TARGET_NAME, origin, STREAM_PAYLOAD),
                    ("ipv6", "::1", origin6, b"snell ipv6"),
                    ("ipv4", LOOPBACK, origin, b"snell ipv4"),
                ):
                    results[f"{prefix}-tcp-{target}"] = stream_probe(proxy, host, port, payload)
                try:
                    timeout = TIMEOUT if label == "v6-unsafe-raw" else 1
                    accepted = stream_probe(proxy, WRONG_KEY_TARGET, origin, b"bad key", timeout=timeout)
                except (ConnectionError, TimeoutError):
                    accepted = False
                results[f"{prefix}-wrong-key"] = accepted
                if label in ("v2", "v4-reuse"):
                    echoed = []
                    for host in REUSE_TARGETS:
                        echoed.append(half_close_probe(proxy, host, origin))
                        time.sleep(0.05)
                    log = (upstream_state / "proxy.log").read_text()
                    ports = re.findall(r"\[TCP\] 127\.0\.0\.1:(\d+) --> snell-(?:first|second)\.invalid:", log)
                    results[f"{prefix}-reuse"] = all(echoed) and len(ports) == 2 and ports[0] == ports[1]
                if udp:
                    address = socks_address(*first.getsockname())
                    round_trip(sender, proxy, first, address, address)
                    second_address = socks_address(*second.getsockname()[:2])
                    peer = round_trip(sender, proxy, second, second_address, second_address, b"u" * 4096)
                    results[f"{prefix}-udp-ipv6"] = peer[0] == "::1"
                    results[f"{prefix}-udp-ipv4"] = round_trip(
                        sender, proxy, first, address, address, b"snell udp",
                    )[0] == LOOPBACK
    return results
