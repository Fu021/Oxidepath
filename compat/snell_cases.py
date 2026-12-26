import json
import re

from connection_cases import wait_stream_closed
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from http_inbound_cases import half_close
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from udp_cases import START_TIMEOUT, round_trip, udp_socket, wait_for_udp


PSK = "oxidepath-snell-fixture-key"
TARGET_NAME = "snell-target.invalid"
WRONG_KEY_TARGET = "snell-auth.invalid"
REUSE_TARGETS = ("snell-first.invalid", "snell-second.invalid")


class SnellOrigin(StreamingOrigin):
    greeting = b"snell ready"


def snell_probe(proxy, host, port, payload, *, timeout=TIMEOUT, half_close=False):
    return stream_probe(
        proxy, host, port, payload, timeout, greeting=SnellOrigin.greeting, half_close=half_close,
    )


def reuse_probes(proxy, controller, origin, payload):
    echoed = []
    for host in REUSE_TARGETS:
        echoed.append(snell_probe(proxy, host, origin, payload, half_close=True))
        wait_stream_closed(controller, host)
    return echoed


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

    with (
        stream_origin(handler=SnellOrigin) as origin,
        stream_origin("::1", handler=SnellOrigin) as origin6,
        stream_origin() as ready,
    ):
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
            # The server admits only the client ID sent from `userkey`.
            ("v6-userkey", 6, {"version": 6, "userkey": "alice"}, {}),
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
                "rules": ["IN-USER,alice,DIRECT", "MATCH,REJECT"] if label == "v6-userkey" else ["MATCH,DIRECT"],
            }
            outbound = base | {"port": upstream, "udp": udp} | outbound_options
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "proxies": [outbound, outbound | {"name": "BadKey", "psk": PSK + "-wrong"}],
                "rules": [
                    f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                    f"DOMAIN,{WRONG_KEY_TARGET},BadKey", "MATCH,Relay",
                ],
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
                udp_socket() as sender,
                udp_socket() as first,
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
                    results[f"{prefix}-tcp-{target}"] = snell_probe(proxy, host, port, payload)
                try:
                    timeout = TIMEOUT if label == "v6-unsafe-raw" else 1
                    accepted = snell_probe(proxy, WRONG_KEY_TARGET, origin, b"bad key", timeout=timeout)
                except (ConnectionError, TimeoutError):
                    accepted = False
                results[f"{prefix}-wrong-key"] = accepted
                if label in ("v2", "v4-reuse"):
                    echoed = reuse_probes(proxy, controller, origin, b"snell half-close")
                    log = (upstream_state / "proxy.log").read_text()
                    ports = re.findall(r"\[TCP\] 127\.0\.0\.1:(\d+) --> snell-(?:first|second)\.invalid:", log)
                    results[f"{prefix}-reuse"] = all(echoed) and len(ports) == 2 and ports[0] == ports[1]
                if udp:
                    address = socks_address(*first.getsockname())
                    wait_for_udp(sender, proxy, first, address)
                    sender.settimeout(START_TIMEOUT)
                    first.settimeout(START_TIMEOUT)
                    second_address = socks_address(*second.getsockname()[:2])
                    peer = round_trip(sender, proxy, second, second_address, second_address, b"u" * 4096)
                    results[f"{prefix}-udp-ipv6"] = peer[0] == "::1"
                    results[f"{prefix}-udp-ipv4"] = round_trip(
                        sender, proxy, first, address, address, b"snell udp",
                    )[0] == LOOPBACK
                results[f"{prefix}-half-close"] = half_close(proxy)
    return results
