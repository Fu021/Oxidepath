from http.client import parse_headers
import json
import socket

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, wait_for_stream
from snell_cases import PSK, TARGET_NAME, SnellOrigin, snell_probe
from udp_cases import START_TIMEOUT, round_trip, udp_socket


def observed_obfs_host(proxy, upstream, mode):
    target = f"{TARGET_NAME}:80"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nprobe".encode())
        upstream.settimeout(TIMEOUT)
        connection, _ = upstream.accept()
        with connection, connection.makefile("rb") as stream:
            connection.settimeout(TIMEOUT)
            if mode == "http":
                if stream.readline() != b"GET / HTTP/1.1\r\n":
                    return None
                return parse_headers(stream)["Host"]
            record = stream.read(5)
            if record[:3] != b"\x16\x03\x01":
                return None
            hello = stream.read(int.from_bytes(record[3:5], "big"))
            offset = 38
            offset += 1 + hello[offset]
            offset += 2 + int.from_bytes(hello[offset:offset + 2], "big")
            offset += 1 + hello[offset]
            offset += 2
            while offset + 4 <= len(hello):
                kind = int.from_bytes(hello[offset:offset + 2], "big")
                length = int.from_bytes(hello[offset + 2:offset + 4], "big")
                offset += 4
                if kind == 0 and length >= 5:
                    return hello[offset + 5:offset + length].decode("ascii")
                offset += length
    return None


def exercise_snell_obfs(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {"name": "Relay", "type": "snell", "server": LOOPBACK, "port": 12345, "psk": PSK}
    for label, options in (
        ("unknown-mode", {"version": 4, "obfs-opts": {"mode": "invalid"}}),
        ("v6-tls", {"version": 6, "obfs-opts": {"mode": "tls"}}),
    ):
        results[f"snell-obfs-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | options]}),
        )
    with stream_origin(handler=SnellOrigin) as origin, stream_origin() as ready:
        for label, mode, host in (
            ("http-default-host", "http", None),
            ("http-custom-host", "http", "snell-http.test"),
            ("tls-default-host", "tls", None),
            ("tls-custom-host", "tls", "snell-tls.test"),
        ):
            upstream, proxy, mixed = available_ports(3, udp=True)
            obfs = {"mode": mode}
            if host is not None:
                obfs["host"] = host
            server_obfs = {"mode": mode, "host": host or "bing.com"}
            listener = {
                "type": "snell", "name": "Server", "listen": LOOPBACK, "port": upstream,
                "version": 4, "udp": True, "psk": PSK, "obfs-opts": server_obfs,
            }
            server = {
                "mixed-port": mixed, "listeners": [listener], "hosts": {TARGET_NAME: LOOPBACK}, "rules": ["MATCH,DIRECT"],
            }
            node = base | {
                "port": upstream,
                "version": 4, "udp": True, "obfs-opts": obfs,
            }
            configuration = {
                "mixed-port": proxy, "proxies": [node],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            config = json.dumps(configuration)
            prefix = f"snell-obfs-{label}"
            results[f"{prefix}-config"] = check_config(binary, config)
            if results[f"{prefix}-config"]["exit"] != 0:
                continue
            with (
                running_service(reference, json.dumps(server), mixed),
                running_service(binary, config, proxy),
                udp_socket(timeout=START_TIMEOUT) as sender,
                udp_socket(timeout=START_TIMEOUT) as destination,
            ):
                # A TCP readiness probe on the Snell port would start an
                # incomplete obfs handshake before the actual first client.
                wait_for_stream(mixed, ready)
                wait_for_stream(proxy, ready)
                results[f"{prefix}-tcp"] = snell_probe(proxy, TARGET_NAME, origin, STREAM_PAYLOAD)
                address = socks_address(*destination.getsockname())
                peer = round_trip(sender, proxy, destination, address, address)
                results[f"{prefix}-udp"] = round_trip(
                    sender, proxy, destination, address, address, b"obfs udp",
                ) == peer
            with socket.create_server((LOOPBACK, 0)) as wire:
                wire_port = wire.getsockname()[1]
                wire_proxy, = available_ports(1, udp=True)
                wire_config = configuration | {
                    "mixed-port": wire_proxy, "proxies": [node | {"port": wire_port}],
                }
                expected_host = server_obfs["host"]
                if mode == "http":
                    expected_host = f"{expected_host}:{wire_port}"
                with running_service(binary, json.dumps(wire_config), wire_proxy):
                    wait_for_stream(wire_proxy, ready)
                    results[f"{prefix}-host"] = observed_obfs_host(wire_proxy, wire, mode) == expected_host
    return results
