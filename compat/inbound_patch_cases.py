"""Default listener replacement through the controller and SIGHUP."""

import errno
import json
import signal
import socket

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from inbound_cases import basic, http_handshake, wait_for_tunnel
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from signal_reload_cases import mode_at, wait_for
from udp_cases import round_trip, udp_socket


PORTS = ("port", "socks-port", "mixed-port")


def listening(port, host=LOOPBACK):
    with socket.socket() as client:
        client.settimeout(1)
        return client.connect_ex((host, port)) == 0


def udp_bound(port):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((LOOPBACK, port))
        except OSError as error:
            if error.errno == errno.EADDRINUSE:
                return True
            raise
    return False


def port_state(controller, addresses):
    body = request(controller, "/configs")["body"]
    return {
        "mode": body["mode"],
        "ports": [addresses.index(body[key]) + 1 if body[key] else 0 for key in PORTS],
        "tcp": [listening(port) for port in addresses],
        "udp": [udp_bound(port) for port in addresses],
    }


def base_config(controller, mixed):
    return {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET, "rules": ["MATCH,DIRECT"],
    }


def exercise_port_changes(binary, running_process, socks_address):
    results = {}
    for method in ("patch", "force", "signal"):
        controller, http, socks, mixed, ready = available_ports(5)
        addresses = [http, socks, mixed]
        base = base_config(controller, mixed) | {"port": http, "socks-port": socks}
        if method == "signal":
            base["listeners"] = [{"name": "Ready", "type": "http", "listen": LOOPBACK, "port": ready}]
        with (
            running_process(binary, json.dumps(base), mixed) as (directory, process),
            stream_origin() as echo,
            socket.create_connection((LOOPBACK, mixed), timeout=TIMEOUT) as client,
            client.makefile("rb") as stream,
        ):
            wait_for_controller(controller)
            wait_for_stream(mixed, echo)
            assert " 200 " in http_handshake(client, stream, echo)[0]
            client.sendall(b"first")
            assert stream.read(5) == b"first"
            for label, ports, mode in (
                ("swap", [mixed, socks, http], "direct"),
                ("repeat", [mixed, socks, http], "rule"),
                ("mixed-to-socks", [0, http, 0], "direct"),
                ("socks-retry", [0, http, 0], "rule"),
                ("socks-to-mixed", [0, 0, http], "direct"),
                ("shared", [socks, socks, socks], "rule"),
                ("disable", [0, 0, 0], "direct"),
                ("restore", [http, socks, mixed], "rule"),
            ):
                name = f"{method}-{label}"
                change = dict(zip(PORTS, ports)) | {"mode": mode}
                if method == "signal":
                    (directory / "config.yaml").write_text(json.dumps(base | change), encoding="utf-8")
                    process.send_signal(signal.SIGHUP)
                    wait_for(lambda: mode_at(controller), mode, process=process)
                    # The new mode is visible before default listeners finish rebinding.
                    wait_for_stream(ready, echo)
                elif method == "force":
                    results[name + "-status"] = request(
                        controller, "/configs?force=true", "PUT", value={"payload": json.dumps(base | change)},
                    )["status"]
                else:
                    results[name + "-status"] = request(controller, "/configs", "PATCH", value=change)["status"]
                results[name] = port_state(controller, addresses)
            client.sendall(b"last")
            results[method + "-established"] = stream.read(4) == b"last"
            results[method + "-restored-http"] = " 200 " in check_http(mixed, echo)
            with udp_socket(timeout=TIMEOUT) as sender, udp_socket(timeout=TIMEOUT) as origin:
                address = socks_address(LOOPBACK, origin.getsockname()[1])
                results[method + "-restored-udp"] = bool(round_trip(sender, mixed, origin, address, address))
    return results


def check_http(port, echo, host=LOOPBACK):
    try:
        with (
            socket.create_connection((host, port), timeout=TIMEOUT) as client,
            client.makefile("rb") as stream,
        ):
            return http_handshake(client, stream, echo)[0]
    except ConnectionError:
        return ""


def exercise_conflicts(binary, running_process):
    results = {}
    controller, mixed = available_ports(2)
    with running_process(binary, json.dumps(base_config(controller, mixed)), mixed), stream_origin() as echo:
        wait_for_controller(controller)
        wait_for_stream(mixed, echo)
        for field in PORTS:
            for kind, network in ((socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")):
                name = f"busy-{field}-{network}"
                # Keep the previous case's accepted TCP connections out of this conflict.
                busy, = available_ports(1)
                with socket.socket(type=kind) as owner:
                    owner.bind((LOOPBACK, busy))
                    if kind == socket.SOCK_STREAM:
                        owner.listen()
                    results[name + "-status"] = request(controller, "/configs", "PATCH", value={
                        field: busy, "mode": "direct",
                    })["status"]
                    results[name] = port_state(controller, [mixed, busy])
                results[name + "-released"] = port_state(controller, [mixed, busy])
                request(controller, "/configs", "PATCH", value={"mode": "rule"})
                results[name + "-implicit"] = port_state(controller, [mixed, busy])
                request(controller, "/configs", "PATCH", value={field: busy})
                results[name + "-explicit"] = port_state(controller, [mixed, busy])
                request(controller, "/configs", "PATCH", value={"port": 0, "socks-port": 0, "mixed-port": mixed})
        for label, value in (
            ("negative", -1), ("overflow", 65536), ("string", str(mixed)), ("float", 1.5), ("null", None),
        ):
            request(controller, "/configs", "PATCH", value={"mixed-port": mixed, "mode": "rule"})
            results[label + "-port"] = request(
                controller, "/configs", "PATCH", value={"mixed-port": value, "mode": "direct"},
            )["status"]
            results[label + "-state"] = port_state(controller, [mixed])
    return results


def exercise_lan_patch(binary, running_process):
    results = {}
    controller, mixed, replacement = available_ports(3)
    other = "127.0.0.2"
    base = base_config(controller, mixed) | {"authentication": ["operator:password"]}
    with running_process(binary, json.dumps(base), mixed), stream_origin() as echo:
        wait_for_controller(controller)
        wait_for_tunnel(LOOPBACK, mixed, basic("password"))
        for label, change in (
            ("before", {}), ("skip", {"skip-auth-prefixes": ["127.0.0.1/32"]}),
            ("deny", {"lan-disallowed-ips": ["127.0.0.0/8"]}),
            ("clear-deny", {"lan-disallowed-ips": []}), ("empty-allow", {"lan-allowed-ips": []}),
            ("allow", {"lan-allowed-ips": ["127.0.0.0/8"]}),
            ("invalid", {"skip-auth-prefixes": ["invalid"], "mixed-port": replacement}),
            ("null", {"lan-allowed-ips": None, "skip-auth-prefixes": None}),
            ("bind", {"bind-address": other}), ("enable", {"allow-lan": True}),
            ("disable", {"allow-lan": False}), ("require-auth", {"skip-auth-prefixes": []}),
        ):
            status = request(controller, "/configs", "PATCH", value=change)["status"]
            body = request(controller, "/configs")["body"]
            results["lan-" + label] = {
                "status": status, "same-port": body["mixed-port"] == mixed,
                "http": [check_http(mixed, echo, host).split()[1:2] for host in (LOOPBACK, other)],
                **{key: body[key] for key in (
                    "allow-lan", "bind-address", "lan-allowed-ips", "lan-disallowed-ips", "skip-auth-prefixes",
                )},
            }
    return results


def exercise_startup_and_reload(binary, running_process):
    results = {}
    for kind, network in ((socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")):
        controller, http, mixed, new_port = available_ports(4)
        base = base_config(controller, mixed) | {"port": http}
        with socket.socket(type=kind) as owner, stream_origin() as echo:
            owner.bind((LOOPBACK, mixed))
            if kind == socket.SOCK_STREAM:
                owner.listen()
            with running_process(binary, json.dumps(base), http):
                wait_for_controller(controller)
                wait_for_stream(http, echo)
                results[f"startup-{network}"] = port_state(controller, [http, mixed])
                owner.close()
                request(controller, "/configs", "PATCH", value={"mode": "direct"})
                results[f"startup-{network}-released"] = port_state(controller, [http, mixed])
                request(controller, "/configs", "PATCH", value={
                    "mixed-port": new_port, "lan-disallowed-ips": ["127.0.0.2/32"],
                })
                for force in ("false", "true"):
                    name = f"startup-{network}-force-{force}"
                    results[name + "-status"] = request(
                        controller, "/configs?force=" + force, "PUT", value={"payload": json.dumps(base)},
                    )["status"]
                    results[name] = port_state(controller, [http, mixed, new_port])
                    results[name + "-lan"] = request(controller, "/configs")["body"]["lan-disallowed-ips"]
    return results


def exercise_inbound_patch(binary, running_process, socks_address):
    results = exercise_port_changes(binary, running_process, socks_address)
    results.update(exercise_conflicts(binary, running_process))
    results.update(exercise_lan_patch(binary, running_process))
    results.update(exercise_startup_and_reload(binary, running_process))
    return {"inbound-patch-" + key: value for key, value in results.items()}
