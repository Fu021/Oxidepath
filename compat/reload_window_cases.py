"""Observe a live PUT, and a startup, while a loopback rule provider is waiting to respond."""

from concurrent.futures import ThreadPoolExecutor
import json
import socket
import subprocess
import threading

from controller_cases import LOOPBACK, TIMEOUT, request
from inbound_cases import connect_request, http_handshake
from inbound_patch_cases import base_config, port_state
from named_switch_cases import named, submit
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import INITIAL, rule_origin, set_response
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import dropped, round_trip, udp_socket


def handshake(port, echo, address=None):
    with (
        socket.create_connection((LOOPBACK, port), TIMEOUT) as client,
        client.makefile("rb") as stream,
    ):
        if address is None:
            reply = http_handshake(client, stream, echo)[0].split()[1]
        else:
            client.sendall(b"\x05\x01\x00")
            assert stream.read(2) == b"\x05\x00"
            reply = connect_request(client, stream, address)
        try:
            client.sendall(b"data")
            forwarded = stream.read(4) == b"data"
        except ConnectionError:
            forwarded = False
        return [reply, forwarded]


def exercise_overlap(binary, running_process, socks_address, force, overlap):
    controller, ready, socks, old, new, before, after, changed = available_ports(8)
    ports = [ready, socks, old, new, before, after, changed]
    base = base_config(controller, old) | {"port": ready, "socks-port": socks, "listeners": [named(before)]}
    results = {}
    with (
        rule_origin() as server, stream_origin() as echo,
        running_process(binary, json.dumps(base), ready),
        ThreadPoolExecutor(max_workers=2) as pool,
        udp_socket() as sender, udp_socket(timeout=0.2) as origin,
    ):
        wait_for_controller(controller)
        wait_for_stream(ready, echo)
        arrived, release = threading.Event(), threading.Event()
        server.blocked["/slow"] = arrived, release
        set_response(server, "/slow", INITIAL)
        url = f"http://{LOOPBACK}:{server.server_port}/slow"
        config = base | {
            "mode": "direct", "listeners": [named(after)], "mixed-port": new,
            "rule-providers": {"slow": {"type": "http", "behavior": "domain", "url": url}},
            "rules": ["RULE-SET,slow,REJECT", "MATCH,DIRECT"],
        }
        udp_address = socks_address(LOOPBACK, origin.getsockname()[1])
        round_trip(sender, socks, origin, udp_address, udp_address)
        tcp_address = socks_address(LOOPBACK, echo)

        def inspect(label):
            results[label + "-ports"] = port_state(controller, ports)
            results[label + "-rules"] = len(request(controller, "/rules")["body"]["rules"])
            results[label + "-http"] = handshake(ready, echo)
            results[label + "-socks"] = handshake(socks, echo, tcp_address)

        with (
            socket.create_connection((LOOPBACK, before), TIMEOUT) as client,
            client.makefile("rb") as stream,
        ):
            assert " 200 " in http_handshake(client, stream, echo)[0]
            client.sendall(b"hello")
            assert stream.read(5) == b"hello"
            applying = pool.submit(submit, controller, config, force)
            try:
                assert arrived.wait(timeout=TIMEOUT)
                inspect("loading")
                client.sendall(b"held")
                results["established-tcp"] = stream.read(4) == b"held"
                datagram = b"\0\0\0" + udp_address + b"during"
                results["established-udp-dropped"] = dropped(sender, socks, origin, datagram)
                with udp_socket() as fresh:
                    results["new-udp-dropped"] = dropped(fresh, socks, origin, datagram)
                if overlap == "patch":
                    patch = {"mixed-port": changed, "mode": "global"}
                    concurrent = pool.submit(request, controller, "/configs", "PATCH", value=patch)
                else:
                    concurrent = pool.submit(submit, controller, base | {"mixed-port": changed, "mode": "global"})
                try:
                    concurrent.result(timeout=0.5)
                    results["second-finished"] = True
                except TimeoutError:
                    results["second-finished"] = False
                inspect("overlap")
                results["first-pending"] = not applying.done()
            finally:
                release.set()
            results["first-status"] = applying.result()
            outcome = concurrent.result()
            results["second-status"] = outcome["status"] if isinstance(outcome, dict) else outcome
            inspect("final")
            results["resumed-udp"] = bool(round_trip(sender, socks, origin, udp_address, udp_address))
            results["resumed-mixed"] = stream_probe(changed, LOOPBACK, echo, b"changed")
            active = after if overlap == "patch" else before
            results["resumed-named"] = stream_probe(active, LOOPBACK, echo, b"active")
    return results


def exercise_startup_window(binary, running_process, socks_address):
    """启动时规则集尚未下载完，监听端口已经打开。"""
    controller, ready, socks, listener = available_ports(4)
    results = {}
    with (
        rule_origin() as server, stream_origin() as echo, ThreadPoolExecutor(max_workers=1) as pool,
        udp_socket() as sender, udp_socket(timeout=0.2) as origin,
    ):
        arrived, release = threading.Event(), threading.Event()
        server.blocked["/slow"] = arrived, release
        set_response(server, "/slow", INITIAL)
        url = f"http://{LOOPBACK}:{server.server_port}/slow"
        config = {
            "external-controller": f"{LOOPBACK}:{controller}", "port": ready, "socks-port": socks,
            "listeners": [named(listener)],
            "rule-providers": {"slow": {"type": "http", "behavior": "domain", "url": url}},
            "rules": ["RULE-SET,slow,REJECT", "MATCH,DIRECT"], "geo-update-interval": 36,
        }
        tcp_address = socks_address(LOOPBACK, echo)
        udp_address = socks_address(LOOPBACK, origin.getsockname()[1])
        with running_process(binary, json.dumps(config), ready):
            try:
                assert arrived.wait(timeout=TIMEOUT)
                results["ports"] = port_state(controller, [ready, socks, listener])
                results["rules"] = len(request(controller, "/rules")["body"]["rules"])
                results["geo-interval"] = request(controller, "/configs")["body"]["geo-update-interval"]
                results["http"] = handshake(ready, echo)
                results["socks"] = handshake(socks, echo, tcp_address)
                results["named"] = handshake(listener, echo)
                results["udp-dropped"] = dropped(sender, socks, origin, b"\0\0\0" + udp_address + b"early")
                reload = pool.submit(submit, controller, config, True)
                try:
                    reload.result(timeout=0.5)
                    results["reload-waits"] = False
                except TimeoutError:
                    results["reload-waits"] = True
            finally:
                release.set()
            results["reload-status"] = reload.result()
            wait_for_stream(ready, echo)
            wait_for_controller(controller)
            results["resumed-geo-interval"] = request(controller, "/configs")["body"]["geo-update-interval"]
            results["resumed-socks"] = handshake(socks, echo, tcp_address)
            results["resumed-named"] = handshake(listener, echo)
            results["resumed-udp"] = bool(round_trip(sender, socks, origin, udp_address, udp_address))
        arrived.clear()
        release.clear()
        set_response(server, "/slow", None)
        try:
            with running_process(binary, json.dumps(config), ready) as (_, process):
                assert arrived.wait(timeout=TIMEOUT)
                process.terminate()
                try:
                    process.wait(timeout=2)
                    results["terminates"] = True
                except subprocess.TimeoutExpired:
                    results["terminates"] = False
        finally:
            release.set()
    return {f"startup-window-{name}": value for name, value in results.items()}


def exercise_reload_window(binary, running_process, socks_address):
    results = {}
    for force in (True, False):
        for overlap in ("patch", "put"):
            prefix = f"reload-window-{'force' if force else 'put'}-{overlap}-"
            row = exercise_overlap(binary, running_process, socks_address, force, overlap)
            results.update({prefix + name: value for name, value in row.items()})
    results.update(exercise_startup_window(binary, running_process, socks_address))
    return results
