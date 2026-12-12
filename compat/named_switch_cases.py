"""Named listener replacement relative to other listeners and default ports."""

import json
import signal
import socket

from controller_cases import LOOPBACK, TIMEOUT, request
from inbound_cases import http_handshake
from inbound_patch_cases import base_config, listening, port_state
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from signal_reload_cases import mode_at, wait_for


def named(port, name="Local", kind="http"):
    listener = {"name": name, "type": kind, "listen": LOOPBACK, "port": port}
    if kind == "mixed":
        listener["udp"] = True
    return listener


def submit(controller, config, force=True):
    path = "/configs?force=true" if force else "/configs"
    return request(controller, path, "PUT", value={"payload": json.dumps(config)})["status"]


def exercise_switch(binary, running_process, method):
    controller, ready, first, second = available_ports(4)
    ports = [ready, first, second]
    base = base_config(controller, first) | {"port": ready, "listeners": [named(second)]}
    results = {}
    with (
        running_process(binary, json.dumps(base), ready) as (directory, process),
        stream_origin() as echo,
    ):
        wait_for_controller(controller)
        wait_for_stream(ready, echo)
        with (
            socket.create_connection((LOOPBACK, second), TIMEOUT) as client,
            client.makefile("rb") as stream,
        ):
            assert " 200 " in http_handshake(client, stream, echo)[0]
            client.sendall(b"start")
            assert stream.read(5) == b"start"
            for index, (label, mixed, listeners) in enumerate((
                ("swap", second, [named(first)]),
                ("repeat", second, [named(first)]),
                ("remove", first, []),
                ("restore", first, [named(second)]),
                ("rename", first, [named(second, "Other")]),
                ("renamed-retry", first, [named(second, "Other")]),
                ("change-type", first, [named(second, "Other", "mixed")]),
                ("change-back", first, [named(second, "Other")]),
                ("to-default", second, []),
                ("to-named", 0, [named(second)]),
                ("retry-named", 0, [named(second)]),
            )):
                mode = "direct" if index % 2 == 0 else "rule"
                config = base | {"mixed-port": mixed, "listeners": listeners, "mode": mode}
                key = f"named-switch-{method}-{label}"
                if method == "signal":
                    (directory / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
                    process.send_signal(signal.SIGHUP)
                    wait_for(lambda: mode_at(controller), mode, process=process)
                    wait_for_stream(ready, echo)
                else:
                    results[key + "-status"] = submit(controller, config, method == "force")
                results[key] = port_state(controller, ports)
                client.sendall(b"ping")
                assert stream.read(4) == b"ping"
            results[f"named-switch-{method}-forward"] = stream_probe(second, LOOPBACK, echo, b"end")
    return results


def exercise_conflict(binary, running_process, scenario, *, check_removal=False):
    controller, ready, original, busy, free, last = available_ports(6)
    ports = [ready, original, busy, free, last]
    base = base_config(controller, ready)
    initial = base | {"listeners": [named(original)]}
    udp = scenario == "udp"
    listener = named(busy, kind="mixed") if udp else named(busy)
    if scenario == "multi":
        listener = named(f"{free},{busy},{last}")
    change = base | {"listeners": [listener], "mode": "direct"}
    prefix = f"named-switch-{scenario}-"
    results = {}
    with (
        running_process(binary, json.dumps(initial), ready),
        stream_origin() as echo,
    ):
        wait_for_controller(controller)
        wait_for_stream(ready, echo)
        with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as blocker:
            blocker.bind((LOOPBACK, busy))
            results[prefix + "status"] = submit(controller, change)
            results[prefix + "busy"] = port_state(controller, ports)
        results[prefix + "released"] = port_state(controller, ports)
        if scenario == "revert":
            results[prefix + "revert-status"] = submit(controller, initial)
            results[prefix + "reverted"] = port_state(controller, ports)
            updated = initial | {"listeners": [named(original) | {"proxy": "DIRECT"}]}
            results[prefix + "new-route-status"] = submit(controller, updated)
            results[prefix + "new-route"] = port_state(controller, ports)
        results[prefix + "retry-status"] = submit(controller, change)
        results[prefix + "retry"] = port_state(controller, ports)
        if scenario in ("udp", "multi"):
            active = busy if udp else free
            results[prefix + "partial-forward"] = stream_probe(active, LOOPBACK, echo, b"partial")
            if check_removal:
                assert submit(controller, base) == 204
                if listening(active):
                    assert stream_probe(active, LOOPBACK, echo, b"removed")
                    results[prefix + "removed-forward"] = True
                else:
                    results[prefix + "removed-forward"] = False
        else:
            results[prefix + "remove-status"] = submit(controller, base)
            results[prefix + "removed"] = port_state(controller, ports)
    return results


def verify_partial_removal(candidate, reference, running_process):
    # A partially started proxy must stop accepting clients when removed.
    # Keep this intentional difference separate from the shared baseline.
    for scenario in ("multi", "udp"):
        key = f"named-switch-{scenario}-removed-forward"
        assert exercise_conflict(reference, running_process, scenario, check_removal=True)[key]
        assert not exercise_conflict(candidate, running_process, scenario, check_removal=True)[key]


def exercise_startup(binary, running_process):
    controller, ready, other = available_ports(3)
    results = {}
    with stream_origin() as busy, stream_origin() as echo:
        base = base_config(controller, ready) | {"listeners": [named(busy), named(other, "Other")]}
        with running_process(binary, json.dumps(base), ready):
            wait_for_controller(controller)
            wait_for_stream(ready, echo)
            results["named-switch-startup-other"] = stream_probe(other, LOOPBACK, echo, b"other")
            results["named-switch-startup-conflict"] = stream_probe(ready, LOOPBACK, busy, b"busy")
            invalid = base | {"listeners": [named(other), named(ready)]}
            results["named-switch-invalid-status"] = submit(controller, invalid)
            results["named-switch-invalid-forward"] = stream_probe(other, LOOPBACK, echo, b"kept")
    return results


def exercise_named_switch(binary, running_process):
    results = {}
    results.update(exercise_startup(binary, running_process))
    for method in ("force", "put", "signal"):
        results.update(exercise_switch(binary, running_process, method))
    for scenario in ("tcp", "revert", "multi", "udp"):
        results.update(exercise_conflict(binary, running_process, scenario))
    return results
