import json
import os
import socket

from connection_cases import DOWN, UP, wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, update, wait_for_controller
from udp_cases import udp_socket

EXECUTABLE = os.readlink("/proc/self/exe")
NAME = os.path.basename(EXECUTABLE)
UID = os.getuid()
CLIENT_SOURCE = "127.0.0.97"


def normalize(value):
    return {EXECUTABLE: "<path>", NAME: "<name>", str(UID): "<uid>"}.get(value, value)


def normalize_payload(payload, sent):
    if payload and payload in sent:
        return "<sent>"
    return payload.replace(EXECUTABLE, "<path>").replace(NAME, "<name>")


def exercise_process_rules(
    binary, running_service, check_config, socks_address, echo_origin, wait_for_forwarding,
):
    """Routes connections from this test process by its executable and user.

    Payloads and observed metadata are rewritten to placeholders so that the
    golden results do not depend on the host's interpreter path or user ID.
    """
    results = {}
    directory = os.path.dirname(EXECUTABLE)
    mixed, controller, labelled = available_ports(3)
    rule_sets = {
        "name": [f"PROCESS-NAME,{NAME}"],
        "name-case": [f"PROCESS-NAME,{NAME.upper()}"],
        "name-other": ["PROCESS-NAME,oxidepath-missing"],
        "name-path": [f"PROCESS-NAME,{EXECUTABLE}"],
        "name-wildcard": [f"PROCESS-NAME-WILDCARD,{NAME[:3].upper()}*"],
        "name-wildcard-single": [f"PROCESS-NAME-WILDCARD,{NAME[:-1]}?"],
        "name-wildcard-other": ["PROCESS-NAME-WILDCARD,*oxidepath*"],
        "name-regex": [f"PROCESS-NAME-REGEX,^{NAME[:3].upper()}"],
        "name-regex-other": ["PROCESS-NAME-REGEX,^oxidepath$"],
        "path": [f"PROCESS-PATH,{EXECUTABLE}"],
        "path-case": [f"PROCESS-PATH,{EXECUTABLE.upper()}"],
        "path-name": [f"PROCESS-PATH,{NAME}"],
        "path-wildcard": [f"PROCESS-PATH-WILDCARD,{directory}/*"],
        "path-regex": [f"PROCESS-PATH-REGEX,{NAME}$"],
        "uid": [f"UID,{UID}"],
        "uid-range": [f"UID,{UID - 1}-{UID + 1}"],
        "uid-list": [f"UID,1/{UID}"],
        "uid-other": [f"UID,{UID + 1}"],
        "logical": [f"AND,((PROCESS-NAME,{NAME}),(NETWORK,tcp))"],
        "logical-not": [f"NOT,((PROCESS-NAME,{NAME}))"],
        "provider": ["RULE-SET,local-process"],
        "after-match": ["MATCH", f"PROCESS-NAME,{NAME}"],
    }

    def config(rules, extra=""):
        return (
            f"mixed-port: {mixed}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nlog-level: silent\n{extra}"
            "rule-providers: {local-process: {type: inline, behavior: classical, "
            f"payload: ['PROCESS-NAME,{NAME}']}}}}\n"
            f"listeners: [{{name: labelled, type: mixed, listen: {LOOPBACK}, port: {labelled}, proxy: DIRECT}}]\n"
            f"rules: {json.dumps(rules)}\n"
        )

    def rules_for(entries):
        return [f"{entry},DIRECT" for entry in entries] + ["MATCH,DIRECT"]

    for name, rule in (
        ("name-regex-invalid", "PROCESS-NAME-REGEX,(,DIRECT"),
        ("path-regex-invalid", "PROCESS-PATH-REGEX,[,DIRECT"),
        ("uid-invalid", "UID,user,DIRECT"),
        ("uid-reversed", f"UID,{UID + 1}-{UID},DIRECT"),
        ("uid-empty", "UID,,DIRECT"),
        ("name-empty", "PROCESS-NAME,,DIRECT"),
    ):
        results[f"process-config-{name}"] = check_config(binary, config([rule, "MATCH,DIRECT"]))
    for mode in ("always", "off", "strict", "ALWAYS", "sometimes"):
        results[f"process-config-mode-{mode}"] = check_config(
            binary, config(["MATCH,DIRECT"], f"find-process-mode: {mode}\n"),
        )

    with (
        socket.create_server((LOOPBACK, 0)) as origin, udp_socket() as udp_origin,
        echo_origin() as ready,
    ):
        origin.settimeout(TIMEOUT)
        target = origin.getsockname()[1]

        sent = []

        def connection(port=mixed):
            with socket.create_connection(
                (LOOPBACK, port), TIMEOUT, source_address=(CLIENT_SOURCE, 0),
            ) as client:
                with client.makefile("rb") as stream:
                    client.sendall(b"\x05\x01\x00")
                    assert stream.read(2) == b"\x05\x00"
                    client.sendall(b"\x05\x01\x00" + socks_address(LOOPBACK, target))
                    if stream.read(4) != b"\x05\x00\x00\x01":
                        return "rejected"
                    stream.read(6)
                    client.sendall(UP)
                    with origin.accept()[0] as peer:
                        peer.settimeout(TIMEOUT)
                        assert peer.recv(len(UP), socket.MSG_WAITALL) == UP
                        peer.sendall(DOWN)
                        assert stream.read(len(DOWN)) == DOWN
                        source = client.getsockname()[1]
                        state = wait_snapshot(controller, lambda snapshot: any(
                            int(entry["metadata"]["sourcePort"]) == source
                            for entry in snapshot["connections"] or []
                        ))
                        entry = next(entry for entry in state["connections"]
                                     if int(entry["metadata"]["sourcePort"]) == source)
                        return describe(entry)

        def describe(entry):
            metadata = entry["metadata"]
            return {
                "rule": entry["rule"], "payload": normalize_payload(entry["rulePayload"], sent),
                "chains": entry["chains"], "process": normalize(metadata["process"]),
                "path": normalize(metadata["processPath"]), "uid": normalize(str(metadata["uid"])),
            }

        def datagram():
            with socket.create_connection(
                (LOOPBACK, mixed), TIMEOUT, source_address=(CLIENT_SOURCE, 0),
            ) as control:
                with control.makefile("rb") as stream:
                    control.sendall(b"\x05\x01\x00")
                    assert stream.read(2) == b"\x05\x00"
                    control.sendall(b"\x05\x03\x00" + socks_address(LOOPBACK, 0))
                    reply = stream.read(10)
                    if reply[1] != 0:
                        return "rejected"
                    with udp_socket(CLIENT_SOURCE) as client:
                        header = b"\0\0\0" + socks_address(*udp_origin.getsockname())
                        client.sendto(header + b"process", (LOOPBACK, mixed))
                        try:
                            payload, _ = udp_origin.recvfrom(65535)
                        except TimeoutError:
                            return "dropped"
                        source = client.getsockname()[1]
                        state = wait_snapshot(controller, lambda snapshot: any(
                            int(entry["metadata"]["sourcePort"]) == source
                            for entry in snapshot["connections"] or []
                        ))
                        entry = next(entry for entry in state["connections"]
                                     if int(entry["metadata"]["sourcePort"]) == source)
                        return {"payload-forwarded": payload == b"process"} | describe(entry)

        with running_service(binary, config(["MATCH,DIRECT"]), mixed):
            wait_for_controller(controller)
            wait_for_forwarding(mixed, "socks5", LOOPBACK, ready.server_address[1])
            results["process-without-rules"] = connection()
            results["process-controller-mode-default"] = request(
                controller, "/configs",
            )["body"]["find-process-mode"]
            for label, mode in (
                ("always", "ALWAYS"),
                ("invalid", "sometimes"),
                ("off", "off"),
                ("null", None),
                ("strict", "strict"),
            ):
                outcome = request(controller, "/configs", "PATCH", value={"find-process-mode": mode})
                observed = request(controller, "/configs")["body"]["find-process-mode"]
                results[f"process-controller-mode-{label}"] = [outcome, observed, connection()]
            for name, entries in rule_sets.items():
                sent[:] = [entry.split(",", 1)[1] for entry in entries if "," in entry]
                outcome = update(controller, payload=config(rules_for(entries)))
                results[f"process-rule-{name}"] = [outcome, connection()]
            update(controller, payload=config(rules_for(rule_sets["name"])))
            sent[:] = [NAME]
            results["process-rule-udp"] = datagram()
            results["process-rule-special-proxy"] = connection(labelled)
            for mode, rules, extra in (
                ("always", ["MATCH,DIRECT"], ""),
                ("always-direct-mode", ["MATCH,REJECT"], "mode: direct\n"),
                ("always-special-proxy", ["MATCH,DIRECT"], ""),
                ("off", rules_for(rule_sets["name"]), ""),
                ("strict-direct-mode", rules_for(rule_sets["name"]), "mode: direct\n"),
            ):
                setting = "off" if mode == "off" else "strict" if mode.startswith("strict") else "always"
                outcome = update(
                    controller, payload=config(rules, f"find-process-mode: {setting}\n{extra}"),
                )
                port = labelled if mode.endswith("special-proxy") else mixed
                results[f"process-mode-{mode}"] = [outcome, connection(port)]
    return results
