import json

from controller_cases import LOOPBACK, SECRET, request
from group_cases import select, selector
from http_inbound_cases import forward_origin
from logical_rule_cases import forward_status, wait_for_route
from reload_cases import available_ports, wait_for_controller
from udp_cases import PAYLOAD, dropped, udp_socket, wait_for_udp


def exercise_pass_policies(binary, running_service, socks_address):
    listeners = {
        "root-pass": {"type": "mixed"},
        "root-pass-rule": {"type": "mixed"},
        "sub-pass": {"type": "http"},
        "sub-pass-rule": {"type": "mixed"},
        "nested-group": {"type": "http"},
        "root-group": {"type": "http"},
        "direct-subtable": {"type": "http", "rule": "pass-rule"},
        "forced-pass": {"type": "http", "proxy": "PASS"},
    }
    controller, *listener_ports = available_ports(len(listeners) + 1)
    ports = dict(zip(listeners, listener_ports, strict=True))
    config = {
        "log-level": "silent",
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "listeners": [
            {"name": name, "listen": LOOPBACK, "port": ports[name]} | listener
            for name, listener in listeners.items()
        ],
        "proxy-groups": [
            selector("outer-choice", ["inner-choice"]),
            selector("inner-choice", ["PASS-RULE", "PASS"]),
        ],
        "rules": [
            "IN-NAME,root-pass,PASS",
            "IN-NAME,root-pass,DIRECT",
            "IN-NAME,root-pass-rule,PASS-RULE",
            "IN-NAME,root-pass-rule,DIRECT",
            "SUB-RULE,(IN-NAME,sub-pass),pass",
            "SUB-RULE,(IN-NAME,sub-pass-rule),pass-rule",
            "SUB-RULE,(IN-NAME,nested-group),outer",
            "IN-NAME,root-group,outer-choice",
            "IN-NAME,root-group,DIRECT",
            "MATCH,REJECT",
        ],
        "sub-rules": {
            "pass": ["MATCH,PASS", "MATCH,DIRECT"],
            "pass-rule": ["MATCH,PASS-RULE", "MATCH,DIRECT"],
            "outer": ["SUB-RULE,(IN-NAME,nested-group),inner", "MATCH,DIRECT"],
            "inner": ["MATCH,outer-choice"],
        },
    }
    results = {}
    with forward_origin() as origin, running_service(binary, json.dumps(config), ports["root-pass"]):
        wait_for_controller(controller)
        wait_for_route(ports["root-pass"], origin.server_port)
        for name, port in ports.items():
            results[f"pass-policy-http-{name}"] = forward_status(port, origin.server_port)
        results["pass-policy-select"] = select(controller, "inner-choice", "PASS")
        for name in ("nested-group", "root-group"):
            results[f"pass-policy-http-{name}-after-select"] = forward_status(
                ports[name], origin.server_port,
            )
        catalog = request(controller, "/proxies")["body"]["proxies"]
        for name in ("PASS", "PASS-RULE"):
            detail = request(controller, f"/proxies/{name}")
            listed = catalog[name]
            results[f"pass-policy-controller-{name.lower()}"] = {
                "status": detail["status"],
                "type": listed["type"],
                "udp": listed["udp"],
                "consistent-id": bool(listed["id"]) and listed["id"] == detail["body"]["id"],
                "in-default-global": name in catalog["GLOBAL"]["all"],
            }
        with udp_socket() as upstream:
            address = socks_address(*upstream.getsockname())
            for name in ("root-pass", "sub-pass-rule"):
                with udp_socket() as client:
                    wait_for_udp(client, ports[name], upstream, address)
                    results[f"pass-policy-udp-{name}"] = True
            with udp_socket() as client:
                results["pass-policy-udp-root-pass-rule"] = dropped(
                    client, ports["root-pass-rule"], upstream, b"\0\0\0" + address + PAYLOAD,
                )
    return results
