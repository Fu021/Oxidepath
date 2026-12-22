from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
import time

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from http_inbound_cases import forward, forward_origin
from reload_cases import available_ports, wait_for_controller
from udp_cases import udp_socket, wait_for_udp


def exercise_logical_rules(binary, running_service, check_config, socks_address):
    invalid_configs = {
        "unknown-target": {"rules": ["SUB-RULE,(IN-NAME,route),missing"]},
        "unknown-nested-target": {"sub-rules": {"outer": ["SUB-RULE,(IN-NAME,route),DIRECT"]}},
        "self-cycle": {"sub-rules": {"outer": ["SUB-RULE,(IN-NAME,route),outer"]}},
        "cycle": {
            "sub-rules": {
                "outer": ["SUB-RULE,(IN-NAME,route),inner"],
                "inner": ["SUB-RULE,(IN-NAME,route),outer"],
            },
        },
        "malformed": {
            "sub-rules": {"outer": ["MATCH,DIRECT"]},
            "rules": ["SUB-RULE,IN-NAME,outer"],
        },
        "invalid-not": {"rules": ["NOT,((IN-NAME,route),(IN-NAME,other)),DIRECT"]},
        "unknown-provider": {"rules": ["AND,((RULE-SET,missing),(IN-NAME,route)),DIRECT"]},
        "nested-match": {"rules": ["OR,((MATCH),(IN-NAME,route)),DIRECT"]},
    }
    results = {
        f"logical-rule-config-{name}": check_config(binary, json.dumps(config))
        for name, config in invalid_configs.items()
    }
    ports = dict(zip(("route", "other", "fallback", "logic", "controller"), available_ports(5), strict=True))
    with forward_origin() as wanted, forward_origin() as unwanted:
        wanted_port, unwanted_port = wanted.server_port, unwanted.server_port
        listeners = [
            {"name": name, "type": "http", "listen": LOOPBACK, "port": port}
            for name, port in ports.items() if name != "controller"
        ]
        expression = (
            f"((IN-NAME,logic),(OR,((DST-PORT,{unwanted_port}),(DST-PORT,{wanted_port}))),"
            f"(NOT,((DST-PORT,{unwanted_port}))))"
        )
        controller = ports["controller"]
        config = {
            "log-level": "silent",
            "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET,
            "listeners": listeners,
            "rules": [
                "SUB-RULE,(IN-NAME,route),outer",
                "SUB-RULE,(IN-NAME,fallback),empty",
                "IN-NAME,fallback,DIRECT",
                f"AND,{expression},DIRECT",
                "MATCH,REJECT",
            ],
            "sub-rules": {
                "outer": [f"SUB-RULE,(DST-PORT,{wanted_port}),inner"],
                "inner": ["MATCH,DIRECT"],
                "empty": [],
            },
        }
        with running_service(binary, json.dumps(config), ports["route"]):
            wait_for_controller(controller)
            wait_for_route(ports["route"], wanted_port)
            for name, listener, port in (
                ("nested-hit", "route", wanted_port),
                ("nested-no-match", "route", unwanted_port),
                ("condition-no-match", "other", wanted_port),
                ("empty-sub-rule-fallthrough", "fallback", wanted_port),
                ("operators-match", "logic", wanted_port),
                ("operators-reject", "logic", unwanted_port),
            ):
                results[f"logical-rule-{name}"] = forward_status(ports[listener], port)
            results["logical-rule-connection"] = observe_rule(controller, ports["route"], wanted)
            rules = request(controller, "/rules")["body"]["rules"]
            results["logical-rule-controller"] = [
                [
                    rule["type"],
                    rule["payload"].replace(f",{wanted_port}", ",WANTED").replace(f",{unwanted_port}", ",UNWANTED"),
                    rule["proxy"],
                ]
                for rule in rules if rule["type"] in ("SubRules", "AND")
            ]

    proxy, = available_ports(1)
    config = {
        "log-level": "silent",
        "mixed-port": proxy,
        "proxies": [{"name": "tcp-only", "type": "http", "server": LOOPBACK, "port": 9}],
        "rules": ["SUB-RULE,(IN-NAME,DEFAULT-SOCKS),branch", "MATCH,DIRECT"],
        "sub-rules": {"branch": ["MATCH,tcp-only", "MATCH,REJECT"]},
    }
    with running_service(binary, json.dumps(config), proxy), udp_socket() as client, udp_socket() as origin:
        wait_for_udp(client, proxy, origin, socks_address(*origin.getsockname()))
        results["logical-rule-udp-outside-fallback"] = True
    return results


def forward_status(proxy, port):
    with closing(HTTPConnection(LOOPBACK, proxy, timeout=TIMEOUT)) as client:
        return forward(client, "GET", f"http://{LOOPBACK}:{port}/get")["status"]


def observe_rule(controller, proxy, origin):
    with closing(HTTPConnection(LOOPBACK, proxy, timeout=TIMEOUT)) as client, ThreadPoolExecutor(1) as threads:
        client.connect()
        source_port = str(client.sock.getsockname()[1])

        def find_entry(state):
            return next((entry for entry in state["connections"] or []
                         if entry["metadata"]["sourcePort"] == source_port), None)

        response = threads.submit(forward, client, "GET", f"http://{LOOPBACK}:{origin.server_port}/observe")
        try:
            assert origin.received.wait(TIMEOUT), "Origin did not receive the observed request"
            entry = find_entry(wait_snapshot(controller, find_entry))
        finally:
            origin.release.set()
        assert response.result(timeout=TIMEOUT)["status"] == 200
        return [entry["rule"], entry["rulePayload"], entry["chains"]]


def wait_for_route(proxy, port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if forward_status(proxy, port) == 200:
                return
        except (ConnectionResetError, BrokenPipeError):
            pass
        time.sleep(0.02)
    raise RuntimeError("Nested SUB-RULE did not forward")


def exercise_classical_logical_rules(binary, running_service):
    """classical 规则集里的 AND、OR、NOT 与含逗号的正则，按 Host 选路并核对规则数。"""
    hosts = ("a.test", "b.test", "c.test", "d.test", "dd.test", "e.test")
    payload = [
        "AND,((DOMAIN,a.test),(NETWORK,TCP))",
        "OR,((DOMAIN,b.test),(DOMAIN,never.test))",
        "AND,((NOT,((DOMAIN,a.test))),(DOMAIN-KEYWORD,c))",
        "DOMAIN-REGEX,^d{1,2}\\.test$",
        "AND,((DOMAIN,e.test),(NETWORK,UDP))",
    ]
    proxy, controller = available_ports(2)
    config = {
        "mixed-port": proxy, "log-level": "silent",
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "hosts": {host: LOOPBACK for host in hosts},
        "rule-providers": {"logic": {"type": "inline", "behavior": "classical", "payload": payload}},
        "rules": ["RULE-SET,logic,REJECT", "MATCH,DIRECT"],
    }
    with forward_origin() as origin, running_service(binary, json.dumps(config), proxy):
        wait_for_controller(controller)
        routes = {}
        for host in hosts:
            with closing(HTTPConnection(LOOPBACK, proxy, timeout=TIMEOUT)) as client:
                try:
                    status = forward(client, "GET", f"http://{host}:{origin.server_port}/get")["status"]
                except (ConnectionError, OSError):
                    status = "closed"
            routes[host] = "DIRECT" if status == 200 else "REJECT"
        count = request(controller, "/providers/rules")["body"]["providers"]["logic"]["ruleCount"]
    return {"classical-logical-rules": {"routes": routes, "count": count}}
