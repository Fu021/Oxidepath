import json
import re
import socket
import time

from connection_cases import DOWN, UP, wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from group_cases import select, selector
from http_inbound_cases import forward_origin
from inbound_cases import http_handshake
from logical_rule_cases import forward_status, wait_for_route
from reload_cases import available_ports, wait_for_controller
from udp_cases import PAYLOAD, dropped, round_trip, udp_socket, wait_for_udp


ROUTE_LOG = re.compile(
    r'level=(debug|warning) msg="((?:[^"\\]|\\.)*(?:match Pass rule|match Rematch rule|\[Rule\] rematch|'
    r'UDP is not supported|\[Rule\] use )(?:[^"\\]|\\.)*)"'
)


def route_log(directory):
    """选路过程中的规则表选择、PASS、重匹配与 UDP 跳过日志。连接次数随等待重试变化，按集合比较。"""
    text = (directory / "proxy.log").read_text(encoding="utf-8", errors="replace")
    return sorted({f"{level} {json.loads(chr(34) + message + chr(34))}" for level, message in ROUTE_LOG.findall(text)})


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
        "no-udp": {"type": "mixed"},
    }
    controller, *listener_ports = available_ports(len(listeners) + 1)
    ports = dict(zip(listeners, listener_ports, strict=True))
    config = {
        "log-level": "debug",
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "listeners": [
            {"name": name, "listen": LOOPBACK, "port": ports[name]} | listener
            for name, listener in listeners.items()
        ],
        "proxy-groups": [
            selector("outer-choice", ["inner-choice"]),
            selector("inner-choice", ["PASS-RULE", "PASS"]),
            selector("NoUDP", ["DIRECT"]) | {"disable-udp": True},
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
            "IN-NAME,no-udp,NoUDP",
            "IN-NAME,no-udp,DIRECT",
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
    with forward_origin() as origin, running_service(binary, json.dumps(config), ports["root-pass"]) as directory:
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
            for name in ("root-pass", "sub-pass-rule", "no-udp"):
                with udp_socket() as client:
                    wait_for_udp(client, ports[name], upstream, address)
                    results[f"pass-policy-udp-{name}"] = True
            with udp_socket() as client:
                results["pass-policy-udp-root-pass-rule"] = dropped(
                    client, ports["root-pass-rule"], upstream, b"\0\0\0" + address + PAYLOAD,
                )
        results["pass-policy-log"] = route_log(directory)
    return results


def exercise_rematch(binary, running_service, check_config, socks_address):
    results = {}
    for label, options in (
        ("missing-target", {}),
        ("empty-name", {"target-rematch-name": ""}),
        ("unknown-sub-rule", {"target-sub-rule": "no-such-table"}),
    ):
        config = {"proxies": [{"name": "Again", "type": "rematch"} | options]}
        results[f"rematch-config-{label}"] = check_config(binary, json.dumps(config))
    names = ("ready", "rename", "subtable", "cascade", "group", "group-no-udp", "cycle", "forced")
    controller, *listener_ports = available_ports(len(names) + 1, udp=True)
    ports = dict(zip(names, listener_ports, strict=True))
    config = {
        "log-level": "debug",
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "listeners": [
            {"name": name, "type": "mixed", "listen": LOOPBACK, "port": port}
            | ({"proxy": "Rename"} if name == "forced" else {})
            for name, port in ports.items()
        ],
        "proxies": [
            {"name": "Rename", "type": "rematch", "target-rematch-name": "Marked"},
            {"name": "Subtable", "type": "rematch", "target-sub-rule": "inner"},
            {"name": "Cascade", "type": "rematch", "target-rematch-name": "Stage",
             "target-sub-rule": "next"},
            {"name": "Cycle", "type": "rematch", "target-rematch-name": "Cycle"},
        ],
        "proxy-groups": [
            selector("Select", ["Rename"]),
            selector("SelectNoUDP", ["Rename"]) | {"disable-udp": True},
        ],
        "rules": [
            "IN-NAME,ready,DIRECT",
            "REMATCH-NAME,marked,REJECT",
            "REMATCH-NAME,other / Marked,DIRECT",
            "IN-NAME,rename,Rename",
            "IN-NAME,subtable,Subtable",
            "IN-NAME,cascade,Cascade",
            "IN-NAME,group,Select",
            "IN-NAME,group-no-udp,SelectNoUDP",
            "IN-NAME,cycle,Cycle",
            "MATCH,REJECT",
        ],
        "sub-rules": {
            "inner": ["MATCH,DIRECT"],
            "next": ["REMATCH-NAME,Stage,Rename", "REMATCH-NAME,Marked,DIRECT", "MATCH,REJECT"],
        },
    }

    def connection(source):
        def is_source(entry):
            return int(entry["metadata"]["sourcePort"]) == source

        state = wait_snapshot(controller, lambda state: any(
            is_source(entry) for entry in state["connections"] or []
        ))
        item = next(entry for entry in state["connections"] if is_source(entry))
        return {
            "rule": item["rule"],
            "rematch-name": item["metadata"]["rematchName"],
            "sub-rule": item["metadata"]["specialRules"],
            "chain": item["chains"],
        }

    with (
        forward_origin() as ready,
        socket.create_server((LOOPBACK, 0)) as origin,
        udp_socket() as datagrams,
        running_service(binary, json.dumps(config), ports["ready"]) as directory,
    ):
        wait_for_controller(controller)
        wait_for_route(ports["ready"], ready.server_port)
        origin.settimeout(TIMEOUT)
        target = origin.getsockname()[1]
        for label in ("rename", "subtable", "cascade", "group"):
            with socket.create_connection((LOOPBACK, ports[label]), TIMEOUT) as client:
                with client.makefile("rb") as stream:
                    assert " 200 " in http_handshake(client, stream, target)[0]
                    client.sendall(UP)
                    with origin.accept()[0] as server:
                        server.settimeout(TIMEOUT)
                        assert server.recv(len(UP), socket.MSG_WAITALL) == UP
                        server.sendall(DOWN)
                        assert stream.read(len(DOWN)) == DOWN
                        results[f"rematch-tcp-{label}"] = connection(client.getsockname()[1])
        address = socks_address(*datagrams.getsockname())
        for label in ("group", "group-no-udp"):
            with udp_socket() as client:
                round_trip(client, ports[label], datagrams, address, address)
                results[f"rematch-udp-{label}"] = connection(client.getsockname()[1])
        for label in ("cycle", "forced"):
            with socket.create_connection((LOOPBACK, ports[label]), TIMEOUT) as client:
                with client.makefile("rb") as stream:
                    assert " 200 " in http_handshake(client, stream, target)[0]
                    try:
                        client.sendall(UP)
                        results[f"rematch-tcp-{label}"] = stream.read(1) == b""
                    except (ConnectionResetError, BrokenPipeError):
                        results[f"rematch-tcp-{label}"] = True
            with udp_socket() as client:
                results[f"rematch-udp-{label}"] = dropped(
                    client, ports[label], datagrams, b"\0\0\0" + address + PAYLOAD,
                )
        catalog = request(controller, "/proxies/Rename")["body"]
        results["rematch-controller"] = [catalog["type"], catalog["udp"]]
        results["rematch-log"] = route_log(directory)
    return results


RESOLVE_LOG = re.compile(r'level=debug msg="(\[DNS\] (?:resolve \S+ error: (?:[^"\\]|\\.)*|\S+ --> [^ "]+))"')


def exercise_rule_resolve(binary, running_service):
    """IP 类规则按需解析域名目标时的调试日志：上游返回 IPv4 的名称、查不到的名称，hosts 中的名称与 IP 目标不解析。"""
    from dns_cases import dns_upstream, upstream_response
    from shadowsocks_cases import stream_origin, stream_probe

    results = {}
    answers = {("resolve.test.", 1): (LOOPBACK, 60), ("resolve.test.", 28): ("::1", 60)}

    def respond(packet, queries, protocol):
        return upstream_response(packet, queries, protocol, answers)

    with dns_upstream(respond) as upstream, stream_origin() as origin:
        # 先启动上游与源站再选端口，避免选出的端口被它们随后绑定。
        mixed, = available_ports(1)
        config = {
            "mixed-port": mixed, "log-level": "debug", "ipv6": True,
            "hosts": {"hosted.test": LOOPBACK},
            "dns": {"enable": True, "nameserver": [f"{LOOPBACK}:{upstream.server_address[1]}"]},
            "rules": ["IP-CIDR,192.0.2.0/24,REJECT", "IP-CIDR6,2001:db8::/32,REJECT", "MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), mixed) as directory:
            # 固定版先开放监听端口，再应用 DNS 与日志级别。
            time.sleep(1)
            results["rule-resolve-forward"] = stream_probe(mixed, "resolve.test", origin, b"resolve")
            for host in ("hosted.test", "rule-resolve-missing.invalid", LOOPBACK):
                try:
                    stream_probe(mixed, host, origin, b"resolve", timeout=6)
                except (ConnectionError, TimeoutError):
                    pass
            text = (directory / "proxy.log").read_text(encoding="utf-8", errors="replace")
            results["rule-resolve-log"] = sorted({json.loads(f'"{line}"') for line in RESOLVE_LOG.findall(text)})
    return results
