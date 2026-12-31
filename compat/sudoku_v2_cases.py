"""Sudoku v2。密钥仅供隔离回环试验，由固定版 generate 子命令生成。"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from http.client import HTTPConnection
import json

from controller_cases import LOOPBACK, SECRET, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from shadowsocks_early_cases import Greeting
from smux_cases import HalfCloseOrigin
from sudoku_cases import BLOCKED, TARGET, fallback_echo, listener, node, observe_metadata, tap, tls_tap
from sudoku_v2_fixtures import ALICE_CREDENTIAL, ALICE_KEY, SERVER_KEY, SERVER_PUBLIC
from udp_cases import round_trip, udp_socket

BOB_KEY = "ZGkiOkyrv3fKcfe7e5EoA3RQmxavhI7JjNq1UE3b_zA"
BOB_CREDENTIAL = "tqw66zmeesxM1luf1xfN0FHZHu4Owxc20fsVv0fbXO8C7S4RL7XRMQ"
BOB_ID = "b6ac3aeb399e7acc"
UNKNOWN_KEY = "OLmCPkxDpS7sj12iUVOeWGKJvLqYgZMhzrx3XPrm7jI"
USERS = [{"key": ALICE_CREDENTIAL, "alias": "alice"}, {"key": BOB_CREDENTIAL}]


def relay(port, **extra):
    return node("Relay", port, key=ALICE_KEY, **{"server-key": SERVER_PUBLIC}) | extra


def inbound(port, **extra):
    return listener("SudokuV2", port, key=SERVER_KEY, users=USERS) | extra


def exercise_sudoku_v2_config(binary, check_config):
    results = {}
    for label, options in (
        ("default", {}), ("tcp", {"udp-mode": "off"}), ("mixed", {"udp-mode": "on"}),
        ("quic", {"udp-mode": "force"}), ("bad-mode", {"udp-mode": "ON"}),
        ("bad-key", {"key": "bad"}), ("bad-server", {"server-key": "bad"}),
        ("key-with-padding", {"key": ALICE_KEY + "="}), ("credential", {"key": ALICE_CREDENTIAL}),
        ("conns-negative", {"conns": -1}), ("conns", {"conns": 3}),
        ("padding", {"padding-rate": 0.34}), ("padding-full", {"padding-rate": 1}),
        ("padding-low", {"padding-rate": -0.1}), ("padding-high", {"padding-rate": 1.1}),
        ("table-ascii", {"table-type": " ascii "}), ("table-entropy", {"table-type": "PREFER_ENTROPY"}),
        ("table-invalid", {"table-type": "none"}), ("v1-aead", {"aead-method": "bad"}),
        ("mask", {"httpmask": {}}), ("mask-mode", {"httpmask": {"mode": "stream"}}),
        ("mask-path", {"httpmask": {"path-root": "example"}}),
        ("mask-multiplex", {"httpmask": {"multiplex": "off"}}),
        ("mask-host", {"httpmask": {"host": "lab.test/abc"}}),
        ("mask-off", {"httpmask": {"disable": True, "mode": "auto"}}),
        ("mask-force", {"httpmask": {}, "udp-mode": "force"}),
        ("mask-force-tls", {"httpmask": {"tls": True}, "udp-mode": "force"}),
    ):
        config = {"proxies": [relay(443) | options]}
        results["sudoku-v2-config-" + label] = check_config(binary, json.dumps(config))
    for label, options in (
        ("default", {}), ("empty-key", {"key": ""}), ("bad-key", {"key": "bad"}),
        ("empty-users", {"users": [], "udp-mode": "on"}), ("missing-user-key", {"users": [{"alias": "x"}]}),
        ("invalid-credential", {"users": [{"key": "bad"}]}), ("duplicate-uid", {"users": USERS * 2}),
        ("bad-mode", {"udp-mode": "invalid"}), ("force", {"udp-mode": "force"}),
        ("mask", {"httpmask": {}}), ("mask-mode", {"httpmask": {"mode": "legacy"}}),
        ("mask-path", {"httpmask": {"disable": True, "path-root": "x"}}),
        ("force-mask", {"httpmask": {}, "udp-mode": "force"}),
        ("high-padding", {"padding-rate": 1.5}),
    ):
        config = {"listeners": [inbound(2443) | options]}
        results["sudoku-v2-in-config-" + label] = check_config(binary, json.dumps(config))
    return results


SCENARIOS = {
    "off": ({"udp-mode": "off"}, {"udp-mode": "off", "conns": 2}),
    "entropy": ({"udp-mode": "off", "padding-rate": 0.1},
                {"udp-mode": "off", "table-type": "prefer_entropy", "padding-rate": 0.15, "conns": 1}),
    "on": ({}, {}),
    "force": ({"udp-mode": "force"}, {"udp-mode": "force"}),
    "http": ({"httpmask": {}, "udp-mode": "off"}, {"httpmask": {"host": "edge.test"}}),
}


def exercise_sudoku_v2(binary, reference, running_service, socks_address, *, modes=None):
    results = {}
    for mode in modes or SCENARIOS:
        for role, client, server in (("out", binary, reference), ("in", reference, binary)):
            report = pair(client, server, running_service, socks_address, mode)
            results.update({f"sudoku-v2-{role}-{mode}-{key}": value for key, value in report.items()})
    return results


def pair(client, server, running_service, socks_address, mode):
    incoming, outgoing = SCENARIOS[mode]
    port, listen, ready_api, proxy, api = available_ports(5)
    service = {
        "mixed-port": listen, "external-controller": f"{LOOPBACK}:{ready_api}", "secret": SECRET,
        "hosts": {TARGET: LOOPBACK, BLOCKED: LOOPBACK, "unknown.invalid": LOOPBACK, "bob.invalid": LOOPBACK},
        "listeners": [inbound(port, **incoming)],
        "rules": [
            f"AND,((IN-TYPE,SUDOKU),(DOMAIN,{BLOCKED})),REJECT",
            f"AND,((DOMAIN,bob.invalid),(IN-USER,{BOB_ID})),DIRECT", "DOMAIN,bob.invalid,REJECT",
            "AND,((IN-TYPE,SUDOKU),(IN-NAME,SudokuV2),(IN-USER,alice)),DIRECT", "MATCH,REJECT",
        ],
    }
    report = {}
    with (
        running_service(server, json.dumps(service), listen),
        tap(port) if mode in ("off", "entropy") else nullcontext() as recorder,
        stream_origin() as ready, stream_origin() as origin, stream_origin("::1") as origin6,
        udp_socket(timeout=5) as echo, udp_socket("::1", timeout=5) as echo6,
    ):
        address = recorder.server_address[1] if recorder else port
        base = relay(address, **outgoing)
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
            "proxies": [base, base | {"name": "Bob", "key": BOB_KEY}, base | {"name": "Unknown", "key": UNKNOWN_KEY}],
            "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "DOMAIN,bob.invalid,Bob",
                      "DOMAIN,unknown.invalid,Unknown", "MATCH,Relay"],
        }
        with running_service(client, json.dumps(config), proxy):
            wait_for_controller(api)
            wait_for_controller(ready_api)
            wait_for_stream(proxy, ready)
            view = request(api, "/proxies/Relay")["body"]
            report["view"] = {k: view.get(k) for k in ("type", "udp", "uot", "xudp")}
            report["ipv4"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
            report["domain"] = stream_probe(proxy, TARGET, origin, b"first")
            report["ipv6"] = stream_probe(proxy, "::1", origin6, b"second")
            report["metadata"] = observe_metadata(proxy, ready_api, origin)
            with ThreadPoolExecutor(max_workers=4) as pool:
                report["concurrent"] = list(pool.map(
                    lambda i: stream_probe(proxy, LOOPBACK, origin, bytes([i]) * (65535 + i)), range(4)
                ))
            for label, target in (("udp", echo), ("udp6", echo6)):
                destination = socks_address(*target.getsockname()[:2])
                with udp_socket(timeout=5) as sender, udp_socket(timeout=5) as other:
                    def send(sock, data):
                        return round_trip(sock, proxy, target, destination, destination, payload=data)
                    first = send(sender, b"initial")
                    report[label] = {
                        "reuse": send(sender, b"repeat") == first,
                        "large": send(sender, bytes(8192)) == first,
                        "empty": send(sender, b"") == first,
                        "isolated": send(other, b"other") != first,
                    }
            if recorder:
                report["sessions"] = len(recorder.connections)
            report["route-reject"] = rejects(proxy, BLOCKED, origin)
            report["second-user"] = stream_probe(proxy, "bob.invalid", origin, b"second user")
            if mode == "off":
                report["unknown-user"] = rejects(proxy, "unknown.invalid", origin)
    return report


def exercise_sudoku_v2_edges(binary, reference, running_service):
    results = {}
    with (
        stream_origin() as ready, stream_origin() as origin, stream_origin(handler=Greeting) as greeting,
        stream_origin(handler=HalfCloseOrigin) as half,
    ):
        for mode in ("off", "force", "http"):
            incoming, outgoing = SCENARIOS[mode]
            for role, client, server in (("out", binary, reference), ("in", reference, binary)):
                port, listen, proxy = available_ports(3)
                service = {
                    "mixed-port": listen, "listeners": [inbound(port, **incoming)], "rules": ["MATCH,DIRECT"],
                }
                config = {
                    "mixed-port": proxy, "proxies": [relay(port, **outgoing)],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with running_service(server, json.dumps(service), listen), running_service(client, json.dumps(config), proxy):
                    wait_for_stream(listen, ready)
                    wait_for_stream(proxy, ready)
                    prefix = f"sudoku-v2-edges-{mode}-{role}-"
                    results[prefix + "greeting"] = stream_probe(proxy, LOOPBACK, greeting, b"hi", greeting=Greeting.greeting)
                    results[prefix + "half"] = stream_probe(proxy, LOOPBACK, half, b"close", half_close=True)
        port, listen, proxy, other = available_ports(4)
        service = {
            "mixed-port": listen, "listeners": [
                inbound(port, httpmask={}, **{"udp-mode": "off"}),
                inbound(other, fallback=f"http://{LOOPBACK}:{origin}", **{"udp-mode": "off"}) | {"name": "fallback"},
            ],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(service), listen):
            wait_for_stream(listen, ready)
            results["sudoku-v2-edges-fallback"] = fallback_echo(other, b"\xff\0fallback\r\n")
            for method in ("POST", "GET"):
                connection = HTTPConnection(LOOPBACK, port, timeout=4)
                try:
                    connection.request(method, "/unrelated", body=b"data")
                    response = connection.getresponse()
                    results["sudoku-v2-edges-http-" + method.lower()] = [
                        response.status, response.getheader("Content-Type"), response.read().decode(),
                    ]
                finally:
                    connection.close()
        with running_service(reference, json.dumps(service), listen), tls_tap(port) as (front, names, environment):
            wait_for_stream(listen, ready)
            mask = {"host": "edge.test", "tls": True}
            config = {
                "mixed-port": proxy, "proxies": [relay(front.server_address[1], httpmask=mask)],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            with running_service(binary, json.dumps(config), proxy, environment=environment):
                wait_for_stream(proxy, ready)
                results["sudoku-v2-edges-https"] = stream_probe(proxy, LOOPBACK, origin, b"via tls")
                results["sudoku-v2-edges-https-sni"] = sorted(set(names))
    return results


def exercise_sudoku_v2_front(binary, reference, fixture, running_service):
    """TLS 终止在独立反向代理，后端仍使用普通 HTTP。"""
    import tempfile
    from pathlib import Path
    from tls_fixtures import certificate_authority, issue_certificate
    from vless_xhttp_h3_cases import forwarder

    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, "edge", "subjectAltName=DNS:edge.test\nextendedKeyUsage=serverAuth\n")
        for role, client, server in (("out", binary, reference), ("in", reference, binary)):
            port, listen, proxy = available_ports(3)
            service = {
                "mixed-port": listen, "listeners": [inbound(port, httpmask={}, **{"udp-mode": "off"})],
                "rules": ["MATCH,DIRECT"],
            }
            with running_service(server, json.dumps(service), listen):
                wait_for_stream(listen, ready)
                for label, mode, options in (("h2", "on", ["http2"]), ("h3", "force", [])):
                    with forwarder(fixture, port, cert, key, *options) as front:
                        node = relay(front, **{"udp-mode": mode, "conns": 1, "httpmask": {"host": "edge.test", "tls": True}})
                        config = {
                            "mixed-port": proxy, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                        }
                        with running_service(client, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(ca[0])}):
                            wait_for_stream(proxy, ready)
                            prefix = f"sudoku-v2-front-{label}-{role}-"
                            results[prefix + "relay"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
                            with ThreadPoolExecutor(max_workers=3) as pool:
                                results[prefix + "reuse"] = list(pool.map(
                                    lambda i: stream_probe(proxy, LOOPBACK, origin, bytes([i]) * (131072 + i)), range(3),
                                ))
    return results


def exercise_sudoku_v2_fallback(binary, running_service):
    """同时验证回退后端的路径合并、请求正文、Host 改写和路由。"""
    from hysteria2_masquerade_cases import origin_server

    results = {}
    with origin_server() as origin, stream_origin() as ready:
        for label, prefix, policy in (("http", "/site/?base=1", "DIRECT"), ("blocked", "", "REJECT")):
            port, proxy = available_ports(2)
            listener = inbound(
                port, httpmask={}, fallback=f"http://{LOOPBACK}:{origin}{prefix}", **{"udp-mode": "off"},
            )
            settings = {
                "mixed-port": proxy, "listeners": [listener],
                "rules": [f"DST-PORT,{ready},DIRECT", f"MATCH,{policy}"],
            }
            with running_service(binary, json.dumps(settings), proxy):
                wait_for_stream(proxy, ready)
                for method in ("GET", "POST"):
                    connection = HTTPConnection(LOOPBACK, port, timeout=6)
                    try:
                        connection.request(
                            method, "/docs/p%2Fq?x=1&y=2", body=b"payload" if method == "POST" else None,
                            headers={"Host": "edge.test", "X-Fixture": "test"},
                        )
                        response = connection.getresponse()
                        body = response.read()
                        if response.getheader("Content-Type") == "application/json":
                            body = json.loads(body)
                            if body["host"] == f"{LOOPBACK}:{origin}":
                                body["host"] = "origin"
                        else:
                            body = body.decode()
                        results[f"sudoku-v2-fallback-{label}-{method.lower()}"] = [response.status, body]
                    finally:
                        connection.close()
    return results


def exercise_sudoku_v2_chain(binary, reference, running_service, socks_address):
    """从前置代理控制器核对 TCP 连接和 QUIC 数据报实际走过的链路。"""
    from connection_cases import snapshot

    results = {}
    with stream_origin() as ready, stream_origin() as origin, udp_socket(timeout=5) as echo:
        address = socks_address(*echo.getsockname()[:2])
        for mode, hop in (("off", "socks5"), ("on", "socks5"), ("force", "socks5"), ("http", "http")):
            port, listen, proxy, first, api = available_ports(5)
            incoming, outgoing = SCENARIOS[mode]
            prefix = f"sudoku-v2-dialer-{mode}-"
            service = {
                "mixed-port": listen, "listeners": [inbound(port, **incoming)], "rules": ["MATCH,DIRECT"],
            }
            config = {
                "mixed-port": proxy,
                "proxies": [
                    relay(port, **outgoing, **{"dialer-proxy": "First"}),
                    {"name": "First", "type": hop, "server": LOOPBACK, "port": first, "udp": hop == "socks5"},
                ],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
            }
            first_config = {
                "mixed-port": first, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                "rules": ["MATCH,DIRECT"],
            }
            with (
                running_service(reference, json.dumps(first_config), first),
                running_service(reference, json.dumps(service), listen),
                running_service(binary, json.dumps(config), proxy),
            ):
                wait_for_controller(api)
                for exposed in (first, listen, proxy):
                    wait_for_stream(exposed, ready)
                results[prefix + "tcp"] = stream_probe(proxy, LOOPBACK, origin, b"through first")
                with udp_socket(timeout=5) as sender:
                    seen = round_trip(sender, proxy, echo, address, address, payload=bytes(4096))
                    results[prefix + "udp"] = round_trip(sender, proxy, echo, address, address) == seen
                results[prefix + "hop"] = sorted({
                    item["metadata"]["network"] for item in snapshot(api)["connections"] or []
                    if item["metadata"]["destinationPort"] == str(port)
                })
    return results
