from contextlib import contextmanager
import http.client
import json
import socket
import time


LOOPBACK = "127.0.0.1"
SECRET = "oxidepath-compat-controller"
AUTH = {"Authorization": f"Bearer {SECRET}"}
TIMEOUT = 5


def request(port, path, method="GET", headers=None, value=None, *, cors=False):
    headers = dict(AUTH if headers is None else headers)
    body = None
    if value is not None:
        body = value if isinstance(value, bytes) else json.dumps(value).encode()
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        content = response.read()
        outcome = {"status": response.status}
        if content and response.getheader("Content-Type", "").startswith("application/json"):
            outcome["body"] = json.loads(content)
        if cors:
            outcome["cors"] = {
                name.lower().removeprefix("access-control-"): value
                for name, value in response.getheaders() if name.lower().startswith("access-control-")
            }
            outcome["vary"] = [value for name, value in response.getheaders() if name.lower() == "vary"]
            outcome.pop("body", None)
        return outcome
    finally:
        connection.close()


@contextmanager
def controller_proxy(binary, rules, running_proxy, secret=SECRET, *, options=""):
    with socket.socket() as controller_reservation, socket.socket() as proxy_reservation:
        controller_reservation.bind((LOOPBACK, 0))
        proxy_reservation.bind((LOOPBACK, 0))
        port = controller_reservation.getsockname()[1]
        proxy_port = proxy_reservation.getsockname()[1]
    extra = f"external-controller: '{LOOPBACK}:{port}'\nsecret: {json.dumps(secret)}\n"
    with running_proxy(binary, rules, "mixed-port", extra + options, port=proxy_port) as proxy:
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                response = request(port, "/version")
                assert response["status"] == 200, response
                break
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)
        yield proxy, port


def config_fields(port, proxy_port):
    response = request(port, "/configs")
    assert response["status"] == 200
    config = response["body"]
    return {
        name: config[name]
        for name in ("port", "socks-port", "allow-lan", "mode", "log-level", "ipv6", "bind-address")
    } | {"mixed-port-matches-listener": config["mixed-port"] == proxy_port}


def exercise_controller_dns(binary, running_proxy):
    from controller_dns_cases import exercise_controller_dns_records
    from dns_cases import dns_upstream

    results = exercise_controller_dns_records(binary, running_proxy)
    with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy) as (_, controller):
        results["controller-dns-disabled"] = request(controller, "/dns/query?name=forward.test")
    with dns_upstream() as upstream:
        options = (
            f"ipv6: true\nhosts: {{forward.test: '203.0.113.77'}}\n"
            f"dns: {{enable: true, ipv6: true, enhanced-mode: fake-ip, nameserver: ['{LOOPBACK}:{upstream.server_address[1]}']}}\n"
        )
        with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy, options=options) as (_, controller):
            for label, query in (
                ("default", "name=forward.test"),
                ("aaaa", "name=forward.test.&type=AAAA"),
                ("cname", "name=forward.test&type=CNAME"),
                ("nxdomain", "name=nonexistent.test&type=A"),
                ("lowercase-type", "name=forward.test&type=aaaa"),
                ("unknown-type", "name=forward.test&type=BOGUS"),
                ("empty-type", "name=canonical.test&type="),
            ):
                results[f"controller-dns-{label}"] = request(controller, f"/dns/query?{query}")
            results["controller-dns-unauthorized"] = request(
                controller, "/dns/query?name=forward.test", headers={},
            )
    return results


def exercise_controller_cors(binary, running_proxy):
    origin = "https://panel.example.test"
    preflight = {
        "Origin": origin, "Access-Control-Request-Method": "patch",
        "Access-Control-Request-Headers": "authorization,, CONTENT-TYPE, origin",
        "Access-Control-Request-Private-Network": "true",
    }
    observed = {}
    for config, options, cases in (
        ("default", "", (
            ("no-origin", "GET", "/version", AUTH),
            ("actual", "GET", "/version", AUTH | {"Origin": origin}),
            ("unauthorized", "GET", "/version", {"Origin": origin}),
            ("missing-path", "GET", "/missing", AUTH | {"Origin": origin}),
            ("null-origin", "GET", "/version", AUTH | {"Origin": "null"}),
            ("preflight", "OPTIONS", "/configs", preflight),
            ("preflight-missing-path", "OPTIONS", "/missing", preflight),
            ("preflight-empty-origin", "OPTIONS", "/version", preflight | {"Origin": ""}),
            ("invalid-header", "OPTIONS", "/version", preflight | {"Access-Control-Request-Headers": "Accept"}),
            ("invalid-method", "OPTIONS", "/version", preflight | {"Access-Control-Request-Method": "HEAD"}),
            ("false-private-network", "OPTIONS", "/version", preflight | {
                "Access-Control-Request-Private-Network": "false",
            }),
            ("method-missing", "OPTIONS", "/version", AUTH | {"Origin": origin}),
        )),
        ("restricted", "external-controller-cors: {allow-origins: ['https://*.example.test', "
         "'https://trusted.test'], allow-private-network: false}\n", (
            ("wildcard", "GET", "/version", AUTH | {"Origin": origin.upper()}),
            ("exact", "GET", "/version", AUTH | {"Origin": "https://trusted.test"}),
            ("excluded", "GET", "/version", AUTH | {"Origin": "https://outside.test"}),
            ("preflight", "OPTIONS", "/configs", preflight),
            ("excluded-preflight", "OPTIONS", "/configs", preflight | {"Origin": "https://outside.test"}),
        )),
        ("empty", "external-controller-cors: {allow-origins: []}\n", (
            ("preflight", "OPTIONS", "/configs", preflight),
        )),
    ):
        with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy, options=options) as (_, port):
            for name, method, path, headers in cases:
                observed[f"controller-cors-{config}-{name}"] = request(port, path, method, headers, cors=True)
    return observed


def exercise_lan_configs(binary, running_proxy):
    fields = ("lan-allowed-ips", "lan-disallowed-ips", "skip-auth-prefixes")
    results = {}
    for label, options in (
        ("default", ""),
        ("empty", "".join(f"{field}: []\n" for field in fields)),
        ("null", "".join(f"{field}: null\n" for field in fields)),
        ("configured", (
            "lan-allowed-ips: [192.0.2.24/24, '2001:db8::ff/64']\n"
            "lan-disallowed-ips: [192.0.2.90/32]\n"
            "skip-auth-prefixes: [127.0.0.1/32, '::1/128']\n"
        )),
    ):
        with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy, options=options) as (_, port):
            response = request(port, "/configs")
            assert response["status"] == 200, response
            results[f"controller-lan-configs-{label}"] = {
                field: response["body"][field] for field in fields
            }
    return results


def exercise_controller_runtime_settings(binary, running_proxy):
    results = {}
    fields = ("authentication", "etag-support")
    with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy) as (_, port):
        for label, payload in (
            ("default", None),
            ("reloaded", (
                "authentication: ['zeta:old', invalid, 'alpha:', 'zeta:new:password']\n"
                "etag-support: false\n"
            )),
            ("cleared", "authentication: [invalid]\n"),
        ):
            if payload is not None:
                reload = request(port, "/configs", "PUT", value={"payload": payload})
                assert reload["status"] == 204, reload
            config = request(port, "/configs")
            assert config["status"] == 200, config
            results[f"controller-runtime-settings-{label}"] = {
                field: config["body"][field] for field in fields
            }
    return results


def exercise_controller(binary, running_proxy, echo_origin, wait_for_forwarding, probe):
    with echo_origin() as origin, echo_origin() as ready:
        ready_port = ready.server_address[1]
        target = origin.server_address[1]
        rules = [
            f"DST-PORT,{ready_port},DIRECT",
            "DOMAIN-SUFFIX,Example.TEST,REJECT",
            "IP-CIDR,127.0.0.0/8,REJECT,no-resolve",
            "MATCH,DIRECT",
        ]
        with controller_proxy(binary, rules, running_proxy) as (proxy, port):
            version = request(port, "/version")
            hello = request(port, "/")
            results = {
                "controller-version": {
                    "status": version["status"],
                    "meta": version["body"]["meta"],
                    "has-version": bool(version["body"]["version"]),
                },
                "controller-root": {
                    "status": hello["status"],
                    "has-identity": bool(hello["body"]["hello"]),
                },
                "controller-unauthorized": request(port, "/version", headers={}),
                "controller-wrong-secret": request(
                    port, "/version", headers={"Authorization": "Bearer wrong"}
                ),
                "controller-bearer-case": request(
                    port, "/version", headers={"Authorization": f"bearer {SECRET}"}
                ),
                "controller-rest-query-secret": request(port, f"/version?token={SECRET}", headers={}),
                "controller-rules": request(port, "/rules"),
                "controller-configs": config_fields(port, proxy),
                "controller-method": request(port, "/version", "POST"),
                "controller-unknown": request(port, "/unimplemented"),
                "controller-unknown-unauthorized": request(port, "/unimplemented", headers={}),
                "controller-missing-proxy": request(port, "/proxies/not-found"),
                "controller-rule-providers": request(port, "/providers/rules"),
            }
            for name in ("DIRECT", "REJECT"):
                proxy_view = request(port, f"/proxies/{name}")
                results[f"controller-proxy-{name.lower()}"] = {
                    "status": proxy_view["status"],
                    **{key: proxy_view["body"][key] for key in (
                        "name", "type", "alive", "udp", "history", "extra", "provider-name"
                    )},
                    "has-id": bool(proxy_view["body"]["id"]),
                    "stable-id": request(port, f"/proxies/{name}")["body"]["id"] == proxy_view["body"]["id"],
                }
                results[f"controller-proxy-{name.lower()}-update"] = request(
                    port, f"/proxies/{name}", "PUT", value={"name": "DIRECT"}
                )
            provider = request(port, "/providers/proxies")["body"]["providers"]["default"]
            results["controller-default-provider"] = {
                "name": provider["name"], "type": provider["type"],
                "vehicleType": provider["vehicleType"], "expectedStatus": provider["expectedStatus"],
                "proxies": [item["name"] for item in provider["proxies"]],
            }
            rule_list = results["controller-rules"]["body"]["rules"]
            for rule in rule_list:
                if rule["index"] == 0:
                    rule["payload"] = "<readiness port>"
                if "extra" in rule:
                    rule["extra"] = {name: type(value).__name__ for name, value in rule["extra"].items()}
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["controller-rule-mode"] = probe(proxy, LOOPBACK, target, "socks5", "REJECT")
            results["controller-patch-unauthorized"] = request(
                port, "/configs", "PATCH", headers={}, value={"mode": "direct"}
            )
            results["controller-patch-invalid"] = request(
                port, "/configs", "PATCH", value={"mode": "invalid", "log-level": "warning"}
            )
            results["controller-configs-after-invalid"] = config_fields(port, proxy)
            results["controller-patch"] = request(
                port, "/configs", "PATCH", value={"mode": "direct", "log-level": "warning", "ipv6": False}
            )
            results["controller-configs-after-patch"] = config_fields(port, proxy)
            results["controller-direct-mode"] = probe(proxy, LOOPBACK, target, "socks5", "DIRECT")
            results["controller-restore-rule-mode"] = request(
                port, "/configs", "PATCH", value={"mode": "rule"}
            )
            before = request(port, "/rules")["body"]["rules"][2]["extra"]
            results["controller-disable"] = request(
                port, "/rules/disable", "PATCH", value={"2": True}
            )
            disabled = request(port, "/rules")["body"]["rules"][2]["extra"]
            results["controller-disabled-routing"] = probe(proxy, LOOPBACK, target, "socks5", "DIRECT")
            after = request(port, "/rules")["body"]["rules"][2]["extra"]
            results["controller-disabled-statistics"] = {
                "disabled": disabled["disabled"],
                "hit-count-preserved": before["hitCount"] == after["hitCount"],
                "miss-count-preserved": before["missCount"] == after["missCount"],
                "had-hit": before["hitCount"] > 0,
                "hit-time-set": before["hitAt"] != "1970-01-01T00:00:00Z",
            }
            results["controller-enable"] = request(
                port, "/rules/disable", "PATCH", value={"2": False}
            )
            results["controller-enabled-routing"] = probe(proxy, LOOPBACK, target, "socks5", "REJECT")
            results["controller-disable-invalid"] = request(
                port, "/rules/disable", "PATCH", value={"not-an-index": True}
            )
    with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy, secret="") as (_, port):
        results["controller-no-secret"] = {"status": request(port, "/version", headers={})["status"]}
    results.update(exercise_controller_cors(binary, running_proxy))
    results.update(exercise_controller_dns(binary, running_proxy))
    return results
