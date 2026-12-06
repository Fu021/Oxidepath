from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import socketserver
import ssl
import tempfile
from threading import Event
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from dns_cases import dns_upstream
from http_inbound_cases import forward_relay, relay
from proxy_provider_cases import provider_view, proxy_definition, proxy_file
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import INITIAL, REPLACEMENT, requests_for, rule_origin, set_response
from rule_provider_cases import inventory
from tls_fixtures import certificate_authority, issue_certificate


class ProviderRelay(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        line = self.rfile.readline()
        if not line:
            return
        method, authority, _ = line.decode().split()
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        host, port = authority.rsplit(":", 1)
        self.server.requests.put((method, host, int(port)))
        with socket.create_connection((LOOPBACK, int(port)), TIMEOUT) as origin:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            relay(self.connection, origin)


def exercise_provider_routes(binary, running_service, check_config):
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, "provider-route",
            "subjectAltName=DNS:provider-only.invalid\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with (
            rule_origin() as plain,
            rule_origin(context) as secure,
            forward_relay(ProviderRelay) as upstream,
            dns_upstream() as dns,
        ):
            mixed, controller = available_ports(2)
            relay_port = upstream.server_address[1]
            plain_port = plain.server_address[1]
            secure_port = secure.server_address[1]
            dns_address = f"{LOOPBACK}:{dns.server_address[1]}"
            proxied = f"http://provider-only.invalid:{plain_port}"
            local = f"http://{LOOPBACK}:{plain_port}"
            resolved = f"http://dial.test:{plain_port}"
            config = {
                "mixed-port": mixed,
                "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "etag-support": True,
                "dns": {"enable": True, "nameserver": [dns_address]},
                "proxies": [{"name": "Relay", "type": "http", "server": LOOPBACK, "port": relay_port}],
                "proxy-groups": [{"name": "Provider Route", "type": "select", "proxies": ["Relay", "REJECT"]}],
                "rules": ["DOMAIN,provider-only.invalid,Relay", "MATCH,REJECT"],
                "proxy-providers": {
                    "nodes": {
                        "type": "http", "proxy": "Provider Route",
                        "url": f"https://provider-only.invalid:{secure_port}/nodes",
                        "health-check": {"enable": False},
                    },
                },
                "rule-providers": {
                    name: {
                        "type": "http", "behavior": "domain", "url": url,
                        "payload": ["backup.test", "other.test", "third.test"],
                    } | extra
                    for name, url, extra in (
                        ("routed", proxied + "/active", {"header": {"X-Rule-Fixture": ["one", "two"]}}),
                        ("direct", resolved + "/direct", {"proxy": "DIRECT"}),
                        ("unknown", local + "/unknown", {"proxy": "Missing"}),
                        ("rejected", local + "/rejected", {}),
                    )
                },
            }
            set_response(plain, "/active", INITIAL, '"one"')
            for path in ("/direct", "/unknown", "/rejected"):
                set_response(plain, path, INITIAL)
            set_response(secure, "/nodes", "", status=302, headers={"Location": "/nodes-final"})
            set_response(secure, "/nodes-final", proxy_file(proxy_definition("first", upstream)), '"first"')
            contents = json.dumps(config)
            results = {"provider-route-config": check_config(binary, contents)}
            results["provider-route-config-no-network"] = upstream.requests.empty() and not plain.requests
            with running_service(binary, contents, mixed, environment={"SSL_CERT_FILE": str(authority[0])}):
                wait_for_controller(controller)

                def counts():
                    providers = inventory(controller)["body"]["providers"]
                    return {name: provider["ruleCount"] for name, provider in providers.items()}

                def nodes():
                    return [item[0] for item in provider_view(controller, "nodes")["proxies"]]

                deadline = time.monotonic() + TIMEOUT
                while time.monotonic() < deadline:
                    initial_rules, initial_nodes = counts(), nodes()
                    if initial_rules["direct"] == initial_rules["routed"] == 1 and initial_nodes == ["first"]:
                        break
                    time.sleep(0.03)
                else:
                    raise AssertionError((initial_rules, initial_nodes))
                results["provider-route-initial-rules"] = initial_rules
                results["provider-route-initial-nodes"] = initial_nodes
                results["provider-route-configured-dns"] = dns.queries["udp", "dial.test.", 1] > 0
                results["provider-route-refresh-unchanged"] = request(
                    controller, "/providers/rules/routed", method="PUT",
                )["status"]
                set_response(plain, "/active", REPLACEMENT, '"two"')
                results["provider-route-refresh-new-rules"] = [
                    request(controller, "/providers/rules/routed", method="PUT")["status"],
                    counts()["routed"],
                ]
                results["provider-route-conditional-requests"] = [
                    [headers, etag] for headers, etag in requests_for(plain, "/active")[-3:]
                ]
                set_response(secure, "/nodes-final", proxy_file(proxy_definition("second", upstream)), '"second"')
                results["provider-route-refresh-new-nodes"] = [
                    request(controller, "/providers/proxies/nodes", method="PUT")["status"], nodes(),
                ]
                assert request(
                    controller, "/proxies/Provider%20Route", method="PUT", value={"name": "REJECT"},
                )["status"] == 204
                results["provider-route-group-reject"] = [
                    request(controller, "/providers/proxies/nodes", method="PUT")["status"], nodes(),
                ]
                results["provider-route-refused-origins"] = {
                    name: [
                        request(controller, f"/providers/rules/{name}", method="PUT")["status"],
                        bool(requests_for(plain, "/" + name)),
                    ] for name in ("unknown", "rejected")
                }
                relayed = set()
                while not upstream.requests.empty():
                    method, host, port = upstream.requests.get_nowait()
                    relayed.add((method, host, "https" if port == secure_port else "http"))
                results["provider-route-tunnels"] = [list(item) for item in sorted(relayed)]
                results["provider-route-https-redirect"] = [
                    bool(requests_for(secure, path)) for path in ("/nodes", "/nodes-final")
                ]
                set_response(plain, "/slow", proxy_file(proxy_definition("slow", upstream)))
                arrived, release = Event(), Event()
                with plain.lock:
                    plain.blocked["/slow"] = arrived, release
                reloaded = config | {
                    "proxy-providers": config["proxy-providers"] | {
                        "slow": {"type": "http", "url": local + "/slow", "proxy": "DIRECT"},
                    },
                }
                with ThreadPoolExecutor(1) as worker:
                    pending = worker.submit(
                        request, controller, "/configs", "PUT", value={"payload": json.dumps(reloaded)},
                    )
                    try:
                        assert arrived.wait(TIMEOUT), "reload did not reach the slow provider"
                        changed = request(
                            controller, "/proxies/Provider%20Route", "PUT", value={"name": "Relay"},
                        )["status"]
                    finally:
                        release.set()
                    loaded = pending.result()["status"]
                selected = request(controller, "/proxies/Provider%20Route")["body"]["now"]
                results["provider-route-selection-during-reload"] = [loaded, changed, selected]
            return results


def exercise_provider_user_agent(binary, running_service):
    with rule_origin() as origin:
        mixed, controller = available_ports(2)
        base = f"http://{LOOPBACK}:{origin.server_address[1]}"
        for path in ("/rule", "/custom-rule"):
            set_response(origin, path, INITIAL)
        for path in ("/proxy", "/custom-proxy"):
            set_response(origin, path, "proxies:\n  - {name: fixture, type: socks5, server: 127.0.0.1, port: 9}\n")
        providers = {
            "rule-providers": {
                "normal": {"type": "http", "behavior": "domain", "url": base + "/rule"},
                "custom": {
                    "type": "http", "behavior": "domain", "url": base + "/custom-rule",
                    "header": {"User-Agent": ["rule-specific"]},
                },
            },
            "proxy-providers": {
                "normal": {"type": "http", "url": base + "/proxy"},
                "custom": {
                    "type": "http", "url": base + "/custom-proxy",
                    "header": {"User-Agent": ["proxy-specific"]},
                },
            },
        }
        base_config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET, "rules": ["MATCH,DIRECT"], **providers,
        }
        results = {}
        with running_service(binary, json.dumps(base_config), mixed):
            wait_for_controller(controller)
            for label, user_agent in (("default", None), ("custom", "fixture-agent/1"), ("empty", "")):
                if user_agent is not None:
                    config = base_config | {"global-ua": user_agent}
                    response = request(controller, "/configs", "PUT", value={"payload": json.dumps(config)})
                    assert response["status"] == 204, response
                with origin.lock:
                    origin.user_agents.clear()
                statuses = [
                    request(controller, f"/providers/{kind}/{name}", "PUT")["status"]
                    for kind in ("rules", "proxies") for name in ("normal", "custom")
                ]
                with origin.lock:
                    captured = dict(origin.user_agents)
                config = request(controller, "/configs")["body"]
                results[f"provider-user-agent-{label}"] = {
                    "status": statuses, "global": config["global-ua"],
                    "rule": captured["/rule"], "custom-rule": captured["/custom-rule"],
                    "proxy": captured["/proxy"], "custom-proxy": captured["/custom-proxy"],
                }
        return results
