from contextlib import contextmanager
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import threading
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from rule_provider_cases import inventory


INITIAL = "payload:\n  - initial.test\n"
REPLACEMENT = "payload:\n  - replacement.test\n  - extra.test\n"
SCHEDULED = "payload:\n  - periodic.test\n  - second.test\n  - third.test\n"


class RulesHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        with self.server.lock:
            gate = self.server.blocked.get(self.path)
            self.server.requests.append((
                self.path, self.headers.get_all("X-Rule-Fixture"),
                self.headers.get("If-None-Match"),
            ))
            status, body, etag = self.server.responses.get(self.path, (404, "", None))
        if gate:
            gate[0].set()
            gate[1].wait(timeout=TIMEOUT)
        if etag and self.headers.get("If-None-Match") == etag:
            status, body = 304, ""
        encoded = body if isinstance(body, bytes) else body.encode()
        compressed = self.path == "/active" and status == 200 and "gzip" in self.headers.get("Accept-Encoding", "")
        if compressed:
            encoded = gzip.compress(encoded)
        self.send_response(status)
        if compressed:
            self.send_header("Content-Encoding", "gzip")
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, _format, *_args):
        pass


@contextmanager
def rule_origin(tls_context=None):
    with ThreadingHTTPServer((LOOPBACK, 0), RulesHandler) as server:
        if tls_context:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        server.lock = threading.Lock()
        server.responses = {}
        server.requests = []
        server.blocked = {}
        worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def set_response(server, path, body, etag=None, status=200):
    with server.lock:
        server.responses[path] = status, body, etag


def requests_for(server, path):
    with server.lock:
        return [entry[1:] for entry in server.requests if entry[0] == path]


def wait_for_count(controller, name, count):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        providers = inventory(controller)["body"]["providers"]
        if providers[name]["ruleCount"] == count:
            return True
        time.sleep(0.03)
    return False


def exercise_remote_providers(binary, running_service, echo_origin, wait_for_forwarding, probe, check_config):
    proxy, controller = available_ports(2)
    with rule_origin() as server, echo_origin() as target, echo_origin() as ready:
        ready_port = ready.server_address[1]
        target_port = target.server_address[1]
        base = f"http://{LOOPBACK}:{server.server_address[1]}"
        url = base + "/active"
        set_response(server, "/active", INITIAL, '"one"')
        set_response(server, "/scheduled", INITIAL)
        set_response(server, "/limited", "limited.test\nomitted.test\n")
        set_response(server, "/unavailable", "", status=503)
        headers = {"X-Rule-Fixture": ["one", "two"]}
        providers = {
            "active": {"type": "http", "behavior": "domain", "url": url, "header": headers, "proxy": "DIRECT"},
            "scheduled": {"type": "http", "behavior": "domain", "url": base + "/scheduled", "interval": 1,
                          "path": "./periodic.yaml"},
            "limited": {"type": "http", "behavior": "domain", "url": base + "/limited", "format": "text",
                        "path": "./limited.txt", "size-limit": len("limited.test\n")},
            "unavailable": {"type": "http", "behavior": "domain", "url": base + "/unavailable",
                            "payload": ["fallback.test"]},
        }
        hosts = ("initial.test", "replacement.test", "periodic.test", "fallback.test",
                 "limited.test", "omitted.test")
        contents = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\netag-support: true\n"
            f"hosts: {json.dumps(dict.fromkeys(hosts, LOOPBACK))}\n"
            f"rule-providers: {json.dumps(providers)}\n"
            f"rules:\n  - DST-PORT,{ready_port},DIRECT\n"
            "  - RULE-SET,active,REJECT\n  - RULE-SET,limited,REJECT\n"
            "  - RULE-SET,unavailable,REJECT\n  - MATCH,DIRECT\n"
        )
        results = {"provider-http-config-check": check_config(binary, contents)}
        results["provider-http-config-check-no-network"] = not requests_for(server, "/active")
        cache_name = hashlib.md5(url.encode()).hexdigest()
        with running_service(binary, contents, proxy) as directory:
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["provider-http-startup-ready"] = wait_for_count(controller, "active", 1)
            results["provider-http-scheduled-ready"] = wait_for_count(controller, "scheduled", 1)
            results["provider-http-limited-ready"] = wait_for_count(controller, "limited", 1)
            results["provider-http-inventory"] = inventory(controller)
            results["provider-http-headers"] = requests_for(server, "/active")[0][0]
            cached = directory / "rules" / cache_name
            results["provider-http-cached-default"] = cached.is_file() and cached.read_text() == INITIAL
            results["provider-http-cached-explicit"] = (directory / "periodic.yaml").read_text() == INITIAL
            results["provider-http-truncated-cache"] = (directory / "limited.txt").read_text() == "limited.test\n"
            for host, policy in (("initial.test", "REJECT"), ("fallback.test", "REJECT"),
                                 ("limited.test", "REJECT"), ("omitted.test", "DIRECT")):
                response = probe(proxy, host, target_port, "socks5", policy)
                results[f"provider-http-route-{host}"] = bool(response["payload"])
            gate = threading.Event(), threading.Event()
            with server.lock:
                server.blocked["/active"] = gate
            refresh_result = []
            refresh_thread = threading.Thread(
                target=lambda: refresh_result.append(
                    request(controller, "/providers/rules/active", "PUT")
                )
            )
            refresh_thread.start()
            if not gate[0].wait(timeout=TIMEOUT):
                gate[1].set()
                refresh_thread.join()
                raise TimeoutError("active refresh did not reach HTTP server")
            started = time.monotonic()
            results["provider-http-controller-responsive"] = request(controller, "/version")["status"] == 200
            results["provider-http-concurrent-routing"] = not bool(
                probe(proxy, "initial.test", target_port, "socks5", "REJECT")["payload"]
            ) and time.monotonic() - started < TIMEOUT / 2
            gate[1].set()
            refresh_thread.join(timeout=TIMEOUT)
            with server.lock:
                del server.blocked["/active"]
            results["provider-http-blocked-refresh-finished"] = refresh_result == [{"status": 204}]
            results["provider-http-not-modified"] = request(controller, "/providers/rules/active", "PUT")
            results["provider-http-if-none-match"] = requests_for(server, "/active")[-1][1]
            set_response(server, "/active", REPLACEMENT, '"two"')
            results["provider-http-refresh"] = request(controller, "/providers/rules/active", "PUT")
            results["provider-http-new-rules"] = wait_for_count(controller, "active", 2)
            results["provider-http-cache-replaced"] = cached.read_text() == REPLACEMENT
            offline_target = f"http://{LOOPBACK}:{available_ports(1)[0]}/never"
            updated = {
                "shared": {"type": "http", "behavior": "domain", "url": offline_target,
                           "path": "rules/" + cache_name},
            }
            reloaded = contents.replace(json.dumps(providers), json.dumps(updated))
            reloaded = reloaded.replace(
                "  - RULE-SET,active,REJECT\n  - RULE-SET,limited,REJECT\n  - RULE-SET,unavailable,REJECT\n",
                "  - RULE-SET,shared,REJECT\n",
            )
            response = request(controller, "/configs", "PUT", value={"payload": reloaded})
            results["provider-http-config-reload"] = response
            results["provider-http-config-reload-cache"] = (
                inventory(controller)["body"]["providers"]["shared"]["ruleCount"] == 2
                and not bool(probe(proxy, "replacement.test", target_port, "socks5", "REJECT")["payload"])
            )
            request(controller, "/configs", "PUT", value={"payload": contents})
            set_response(server, "/active", "payload: [", '"bad"')
            rejected = request(controller, "/providers/rules/active", "PUT")
            results["provider-http-invalid-refresh"] = {"status": rejected["status"]}
            results["provider-http-invalid-keeps-cache"] = cached.read_text() == REPLACEMENT
            results["provider-http-invalid-keeps-routing"] = not bool(
                probe(proxy, "replacement.test", target_port, "socks5", "REJECT")["payload"]
            )
            set_response(server, "/scheduled", SCHEDULED)
            results["provider-http-periodic-update"] = wait_for_count(controller, "scheduled", 3)
        set_response(server, "/active", "", status=503)
        previous_requests = len(requests_for(server, "/active"))
        with running_service(binary, contents, proxy, {"rules/" + cache_name: REPLACEMENT}):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["provider-http-restart-ready"] = wait_for_count(controller, "active", 2)
            results["provider-http-restart-no-fetch"] = len(requests_for(server, "/active")) == previous_requests
            results["provider-http-restart-cache-routing"] = not bool(
                probe(proxy, "replacement.test", target_port, "socks5", "REJECT")["payload"]
            )
    return results


def exercise_cancelled_reload(binary, running_service, echo_origin, wait_for_forwarding, probe):
    import http.client

    proxy, controller = available_ports(2)
    with echo_origin() as target, echo_origin() as ready:
        ready_port, target_port = ready.server_address[1], target.server_address[1]
        base = (f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
                f"secret: {json.dumps(SECRET)}\n"
                f"hosts: {{ 'new-rule.test': '{LOOPBACK}' }}\n")
        old = base + f"rules:\n  - DST-PORT,{ready_port},DIRECT\n  - MATCH,DIRECT\n"
        new = (base + "rule-providers:\n  loaded:\n    type: file\n"
               "    behavior: domain\n    path: './next.yaml'\n"
               f"rules:\n  - DST-PORT,{ready_port},DIRECT\n"
               "  - RULE-SET,loaded,REJECT\n  - MATCH,DIRECT\n")
        with rule_origin() as server, running_service(
            binary, old, proxy, {"next.yaml": "payload:\n  - new-rule.test\n"}
        ):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            arrived, release = threading.Event(), threading.Event()
            server.blocked["/slow"] = arrived, release
            set_response(server, "/slow", INITIAL)
            slow = new.replace(
                "rules:\n", f"  unused:\n    type: http\n    behavior: domain\n"
                f"    url: 'http://{LOOPBACK}:{server.server_address[1]}/slow'\nrules:\n", 1
            )
            client = http.client.HTTPConnection(LOOPBACK, controller, timeout=TIMEOUT)
            client.request("PUT", "/configs", body=json.dumps({"payload": slow}),
                           headers={"Authorization": f"Bearer {SECRET}",
                                    "Content-Type": "application/json"})
            if not arrived.wait(timeout=TIMEOUT):
                release.set()
                raise TimeoutError("reload did not reach the slow rule server")
            client.close()
            release.set()
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                if "loaded" in inventory(controller)["body"]["providers"]:
                    break
                time.sleep(0.02)
            applied = "loaded" in inventory(controller)["body"]["providers"]
            denied = not bool(probe(proxy, "new-rule.test", target_port, "socks5", "REJECT")["payload"])
            return {"reload-completed": applied, "new-routing": denied}


def exercise_https_certificate_validation(binary, running_service, echo_origin, wait_for_forwarding, probe):
    import subprocess
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as temporary:
        certificate = Path(temporary) / "server.pem"
        key = Path(temporary) / "server-key.pem"
        authority = Path(temporary) / "authority.pem"
        authority_key = Path(temporary) / "authority-key.pem"
        signing_request = Path(temporary) / "server.csr"
        extensions = Path(temporary) / "extensions.cnf"
        extensions.write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-keyout", str(authority_key), "-out", str(authority), "-subj", "/CN=Oxidepath test CA"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=TIMEOUT,
        )
        subprocess.run(
            ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(signing_request), "-subj", "/CN=127.0.0.1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=TIMEOUT,
        )
        subprocess.run(
            ["openssl", "x509", "-req", "-days", "1", "-in", str(signing_request),
             "-CA", str(authority), "-CAkey", str(authority_key), "-CAcreateserial",
             "-extfile", str(extensions), "-out", str(certificate)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=TIMEOUT,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        with rule_origin(context) as server, echo_origin() as target, echo_origin() as ready:
            set_response(server, "/untrusted", INITIAL)
            proxy, controller = available_ports(2)
            ready_port, target_port = ready.server_address[1], target.server_address[1]
            contents = (
                f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
                f"secret: {json.dumps(SECRET)}\n"
                f"hosts: {{ 'fallback.test': '{LOOPBACK}', 'initial.test': '{LOOPBACK}' }}\n"
                "rule-providers:\n  tls:\n    type: http\n    behavior: domain\n"
                f"    url: 'https://{LOOPBACK}:{server.server_address[1]}/untrusted'\n"
                "    payload: ['fallback.test']\n"
                f"rules:\n  - DST-PORT,{ready_port},DIRECT\n"
                "  - RULE-SET,tls,REJECT\n  - MATCH,DIRECT\n"
            )
            with running_service(binary, contents, proxy):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                result = request(controller, "/providers/rules/tls", "PUT")
                untrusted = {
                    "status": result["status"],
                    "keeps-fallback": not bool(
                        probe(proxy, "fallback.test", target_port, "socks5", "REJECT")["payload"]
                    ),
                    "received-http-request": bool(requests_for(server, "/untrusted")),
                }
            with running_service(binary, contents, proxy, environment={"SSL_CERT_FILE": str(authority)}):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                return untrusted | {
                    "trusted-loaded": wait_for_count(controller, "tls", 1),
                    "trusted-request": bool(requests_for(server, "/untrusted")),
                    "trusted-route": not bool(
                        probe(proxy, "initial.test", target_port, "socks5", "REJECT")["payload"]
                    ),
                }
