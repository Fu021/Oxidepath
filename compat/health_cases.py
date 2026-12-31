from contextlib import contextmanager
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import queue
import select
import socket
import socketserver
from threading import Thread
import time
from urllib.parse import urlencode

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from http_outbound_cases import definition
from reload_cases import available_ports, wait_for_controller


class HealthOrigin(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.requests.put((self.command, self.path))
        if self.path == "/slow":
            time.sleep(0.3)
        try:
            self.send_response(
                self.server.auto_status if self.path == "/auto"
                else 302 if self.path == "/redirect" else 204
            )
            if self.path == "/redirect":
                self.send_header("Location", "/unexpected-follow")
            self.end_headers()
        except ConnectionError:
            pass

    def log_message(self, *_args):
        pass


@contextmanager
def health_origin(handler=HealthOrigin):
    with ThreadingHTTPServer((LOOPBACK, 0), handler) as server:
        server.requests = queue.Queue()
        server.auto_status = 204
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def delay_query(url, expected="*", timeout=1000):
    return "?" + urlencode({"url": url, "expected": expected, "timeout": timeout})


def health_state(proxy, url):
    state = proxy["extra"][url]
    return {
        "alive": proxy["alive"],
        "delay-positive": proxy["history"][-1]["delay"] > 0,
        "url-alive": state["alive"],
        "url-delay-positive": state["history"][-1]["delay"] > 0,
    }


def exercise_health_controller(binary, running_service):
    results = {}
    with health_origin() as origin, socket.socket() as unavailable:
        unavailable.bind((LOOPBACK, 0))
        proxy, controller = available_ports(2)
        base = f"http://{LOOPBACK}:{origin.server_port}"
        provider = {
            "type": "inline",
            "payload": [
                {
                    "type": "http", "name": "Closed", "server": LOOPBACK,
                    "port": unavailable.getsockname()[1],
                },
            ],
            "health-check": {
                "enable": False, "url": base + "/provider", "expected-status": "201,204-206",
            },
        }
        group = {"name": "Pick", "type": "select", "proxies": ["DIRECT", "REJECT"], "use": ["Nodes"]}
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\n"
            f"proxy-providers: {json.dumps({'Nodes': provider})}\n"
            f"proxy-groups: {json.dumps([group])}\n"
            "rules: ['MATCH,REJECT']\n"
        )
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            for label, path, expected, timeout in (
                ("ok", "/ready", "204", 1000),
                ("unexpected-status", "/redirect", "204", 1000),
                ("expected-range", "/redirect", "204/301-303", 1000),
                ("timed-out", "/slow", "*", 50),
            ):
                url = base + path
                response = request(
                    controller, "/proxies/DIRECT/delay" + delay_query(url, expected, timeout)
                )
                proxy_state = request(controller, "/proxies/DIRECT")["body"]
                results[f"health-delay-{label}"] = {
                    "status": response["status"],
                    "positive": response["body"].get("delay", 0) > 0,
                    "request": list(origin.requests.get(timeout=TIMEOUT)),
                    "history": health_state(proxy_state, url),
                }
            for label, path in (
                ("unknown-name", "/proxies/Unknown/delay" + delay_query(base + "/unknown")),
                ("invalid-timeout", "/proxies/DIRECT/delay" + delay_query(base, timeout=32768)),
                ("invalid-status", "/proxies/DIRECT/delay" + delay_query(base, expected="bad")),
            ):
                results[f"health-delay-{label}"] = request(controller, path)["status"]

            provider_path = "/providers/proxies/Nodes"
            state = request(controller, provider_path)["body"]
            results["health-provider-config"] = {
                "expected": state["expectedStatus"],
                "history-empty": state["proxies"][0]["history"] == [],
            }
            response = request(controller, provider_path + "/healthcheck")
            node = request(controller, provider_path + "/Closed")["body"]
            results["health-provider-trigger"] = {
                "status": response["status"],
                "history": health_state(node, base + "/provider"),
            }
            response = request(
                controller, provider_path + "/Closed/healthcheck" + delay_query(base + "/node")
            )
            results["health-provider-node-failed"] = response["status"]

            url = base + "/group"
            response = request(controller, "/group/Pick/delay" + delay_query(url, "204"))
            results["health-group-delay"] = {
                "status": response["status"],
                "positive": sorted(name for name, delay in response["body"].items() if delay > 0),
                "request": list(origin.requests.get(timeout=TIMEOUT)),
                "members-updated": health_state(request(controller, "/proxies/DIRECT")["body"], url),
            }
            results["health-test-origin-no-extra-requests"] = origin.requests.empty()
            url = base + "/history"
            for _ in range(12):
                assert request(controller, "/proxies/DIRECT/delay" + delay_query(url))["status"] == 200
            state = request(controller, "/proxies/DIRECT")["body"]
            results["health-history-limit"] = {
                "overall": len(state["history"]),
                "url": len(state["extra"][url]["history"]),
                "all-positive": all(item["delay"] > 0 for item in state["extra"][url]["history"]),
            }
    return results


def wait_for(predicate, description):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.03)
    raise AssertionError(f"Timed out waiting for {description}")


def exercise_automatic_health(binary, running_service):
    results = {}
    with health_origin() as origin, socket.socket() as unavailable:
        unavailable.bind((LOOPBACK, 0))
        proxy, controller = available_ports(2)
        base = f"http://{LOOPBACK}:{origin.server_port}"
        url = base + "/auto"
        provider = {
            "type": "inline",
            "payload": [{
                "type": "http", "name": "Closed", "server": LOOPBACK,
                "port": unavailable.getsockname()[1],
            }],
            "health-check": {
                "enable": True, "url": url, "interval": 1, "timeout": 500,
                "lazy": False, "expected-status": "204",
            },
        }
        automatic = {"url": url, "interval": 1, "timeout": 500, "lazy": False,
                     "expected-status": "204"}
        groups = [
            {"name": "Failover", "type": "fallback", "proxies": ["DIRECT", "COMPATIBLE"],
             **automatic},
            {"name": "Fastest", "type": "url-test", "proxies": ["REJECT", "DIRECT"],
             **automatic},
        ]
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\n"
            f"proxy-providers: {json.dumps({'Nodes': provider})}\n"
            f"proxy-groups: {json.dumps(groups)}\n"
            "rules: ['MATCH,Failover']\n"
        )
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            def proxy_state(name):
                return request(controller, f"/proxies/{name}")["body"]
            def group_state(name):
                return request(controller, f"/group/{name}")["body"]
            def provider_state():
                return request(controller, "/providers/proxies/Nodes/Closed")["body"]
            def has_url(state, alive):
                return state["extra"].get(url, {}).get("alive") is alive
            wait_for(lambda: has_url(proxy_state("DIRECT"), True)
                     and has_url(proxy_state("COMPATIBLE"), True)
                     and has_url(provider_state(), False), "initial checks")
            wait_for(lambda: group_state("Fastest")["now"] == "DIRECT", "fastest node")
            results["health-automatic-initial"] = {
                "direct": has_url(proxy_state("DIRECT"), True),
                "provider": has_url(provider_state(), False),
                "fallback": group_state("Failover")["now"],
                "fastest": group_state("Fastest")["now"],
                "fallback-type": group_state("Failover")["type"],
                "fastest-type": group_state("Fastest")["type"],
                "expected": group_state("Failover")["expectedStatus"],
            }
            origin.auto_status = 500
            wait_for(lambda: has_url(proxy_state("DIRECT"), False)
                     and has_url(proxy_state("COMPATIBLE"), False), "failed status")
            results["health-automatic-unexpected"] = {
                "direct-overall": proxy_state("DIRECT")["alive"],
                "direct-url": proxy_state("DIRECT")["extra"][url]["alive"],
                "fallback": group_state("Failover")["now"],
            }
            origin.auto_status = 204
            wait_for(lambda: has_url(proxy_state("DIRECT"), True)
                     and has_url(proxy_state("COMPATIBLE"), True), "recovered status")
            results["health-automatic-recovered"] = group_state("Failover")["now"]
            fixed = request(controller, "/proxies/Failover", method="PUT", value={"name": "COMPATIBLE"})
            results["health-automatic-fixed"] = {
                "status": fixed["status"], "now": group_state("Failover")["now"],
                "fixed": group_state("Failover")["fixed"],
            }
            for label, extra in (("keep", "&keep-fixed=true"), ("default", ""),
                                 ("case", "&keep-fixed=True"), ("overflow", "")):
                request(controller, "/proxies/Failover", method="PUT", value={"name": "COMPATIBLE"})
                expected = "65536" if label == "overflow" else "204"
                response = request(controller, "/group/Failover/delay" + delay_query(url, expected) + extra)
                results[f"health-delay-fixed-{label}"] = {
                    "status": response["status"], "fixed": group_state("Failover")["fixed"],
                }
            unfixed = request(controller, "/proxies/Failover", method="DELETE")
            results["health-automatic-unfixed"] = {
                "status": unfixed["status"], "now": group_state("Failover")["now"],
                "fixed": group_state("Failover")["fixed"],
            }
            response = request(
                controller, "/group/Fastest/delay" + delay_query(base + "/wrong", "204")
            )
            results["health-automatic-group-delay"] = {
                "status": response["status"],
                "positive": sorted(name for name, delay in response["body"].items() if delay > 0),
                "tested-configured-url": has_url(proxy_state("DIRECT"), True),
                "tested-query-url": base + "/wrong" in proxy_state("DIRECT")["extra"],
            }
    return results


class HealthRelay(socketserver.StreamRequestHandler):
    rbufsize = 0

    def handle(self):
        self.connection.settimeout(TIMEOUT)
        line = self.rfile.readline().decode().strip()
        if not line:
            return
        method, target, _version = line.split(" ")
        while True:
            line = self.rfile.readline()
            if line == b"\r\n":
                break
            if not line:
                return
        self.server.requests.put((method, target))
        if not self.server.enabled:
            self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        host, port = target.rsplit(":", 1)
        try:
            upstream = socket.create_connection(
                (self.server.target_host or host, int(port)), timeout=TIMEOUT,
            )
        except ConnectionError:
            return
        with upstream:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            active = [self.connection, upstream]
            while active:
                readable, _, _ = select.select(active, [], [], TIMEOUT)
                if not readable:
                    return
                for source in readable:
                    try:
                        data = source.recv(65536)
                    except ConnectionResetError:
                        return
                    destination = upstream if source is self.connection else self.connection
                    if not data:
                        active.remove(source)
                        try:
                            destination.shutdown(socket.SHUT_WR)
                        except OSError as error:
                            if error.errno != errno.ENOTCONN:
                                raise
                    else:
                        try:
                            destination.sendall(data)
                        except (BrokenPipeError, ConnectionResetError):
                            return


@contextmanager
def health_relay(target_host=None):
    with socketserver.ThreadingTCPServer((LOOPBACK, 0), HealthRelay) as server:
        server.daemon_threads = True
        server.enabled = True
        server.requests = queue.Queue()
        server.target_host = target_host
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def exercise_health_failover(binary, running_service, echo_origin, wait_for_forwarding, probe):
    results = {}
    with (
        health_origin() as origin, health_relay() as relay,
        echo_origin() as destination, echo_origin() as ready,
    ):
        proxy, controller = available_ports(2)
        ready_port = ready.server_address[1]
        url = f"http://{LOOPBACK}:{origin.server_port}/auto"
        group = {
            "name": "Failover", "type": "fallback", "proxies": ["Relay", "DIRECT"],
            "url": url, "interval": 1, "timeout": 500, "lazy": False, "expected-status": "204",
        }
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nproxies: {json.dumps([definition(relay, 'Relay')])}\n"
            f"proxy-groups: {json.dumps([group])}\n"
            f"rules: ['DST-PORT,{ready_port},DIRECT', 'MATCH,Failover']\n"
        )
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            def state():
                return request(controller, "/group/Failover")["body"]["now"]
            def health():
                return request(controller, "/proxies/Relay")["body"]["extra"].get(url, {})
            wait_for(lambda: health().get("alive") is True, "healthy relay")
            results["health-failover-initial"] = state()
            target_port = destination.server_address[1]
            payload = probe(proxy, LOOPBACK, target_port, "socks5", "DIRECT")["payload"]
            relay_target = ("CONNECT", f"{LOOPBACK}:{target_port}")
            observed = []
            while not relay.requests.empty():
                observed.append(relay.requests.get_nowait())
            results["health-failover-forwarding"] = {
                "payload": payload,
                "relay-target": relay_target in observed,
            }
            relay.enabled = False
            wait_for(lambda: health().get("alive") is False, "failed relay")
            results["health-failover-failed"] = state()
            results["health-failover-direct"] = {
                "payload": probe(proxy, LOOPBACK, target_port, "socks5", "DIRECT")["payload"],
                "now": state(),
            }
            relay.enabled = True
            wait_for(lambda: health().get("alive") is True, "recovered relay")
            results["health-failover-recovered"] = state()
    return results


def exercise_lazy_provider(binary, running_service, echo_origin, probe):
    with health_origin() as origin, health_relay() as relay, echo_origin() as destination:
        proxy, controller = available_ports(2)
        url = f"http://{LOOPBACK}:{origin.server_port}/lazy"
        provider = {
            "type": "inline",
            "payload": [definition(relay, "Relay")],
            "health-check": {
                "enable": True, "url": url, "interval": 1, "timeout": 500,
                "lazy": True, "expected-status": "204",
            },
        }
        group = {"name": "Choose", "type": "select", "use": ["Nodes"]}
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nproxy-providers: {json.dumps({'Nodes': provider})}\n"
            f"proxy-groups: {json.dumps([group])}\nrules: ['MATCH,Choose']\n"
        )
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            def history():
                node = request(controller, "/providers/proxies/Nodes/Relay")["body"]
                return node["extra"].get(url, {}).get("history", [])
            wait_for(lambda: len(history()) > 0, "initial provider check")
            time.sleep(1.35)
            initial_count = len(history())
            time.sleep(1.1)
            idle_count = len(history())
            payload = probe(proxy, LOOPBACK, destination.server_address[1], "socks5", "DIRECT")["payload"]
            wait_for(lambda: len(history()) > idle_count, "provider check after use")
            return {
                "health-provider-lazy": {
                    "checked-initially": initial_count > 0,
                    "idle-skipped": idle_count == initial_count,
                    "checked-after-use": len(history()) > idle_count,
                    "forwarded": bool(payload),
                }
            }


def exercise_provider_group_url(binary, running_service):
    with health_origin() as origin, health_relay() as relay:
        proxy, controller = available_ports(2)
        url = f"http://{LOOPBACK}:{origin.server_port}/extra"
        provider = {
            "type": "inline",
            "payload": [definition(relay, "Relay")],
        }
        group = {
            "name": "Choose", "type": "select", "use": ["Nodes"], "url": url,
            "interval": 1, "lazy": False, "expected-status": "204",
        }
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nproxy-providers: {json.dumps({'Nodes': provider})}\n"
            f"proxy-groups: {json.dumps([group])}\nrules: ['MATCH,Choose']\n"
        )
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            def state():
                return request(controller, "/providers/proxies/Nodes/Relay")["body"]
            wait_for(lambda: url in state()["extra"], "group URL on provider")
            return {
                "health-provider-group-url": {
                    "alive": state()["extra"][url]["alive"],
                    "connect": relay.requests.get(timeout=TIMEOUT)[0],
                    "head": list(origin.requests.get(timeout=TIMEOUT)),
                }
            }
