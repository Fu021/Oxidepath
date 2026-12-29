from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Lock, Thread
import time

from controller_cases import LOOPBACK, SECRET, request
from health_cases import delay_query
from reload_cases import available_ports


HEADERS = ("Host", "User-Agent", "Connection", "Accept-Encoding")
FIRST_DELAY = 0.4
TIMEOUT = 2.0


class KeepAliveOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        with self.server.lock:
            self.connection_index = len(self.server.connections)
            self.server.connections.append(self.client_address)
        self.served = 0

    def do_HEAD(self):
        self.served += 1
        with self.server.lock:
            self.server.requests.append({
                "connection": self.connection_index,
                "method": self.command,
                "path": self.path,
                "headers": {name: self.headers.get(name) for name in HEADERS},
            })
        if self.path == "/slow-first" and self.served == 1:
            time.sleep(FIRST_DELAY)
        if self.path == "/silent-second" and self.served == 2:
            time.sleep(TIMEOUT + 0.5)
            self.close_connection = True
            return
        self.send_response(204)
        if self.path == "/close":
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()

    def log_message(self, *_args):
        pass


@contextmanager
def keep_alive_origin():
    with ThreadingHTTPServer((LOOPBACK, 0), KeepAliveOrigin) as server:
        server.daemon_threads = True
        server.lock = Lock()
        server.connections = []
        server.requests = []
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def exercise_unified_delay(binary, running_service, check_config):
    results = {}
    for label, value in (("true", True), ("false", False), ("string", "true"), ("null", None)):
        results[f"unified-delay-config-{label}"] = check_config(
            binary, json.dumps({"unified-delay": value}),
        )
    for unified in (False, True):
        controller, = available_ports(1)
        config = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "unified-delay": unified, "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), controller):
            deadline = time.monotonic() + 5
            while request(controller, "/proxies/DIRECT")["status"] != 200:
                if time.monotonic() >= deadline:
                    raise TimeoutError("DIRECT did not finish starting")
                time.sleep(0.02)
            for path in ("/slow-first", "/close", "/silent-second"):
                with keep_alive_origin() as origin:
                    url = f"http://{LOOPBACK}:{origin.server_port}{path}"
                    response = request(controller, "/proxies/DIRECT/delay" + delay_query(url, timeout=int(TIMEOUT * 1000)))
                    delay = response["body"].get("delay") if response["status"] == 200 else None
                    with origin.lock:
                        requests = list(origin.requests)
                    results[f"unified-delay-{str(unified).lower()}{path.replace('/', '-')}"] = {
                        "status": response["status"],
                        "fast": delay is not None and 0 < delay < FIRST_DELAY * 1000,
                        "requests": [
                            [entry["connection"], entry["method"], entry["path"]]
                            for entry in requests
                        ],
                        "headers": requests[0]["headers"] | {
                            "Host": requests[0]["headers"]["Host"] == f"{LOOPBACK}:{origin.server_port}",
                        } if requests else None,
                    }
    return results
