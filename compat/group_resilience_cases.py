"""Observe proxy-group config fields, fallback/url-test fixed lifecycle, and onDialFailed checks."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import threading
import time

from controller_cases import LOOPBACK, SECRET, request as controller_request
from reload_cases import available_ports, wait_for_controller

PAYLOAD = b"oxidepath\x00\xff\r\n"
REPLY = b"origin\x00" + PAYLOAD


class ModeHttpRelay:
    """Minimal HTTP CONNECT relay supporting ok / fail-502 / closed listener modes."""

    def __init__(self, mode="ok"):
        self.mode = mode
        self.connect_hits = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = None
        self.port = None
        self._thread = None
        self.start()

    def start(self):
        if self._sock is not None:
            return
        self._stop.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((LOOPBACK, self.port or 0))
        self.port = sock.getsockname()[1]
        sock.listen(64)
        sock.settimeout(0.05)
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop_listener(self):
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(2)
            self._thread = None

    def close(self):
        self.stop_listener()

    def _serve(self):
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(3)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, rest = data.split(b"\r\n\r\n", 1)
            first = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = first.split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                return
            with self._lock:
                self.connect_hits += 1
                mode = self.mode
            if mode == "fail":
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            host, port_s = parts[1].rsplit(":", 1)
            upstream = socket.create_connection((host, int(port_s)), timeout=3)
            try:
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)

                def pipe(src, dst):
                    try:
                        while True:
                            buf = src.recv(4096)
                            if not buf:
                                break
                            dst.sendall(buf)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t1 = threading.Thread(target=pipe, args=(conn, upstream), daemon=True)
                t2 = threading.Thread(target=pipe, args=(upstream, conn), daemon=True)
                t1.start()
                t2.start()
                t1.join(3)
                t2.join(3)
            finally:
                upstream.close()
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


@contextmanager
def probe_server():
    state = {"status": 204, "hits": {}}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _respond(self):
            path = self.path
            state["hits"][path] = state["hits"].get(path, 0) + 1
            self.send_response(state["status"])
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_HEAD = _respond
        do_GET = _respond

    srv = ThreadingHTTPServer((LOOPBACK, 0), Handler)
    worker = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
    worker.start()
    try:
        yield srv.server_address[1], state
    finally:
        srv.shutdown()
        srv.server_close()
        worker.join(2)


def _try_connect(proxy_port, target_port, timeout=6.0):
    try:
        with socket.create_connection((LOOPBACK, proxy_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            req = (
                f"CONNECT {LOOPBACK}:{target_port} HTTP/1.1\r\n"
                f"Host: {LOOPBACK}:{target_port}\r\n\r\n"
            ).encode()
            sock.sendall(req)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(1024)
                if not chunk:
                    return False
                head += chunk
            if not head.startswith(b"HTTP/1.1 200"):
                return False
            sock.sendall(PAYLOAD)
            sock.shutdown(socket.SHUT_WR)
            buf = b""
            while len(buf) < len(REPLY):
                chunk = sock.recv(1024)
                if not chunk:
                    return False
                buf += chunk
            return buf == REPLY
    except Exception:
        return False


def _wait_until(predicate, timeout=3.0, step=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(step)
    return predicate()


def exercise_group_resilience(binary, running_service, check_config, echo_origin):
    results = {}

    # 1. Config fields: max-failed-times, removed routing-mark / interface-name
    for label, extra_group in (
        ("max-failed-times", {"max-failed-times": 2}),
        ("removed-routing-mark", {"routing-mark": 100}),
        ("removed-interface-name", {"interface-name": "lo"}),
    ):
        cfg = {
            "proxies": [{"name": "P1", "type": "direct"}],
            "proxy-groups": [{"name": "G", "type": "fallback", "proxies": ["P1"], **extra_group}],
            "rules": ["MATCH,G"],
        }
        results[f"group-cfg-{label}"] = check_config(binary, json.dumps(cfg))

    # 2. Fallback fixed selection expiry + PUT probing dead member
    with probe_server() as (probe_port, _):
        p1, p2 = ModeHttpRelay(), ModeHttpRelay()
        try:
            mixed, ctrl = available_ports(2)
            cfg = {
                "mixed-port": mixed,
                "external-controller": f"{LOOPBACK}:{ctrl}",
                "secret": SECRET,
                "proxies": [
                    {"name": "P1", "type": "http", "server": LOOPBACK, "port": p1.port},
                    {"name": "P2", "type": "http", "server": LOOPBACK, "port": p2.port},
                ],
                "proxy-groups": [{
                    "name": "FB",
                    "type": "fallback",
                    "proxies": ["P1", "P2"],
                    "url": f"http://{LOOPBACK}:{probe_port}/fb",
                    "interval": 300,
                    "lazy": True,
                    "expected-status": "204",
                }],
                "rules": ["MATCH,FB"],
            }
            with running_service(binary, json.dumps(cfg), mixed):
                wait_for_controller(ctrl)
                controller_request(ctrl, f"/proxies/P1/delay?url=http://{LOOPBACK}:{probe_port}/fb&timeout=2000")
                controller_request(ctrl, f"/proxies/P2/delay?url=http://{LOOPBACK}:{probe_port}/fb&timeout=2000")
                controller_request(ctrl, "/proxies/FB", method="PUT", value={"name": "P2"})
                before = controller_request(ctrl, "/proxies/FB")["body"]

                p2.stop_listener()
                controller_request(ctrl, f"/proxies/P2/delay?url=http://{LOOPBACK}:{probe_port}/fb&timeout=1000")
                after_dead = controller_request(ctrl, "/proxies/FB")["body"]

                p2.start()
                controller_request(ctrl, f"/proxies/P2/delay?url=http://{LOOPBACK}:{probe_port}/fb&timeout=2000")
                after_revive = controller_request(ctrl, "/proxies/FB")["body"]

                p2.stop_listener()
                controller_request(ctrl, f"/proxies/P2/delay?url=http://{LOOPBACK}:{probe_port}/fb&timeout=1000")
                p2_dead_flag = controller_request(ctrl, "/proxies/P2")["body"]["alive"]
                p2.start()
                put_res = controller_request(ctrl, "/proxies/FB", method="PUT", value={"name": "P2"})
                after_put_revived = controller_request(ctrl, "/proxies/FB")["body"]
                p2_alive_after_put = controller_request(ctrl, "/proxies/P2")["body"]["alive"]

                results["group-fallback-fixed-lifecycle"] = {
                    "before": {"now": before["now"], "fixed": before.get("fixed")},
                    "after-dead": {"now": after_dead["now"], "fixed": after_dead.get("fixed")},
                    "after-revive": {"now": after_revive["now"], "fixed": after_revive.get("fixed")},
                    "p2-dead-before-put": p2_dead_flag,
                    "put-status": put_res["status"],
                    "after-put-revived": {
                        "now": after_put_revived["now"],
                        "fixed": after_put_revived.get("fixed"),
                    },
                    "p2-alive-after-put": p2_alive_after_put,
                }
        finally:
            p1.close()
            p2.close()

    # 3. URLTest keeps fixed when dead until DELETE
    with probe_server() as (probe_port, _):
        p1, p2 = ModeHttpRelay(), ModeHttpRelay()
        try:
            mixed, ctrl = available_ports(2)
            cfg = {
                "mixed-port": mixed,
                "external-controller": f"{LOOPBACK}:{ctrl}",
                "secret": SECRET,
                "proxies": [
                    {"name": "P1", "type": "http", "server": LOOPBACK, "port": p1.port},
                    {"name": "P2", "type": "http", "server": LOOPBACK, "port": p2.port},
                ],
                "proxy-groups": [{
                    "name": "UT",
                    "type": "url-test",
                    "proxies": ["P1", "P2"],
                    "url": f"http://{LOOPBACK}:{probe_port}/ut",
                    "interval": 300,
                    "lazy": True,
                }],
                "rules": ["MATCH,UT"],
            }
            with running_service(binary, json.dumps(cfg), mixed):
                wait_for_controller(ctrl)
                controller_request(ctrl, f"/proxies/P1/delay?url=http://{LOOPBACK}:{probe_port}/ut&timeout=2000")
                controller_request(ctrl, f"/proxies/P2/delay?url=http://{LOOPBACK}:{probe_port}/ut&timeout=2000")
                controller_request(ctrl, "/proxies/UT", method="PUT", value={"name": "P2"})
                fixed_ok = controller_request(ctrl, "/proxies/UT")["body"]
                p2.stop_listener()
                controller_request(ctrl, f"/proxies/P2/delay?url=http://{LOOPBACK}:{probe_port}/ut&timeout=1000")
                after_dead = controller_request(ctrl, "/proxies/UT")["body"]
                del_res = controller_request(ctrl, "/proxies/UT", method="DELETE")
                after_del = controller_request(ctrl, "/proxies/UT")["body"]
                results["group-urltest-fixed-and-delete"] = {
                    "fixed-ok": {"now": fixed_ok["now"], "fixed": fixed_ok.get("fixed")},
                    "after-dead": {"now": after_dead["now"], "fixed": after_dead.get("fixed")},
                    "delete-status": del_res["status"],
                    "after-del": {"now": after_del["now"], "fixed": after_del.get("fixed")},
                }
        finally:
            p1.close()
            p2.close()

    # 4. onDialFailed: connection refused triggers immediate health check on Fallback, URLTest, LoadBalance
    for kind in ("fallback", "url-test", "load-balance"):
        with probe_server() as (probe_port, probe_state), echo_origin() as origin:
            p1, p2 = ModeHttpRelay(), ModeHttpRelay()
            try:
                mixed, ctrl = available_ports(2)
                group = {
                    "name": "G",
                    "type": kind,
                    "proxies": ["P1", "P2"],
                    "url": f"http://{LOOPBACK}:{probe_port}/hc",
                    "interval": 300,
                    "lazy": False,
                    "expected-status": "204",
                }
                if kind == "load-balance":
                    group["strategy"] = "round-robin"
                cfg = {
                    "mixed-port": mixed,
                    "external-controller": f"{LOOPBACK}:{ctrl}",
                    "secret": SECRET,
                    "proxies": [
                        {"name": "P1", "type": "http", "server": LOOPBACK, "port": p1.port},
                        {"name": "P2", "type": "http", "server": LOOPBACK, "port": p2.port},
                    ],
                    "proxy-groups": [group],
                    "rules": ["MATCH,G"],
                }
                with running_service(binary, json.dumps(cfg), mixed):
                    wait_for_controller(ctrl)
                    _wait_until(lambda: probe_state["hits"].get("/hc", 0) >= 2, timeout=3.0)
                    _wait_until(
                        lambda: controller_request(ctrl, "/proxies/P1")["body"]["alive"]
                        and controller_request(ctrl, "/proxies/P2")["body"]["alive"],
                        timeout=3.0,
                    )
                    time.sleep(1.15)
                    if kind == "url-test":
                        target_name = controller_request(ctrl, "/proxies/G")["body"]["now"]
                    else:
                        target_name = "P1"
                    target_relay = p1 if target_name == "P1" else p2
                    other_relay = p2 if target_name == "P1" else p1
                    other_name = "P2" if target_name == "P1" else "P1"

                    warm_ok = _try_connect(mixed, origin.server_address[1])
                    hits_before = probe_state["hits"].get("/hc", 0)
                    target_relay.stop_listener()
                    attempts = 2 if kind == "load-balance" else 1
                    for _ in range(attempts):
                        _try_connect(mixed, origin.server_address[1])
                    target_dead = _wait_until(
                        lambda: not controller_request(ctrl, f"/proxies/{target_name}")["body"]["alive"],
                        timeout=3.0,
                    )
                    hits_after = probe_state["hits"].get("/hc", 0)
                    other_before = other_relay.connect_hits
                    followup = [_try_connect(mixed, origin.server_address[1]) for _ in range(3)]
                    g_now = controller_request(ctrl, "/proxies/G")["body"].get("now")
                    results[f"group-on-dial-failed-refused-{kind}"] = {
                        "warm-ok": warm_ok,
                        "hc-triggered": hits_after > hits_before,
                        "target-dead": target_dead,
                        "followup-all-ok": all(followup),
                        "other-handled-followup": (other_relay.connect_hits - other_before) == 3,
                        "switched-to-other": (g_now == other_name) if kind != "load-balance" else (g_now is None),
                    }
            finally:
                p1.close()
                p2.close()

    # 5. onDialFailed: non-refused error obeys max-failed-times threshold (low=2 triggers, high=50 does not)
    for label, threshold in (("low-triggers", 2), ("high-skips", 50)):
        with probe_server() as (probe_port, probe_state), echo_origin() as origin:
            p1, p2 = ModeHttpRelay(), ModeHttpRelay()
            try:
                mixed, ctrl = available_ports(2)
                cfg = {
                    "mixed-port": mixed,
                    "external-controller": f"{LOOPBACK}:{ctrl}",
                    "secret": SECRET,
                    "proxies": [
                        {"name": "P1", "type": "http", "server": LOOPBACK, "port": p1.port},
                        {"name": "P2", "type": "http", "server": LOOPBACK, "port": p2.port},
                    ],
                    "proxy-groups": [{
                        "name": "FB",
                        "type": "fallback",
                        "proxies": ["P1", "P2"],
                        "url": f"http://{LOOPBACK}:{probe_port}/mft",
                        "interval": 300,
                        "timeout": 5000,
                        "max-failed-times": threshold,
                        "lazy": False,
                        "expected-status": "204",
                    }],
                    "rules": ["MATCH,FB"],
                }
                with running_service(binary, json.dumps(cfg), mixed) as directory:
                    wait_for_controller(ctrl)
                    _wait_until(lambda: probe_state["hits"].get("/mft", 0) >= 2, timeout=3.0)
                    time.sleep(1.15)
                    warm_ok = _try_connect(mixed, origin.server_address[1])
                    p1.mode = "fail"
                    hits_before = probe_state["hits"].get("/mft", 0)
                    _try_connect(mixed, origin.server_address[1])
                    if threshold <= 2:
                        p1_dead = _wait_until(
                            lambda: not controller_request(ctrl, "/proxies/P1")["body"]["alive"],
                            timeout=3.0,
                        )
                        followup = _try_connect(mixed, origin.server_address[1])
                    else:
                        time.sleep(0.35)
                        p1_dead = not controller_request(ctrl, "/proxies/P1")["body"]["alive"]
                        followup = None
                    hits_after = probe_state["hits"].get("/mft", 0)
                    results[f"group-on-dial-failed-max-failed-times-{label}"] = {
                        "warm-ok": warm_ok,
                        "hc-triggered": hits_after > hits_before,
                        "p1-dead": p1_dead,
                        "now": controller_request(ctrl, "/proxies/FB")["body"]["now"],
                        "followup-ok": followup,
                    }
                    log = (Path(directory) / "proxy.log").read_text(encoding="utf-8")
                    results[f"group-on-dial-failed-max-failed-times-{label}-log"] = sorted({
                        line.split("msg=", 1)[1] for line in log.splitlines()
                        if "activate health check" in line
                    })
            finally:
                p1.close()
                p2.close()

    return results
