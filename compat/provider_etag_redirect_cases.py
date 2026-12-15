from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
from threading import Lock, Thread

from controller_cases import AUTH, LOOPBACK, SECRET, TIMEOUT, request
import time
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream


class RecorderServer:
    def __init__(self, handler_fn, host=LOOPBACK):
        self._handler_fn = handler_fn
        self.host = host
        self.lock = Lock()
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with outer.lock:
                    outer.requests.append((self.path, hdrs))
                status, resp_headers, body = outer._handler_fn(self.path, hdrs)
                self.send_response(status)
                for k, v in resp_headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        self.server = ThreadingHTTPServer((host, 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=TIMEOUT)

    def pop_requests(self):
        with self.lock:
            items = list(self.requests)
            self.requests.clear()
            return items


def _wait_ctl(port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if request(port, "/configs", headers=AUTH)["status"] == 200:
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise TimeoutError(f"controller {port} did not become ready")


def _put_ok(controller_port, path):
    response = request(controller_port, path, method="PUT", headers=AUTH)
    return response["status"]


def exercise_provider_etag_and_redirects(binary, running_service):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as ready,
        stream_origin() as origin_a,
        stream_origin() as origin_b,
    ):
        home = Path(temporary) / "home"
        home.mkdir()

        rule_body_v1 = b"payload:\n  - 'DOMAIN,blocked-v1.test'\n"
        rule_body_v2 = b"payload:\n  - 'DOMAIN,blocked-v2.test'\n"
        rule_state = {"version": 1}

        def handle_rules(path, hdrs):
            if path == "/rules.yaml":
                if rule_state["version"] == 1:
                    if hdrs.get("if-none-match") == '"r-v1"':
                        return 304, {"ETag": '"r-v1"'}, b""
                    return 200, {"ETag": '"r-v1"'}, rule_body_v1
                if hdrs.get("if-none-match") == '"r-v2"':
                    return 304, {"ETag": '"r-v2"'}, b""
                return 200, {"ETag": '"r-v2"'}, rule_body_v2
            if path == "/redir-1":
                return 301, {"Location": "/redir-2"}, b""
            if path == "/redir-2":
                return 302, {"Location": "redir-3"}, b""
            if path == "/redir-3":
                return 307, {"Location": "/redir-4"}, b""
            if path == "/redir-4":
                return 308, {"Location": "/redir-final"}, b""
            if path == "/redir-final":
                return 200, {}, b"payload:\n  - 'DOMAIN,redir-ok.test'\n"
            if path.startswith("/loop/"):
                n = int(path.split("/")[-1])
                if n >= 12:
                    return 200, {}, b"payload:\n  - 'DOMAIN,loop-ok.test'\n"
                return 302, {"Location": f"/loop/{n + 1}"}, b""
            return 404, {}, b""

        proxy_body_v1 = json.dumps({
            "proxies": [
                {"name": "node-v1", "type": "direct"},
            ]
        }).encode()
        proxy_body_v2 = json.dumps({
            "proxies": [
                {"name": "node-v2", "type": "direct"},
            ]
        }).encode()
        proxy_state = {"version": 1}

        def handle_cross_target(path, hdrs):
            if path == "/cross-final":
                return 200, {}, b"payload:\n  - 'DOMAIN,cross-ok.test'\n"
            if path == "/proxies.yaml":
                if proxy_state["version"] == 1:
                    if hdrs.get("if-none-match") == '"p-v1"':
                        return 304, {"ETag": '"p-v1"'}, b""
                    return 200, {"ETag": '"p-v1"'}, proxy_body_v1
                if hdrs.get("if-none-match") == '"p-v2"':
                    return 304, {"ETag": '"p-v2"'}, b""
                return 200, {"ETag": '"p-v2"'}, proxy_body_v2
            return 404, {}, b""

        def handle_cross_host_target(path, hdrs):
            if path == "/cross-host-final":
                return 200, {}, b"payload:\n  - 'DOMAIN,cross-host-ok.test'\n"
            return 404, {}, b""

        with (
            RecorderServer(handle_rules) as srv_a,
            RecorderServer(handle_cross_target) as srv_b,
            RecorderServer(handle_cross_host_target, host="127.0.0.2") as srv_d,
        ):
            def handle_cross_front(path, hdrs):
                if path == "/cross-start":
                    return 302, {"Location": f"http://{LOOPBACK}:{srv_b.port}/cross-final"}, b""
                if path == "/cross-host-start":
                    return 302, {"Location": f"http://127.0.0.2:{srv_d.port}/cross-host-final"}, b""
                return 404, {}, b""

            with RecorderServer(handle_cross_front) as srv_c:
                # 1. Rule & proxy provider persistent ETag across restart + tamper + delete + etag-support: false
                proxy_port, ctl_port = available_ports(2)
                def make_cfg(etag_support=True):
                    return {
                        "mixed-port": proxy_port,
                        "external-controller": f"{LOOPBACK}:{ctl_port}",
                        "secret": SECRET,
                        "etag-support": etag_support,
                        "hosts": {
                            "blocked-v1.test": LOOPBACK,
                            "blocked-v2.test": LOOPBACK,
                            "allowed.test": LOOPBACK,
                        },
                        "proxy-providers": {
                            "nodes": {
                                "type": "http",
                                "url": f"http://{LOOPBACK}:{srv_b.port}/proxies.yaml",
                                "path": "./cache-proxies.yaml",
                                "interval": 3600,
                            },
                        },
                        "proxy-groups": [
                            {"name": "Group", "type": "select", "use": ["nodes"]},
                        ],
                        "rule-providers": {
                            "remote": {
                                "type": "http",
                                "behavior": "classical",
                                "url": f"http://{LOOPBACK}:{srv_a.port}/rules.yaml",
                                "path": "./cache-rules.yaml",
                                "interval": 3600,
                            },
                        },
                        "rules": [
                            f"DST-PORT,{ready},DIRECT",
                            "RULE-SET,remote,REJECT",
                            "MATCH,Group",
                        ],
                    }

                # First boot: cold fetch populates cache + persistent ETag
                with running_service(binary, json.dumps(make_cfg(True)), proxy_port, directory=home):
                    wait_for_stream(proxy_port, ready)
                    _wait_ctl(ctl_port)
                    boot1_rule_reqs = srv_a.pop_requests()
                    boot1_proxy_reqs = srv_b.pop_requests()
                    results["etag-persist-boot1-rule-fetched"] = len(boot1_rule_reqs) == 1
                    results["etag-persist-boot1-proxy-fetched"] = len(boot1_proxy_reqs) == 1
                    results["etag-persist-boot1-blocked"] = not stream_probe(proxy_port, "blocked-v1.test", origin_a, b"r1")
                    results["etag-persist-boot1-allowed"] = stream_probe(proxy_port, "allowed.test", origin_a, b"ok1")

                # Second boot: reuse home dir, PUT refresh must send persisted If-None-Match and handle 304
                with running_service(binary, json.dumps(make_cfg(True)), proxy_port, directory=home):
                    wait_for_stream(proxy_port, ready)
                    _wait_ctl(ctl_port)
                    boot2_init_rule = srv_a.pop_requests()
                    boot2_init_proxy = srv_b.pop_requests()
                    results["etag-persist-boot2-uses-cache"] = [len(boot2_init_rule), len(boot2_init_proxy)]

                    st_rule = _put_ok(ctl_port, "/providers/rules/remote")
                    reqs_rule = srv_a.pop_requests()
                    st_proxy = _put_ok(ctl_port, "/providers/proxies/nodes")
                    reqs_proxy = srv_b.pop_requests()
                    results["etag-persist-restart-rule-if-none-match"] = [
                        st_rule,
                        reqs_rule[-1][1].get("if-none-match") if reqs_rule else None,
                    ]
                    results["etag-persist-restart-proxy-if-none-match"] = [
                        st_proxy,
                        reqs_proxy[-1][1].get("if-none-match") if reqs_proxy else None,
                    ]
                    results["etag-persist-restart-still-works"] = [
                        not stream_probe(proxy_port, "blocked-v1.test", origin_a, b"r2"),
                        stream_probe(proxy_port, "allowed.test", origin_a, b"ok2"),
                    ]

                # Tamper rule cache file so disk hash no longer matches persisted ETag -> must NOT send If-None-Match
                (home / "cache-rules.yaml").write_text("payload:\n  - 'DOMAIN,tampered.test'\n", encoding="utf-8")
                rule_state["version"] = 2
                with running_service(binary, json.dumps(make_cfg(True)), proxy_port, directory=home):
                    wait_for_stream(proxy_port, ready)
                    _wait_ctl(ctl_port)
                    srv_a.pop_requests()
                    st_tamper = _put_ok(ctl_port, "/providers/rules/remote")
                    reqs_tamper = srv_a.pop_requests()
                    results["etag-persist-tampered-skips-if-none-match"] = [
                        st_tamper,
                        reqs_tamper[-1][1].get("if-none-match") if reqs_tamper else "missing",
                    ]
                    results["etag-persist-tampered-refreshed"] = [
                        stream_probe(proxy_port, "blocked-v1.test", origin_a, b"v1-unblocked"),
                        not stream_probe(proxy_port, "blocked-v2.test", origin_a, b"v2-blocked"),
                    ]

                    # Delete proxy cache file while running -> PUT must NOT send If-None-Match and updates to v2
                    (home / "cache-proxies.yaml").unlink()
                    proxy_state["version"] = 2
                    srv_b.pop_requests()
                    st_del = _put_ok(ctl_port, "/providers/proxies/nodes")
                    reqs_del = srv_b.pop_requests()
                    proxies_resp = request(ctl_port, "/providers/proxies/nodes", headers=AUTH)
                    proxy_names = [p["name"] for p in proxies_resp["body"].get("proxies", [])]
                    results["etag-persist-deleted-proxy-cache"] = [
                        st_del,
                        reqs_del[-1][1].get("if-none-match") if reqs_del else "missing",
                        proxy_names,
                    ]

                # Boot with etag-support: false -> must NOT send If-None-Match even with matching cache
                with running_service(binary, json.dumps(make_cfg(False)), proxy_port, directory=home):
                    wait_for_stream(proxy_port, ready)
                    _wait_ctl(ctl_port)
                    srv_a.pop_requests()
                    st_off = _put_ok(ctl_port, "/providers/rules/remote")
                    reqs_off = srv_a.pop_requests()
                    results["etag-persist-disabled-skips-if-none-match"] = [
                        st_off,
                        reqs_off[-1][1].get("if-none-match") if reqs_off else "missing",
                    ]

                # Delete rule cache before boot -> cold fetch without If-None-Match
                (home / "cache-rules.yaml").unlink()
                srv_a.pop_requests()
                with running_service(binary, json.dumps(make_cfg(True)), proxy_port, directory=home):
                    wait_for_stream(proxy_port, ready)
                    _wait_ctl(ctl_port)
                    reqs_missing = srv_a.pop_requests()
                    results["etag-persist-missing-cache-on-boot"] = [
                        len(reqs_missing),
                        reqs_missing[-1][1].get("if-none-match") if reqs_missing else "missing",
                    ]

                # 2. HTTP redirects: 301->302->307->308 chain, same-host port change, cross-host strip, >10 hops fails
                redir_home = Path(temporary) / "redir"
                redir_home.mkdir()
                proxy_port2, ctl_port2 = available_ports(2)
                srv_a.pop_requests()
                srv_b.pop_requests()
                srv_c.pop_requests()
                srv_d.pop_requests()
                redir_cfg = {
                    "mixed-port": proxy_port2,
                    "external-controller": f"{LOOPBACK}:{ctl_port2}",
                    "secret": SECRET,
                    "hosts": {
                        "redir-ok.test": LOOPBACK,
                        "cross-ok.test": LOOPBACK,
                        "cross-host-ok.test": LOOPBACK,
                        "other.test": LOOPBACK,
                    },
                    "rule-providers": {
                        "chain": {
                            "type": "http",
                            "behavior": "classical",
                            "url": f"http://{LOOPBACK}:{srv_a.port}/redir-1",
                            "path": "./chain.yaml",
                            "header": {
                                "Authorization": ["Bearer same-secret"],
                                "Cookie": ["sid=same"],
                                "X-Trace": ["keep-me"],
                            },
                        },
                        "cross": {
                            "type": "http",
                            "behavior": "classical",
                            "url": f"http://{LOOPBACK}:{srv_c.port}/cross-start",
                            "path": "./cross.yaml",
                            "header": {
                                "Authorization": ["Bearer cross-secret"],
                                "Cookie": ["sid=cross"],
                                "X-Trace": ["keep-cross"],
                            },
                        },
                        "crosshost": {
                            "type": "http",
                            "behavior": "classical",
                            "url": f"http://{LOOPBACK}:{srv_c.port}/cross-host-start",
                            "path": "./cross-host.yaml",
                            "header": {
                                "Authorization": ["Bearer host-secret"],
                                "Cookie": ["sid=host"],
                                "X-Trace": ["keep-host"],
                            },
                        },
                        "loop": {
                            "type": "http",
                            "behavior": "classical",
                            "url": f"http://{LOOPBACK}:{srv_a.port}/loop/1",
                            "path": "./loop.yaml",
                            "payload": ["DOMAIN,fallback.test"],
                        },
                    },
                    "rules": [
                        f"DST-PORT,{ready},DIRECT",
                        "RULE-SET,chain,REJECT",
                        "RULE-SET,cross,REJECT",
                        "RULE-SET,crosshost,REJECT",
                        "MATCH,DIRECT",
                    ],
                }
                with running_service(binary, json.dumps(redir_cfg), proxy_port2, directory=redir_home):
                    wait_for_stream(proxy_port2, ready)
                    _wait_ctl(ctl_port2)
                    a_reqs = srv_a.pop_requests()
                    b_reqs = srv_b.pop_requests()
                    d_reqs = srv_d.pop_requests()
                    final_same = [h for p, h in a_reqs if p == "/redir-final"]
                    final_cross = [h for p, h in b_reqs if p == "/cross-final"]
                    final_cross_host = [h for p, h in d_reqs if p == "/cross-host-final"]
                    loop_paths = [p for p, _ in a_reqs if p.startswith("/loop/")]
                    results["provider-redirect-same-origin-chain"] = [
                        not stream_probe(proxy_port2, "redir-ok.test", origin_b, b"c1"),
                        stream_probe(proxy_port2, "other.test", origin_b, b"c2"),
                        final_same[-1].get("authorization") if final_same else None,
                        final_same[-1].get("cookie") if final_same else None,
                        final_same[-1].get("x-trace") if final_same else None,
                    ]
                    results["provider-redirect-same-host-port-change"] = [
                        not stream_probe(proxy_port2, "cross-ok.test", origin_b, b"x1"),
                        final_cross[-1].get("authorization") if final_cross else "missing",
                        final_cross[-1].get("cookie") if final_cross else "missing",
                        final_cross[-1].get("x-trace") if final_cross else None,
                    ]
                    results["provider-redirect-cross-host-strips-sensitive"] = [
                        not stream_probe(proxy_port2, "cross-host-ok.test", origin_b, b"x2"),
                        final_cross_host[-1].get("authorization") if final_cross_host else "missing",
                        final_cross_host[-1].get("cookie") if final_cross_host else "missing",
                        final_cross_host[-1].get("x-trace") if final_cross_host else None,
                    ]
                    loop_put = _put_ok(ctl_port2, "/providers/rules/loop")
                    results["provider-redirect-loop-rejected"] = [
                        len(loop_paths) <= 11,
                        loop_put >= 400,
                    ]
    return results
