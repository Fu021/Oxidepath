from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
from threading import Thread

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream


class _RuleHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"remote-safe.test\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _http_rule_server():
    server = HTTPServer((LOOPBACK, 0), _RuleHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    class Handle:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            server.shutdown()
            server.server_close()

        @property
        def port(self):
            return server.server_address[1]

    return Handle()


def _forwards(proxy_port, host, port):
    try:
        return stream_probe(proxy_port, host, port, b"safe-path-probe")
    except Exception:
        return False


def _check_config(binary, content, environment=None):
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "config.yaml"
        cfg.write_text(content, encoding="utf-8")
        env = dict(os.environ)
        env.pop("SAFE_PATHS", None)
        env.pop("SKIP_SAFE_PATH_CHECK", None)
        if environment:
            env.update(environment)
        res = subprocess.run(
            [str(binary), "-t", "-d", d, "-f", str(cfg)],
            capture_output=True,
            text=True,
            env=env,
        )
        return {"exit": res.returncode}


def exercise_safe_paths(binary, running_service):
    results = {}
    with (
        tempfile.TemporaryDirectory() as ext_a,
        tempfile.TemporaryDirectory() as ext_b,
        tempfile.TemporaryDirectory() as ext_c,
        stream_origin() as ready,
        stream_origin() as origin,
        _http_rule_server() as http_srv,
    ):
        dir_a = Path(ext_a).resolve()
        dir_b = Path(ext_b).resolve()
        dir_c = Path(ext_c).resolve()

        rule_a = dir_a / "domains.txt"
        rule_a.write_text("allowed-a.test\n", encoding="utf-8")
        rule_c = dir_c / "domains.txt"
        rule_c.write_text("denied-c.test\n", encoding="utf-8")
        cache_a = dir_a / "sub" / "remote_cache.txt"

        proxy_b = dir_b / "proxies.yaml"
        proxy_b.write_text(
            json.dumps({"proxies": [{"name": "DirectB", "type": "direct"}]}),
            encoding="utf-8",
        )
        proxy_c = dir_c / "proxies.yaml"
        proxy_c.write_text(
            json.dumps({"proxies": [{"name": "DirectC", "type": "direct"}]}),
            encoding="utf-8",
        )

        cfg_rule_a = {
            "rule-providers": {
                "ext-rule": {"type": "file", "behavior": "domain", "format": "text", "path": str(rule_a)},
            },
            "rules": ["RULE-SET,ext-rule,REJECT", "MATCH,DIRECT"],
        }
        cfg_rule_escape = {
            "rule-providers": {
                "esc": {"type": "file", "behavior": "domain", "format": "text", "path": "../outside.txt"},
            },
            "rules": ["RULE-SET,esc,REJECT", "MATCH,DIRECT"],
        }
        cfg_proxy_b = {
            "proxy-providers": {
                "ext-proxy": {"type": "file", "path": str(proxy_b)},
            },
            "proxy-groups": [{"name": "G", "type": "select", "use": ["ext-proxy"]}],
            "rules": ["MATCH,G"],
        }
        cfg_rule_c = {
            "rule-providers": {
                "c-rule": {"type": "file", "behavior": "domain", "format": "text", "path": str(rule_c)},
            },
            "rules": ["RULE-SET,c-rule,REJECT", "MATCH,DIRECT"],
        }
        cfg_proxy_c = {
            "proxy-providers": {
                "c-proxy": {"type": "file", "path": str(proxy_c)},
            },
            "proxy-groups": [{"name": "G", "type": "select", "use": ["c-proxy"]}],
            "rules": ["MATCH,G"],
        }

        safe_env = {"SAFE_PATHS": f"{dir_a}{os.pathsep}{dir_b}"}
        skip_true = {"SKIP_SAFE_PATH_CHECK": "true"}
        skip_false = {"SKIP_SAFE_PATH_CHECK": "false"}

        # 1. Config checks without SAFE_PATHS -> rejected
        results["safe-paths-cfg-default-rule-outside"] = _check_config(binary, json.dumps(cfg_rule_a))
        results["safe-paths-cfg-default-rule-escape"] = _check_config(binary, json.dumps(cfg_rule_escape))
        results["safe-paths-cfg-default-proxy-outside"] = _check_config(binary, json.dumps(cfg_proxy_b))

        # 2. Config checks with SAFE_PATHS -> allowed_a & allowed_b pass, denied_c fails
        results["safe-paths-cfg-allowed-rule"] = _check_config(binary, json.dumps(cfg_rule_a), environment=safe_env)
        results["safe-paths-cfg-allowed-proxy"] = _check_config(binary, json.dumps(cfg_proxy_b), environment=safe_env)
        results["safe-paths-cfg-denied-rule"] = _check_config(binary, json.dumps(cfg_rule_c), environment=safe_env)
        results["safe-paths-cfg-denied-proxy"] = _check_config(binary, json.dumps(cfg_proxy_c), environment=safe_env)

        # 3. Config checks with SKIP_SAFE_PATH_CHECK
        results["safe-paths-cfg-skip-true-rule"] = _check_config(binary, json.dumps(cfg_rule_c), environment=skip_true)
        results["safe-paths-cfg-skip-true-proxy"] = _check_config(binary, json.dumps(cfg_proxy_c), environment=skip_true)
        results["safe-paths-cfg-skip-false-rule"] = _check_config(binary, json.dumps(cfg_rule_c), environment=skip_false)

        # 4. Runtime verification with SAFE_PATHS: file rule-provider + http rule-provider cache + file proxy-provider
        proxy_port = available_ports(1)[0]
        runtime_cfg = {
            "mixed-port": proxy_port,
            "hosts": {
                "allowed-a.test": LOOPBACK,
                "remote-safe.test": LOOPBACK,
                "normal.test": LOOPBACK,
            },
            "rule-providers": {
                "ext-rule": {"type": "file", "behavior": "domain", "format": "text", "path": str(rule_a)},
                "ext-http": {
                    "type": "http",
                    "behavior": "domain",
                    "format": "text",
                    "url": f"http://{LOOPBACK}:{http_srv.port}/rules.txt",
                    "path": str(cache_a),
                    "interval": 3600,
                },
            },
            "proxy-providers": {
                "ext-proxy": {"type": "file", "path": str(proxy_b)},
            },
            "proxy-groups": [
                {"name": "ExtG", "type": "select", "use": ["ext-proxy"]},
            ],
            "rules": [
                f"DST-PORT,{ready},DIRECT",
                "RULE-SET,ext-rule,REJECT",
                "RULE-SET,ext-http,REJECT",
                "MATCH,ExtG",
            ],
        }
        with running_service(binary, json.dumps(runtime_cfg), proxy_port, environment=safe_env):
            wait_for_stream(proxy_port, ready)
            results["safe-paths-runtime-safe"] = [
                _forwards(proxy_port, "allowed-a.test", origin),
                _forwards(proxy_port, "remote-safe.test", origin),
                stream_probe(proxy_port, "normal.test", origin, b"via-ext-proxy"),
                cache_a.exists() and cache_a.read_text(encoding="utf-8") == "remote-safe.test\n",
            ]

        # 5. Runtime verification with SKIP_SAFE_PATH_CHECK=true
        proxy_port2 = available_ports(1)[0]
        skip_runtime_cfg = {
            "mixed-port": proxy_port2,
            "hosts": {"denied-c.test": LOOPBACK, "ok-c.test": LOOPBACK},
            "rule-providers": {
                "c-rule": {"type": "file", "behavior": "domain", "format": "text", "path": str(rule_c)},
            },
            "proxy-providers": {
                "c-proxy": {"type": "file", "path": str(proxy_c)},
            },
            "proxy-groups": [{"name": "CG", "type": "select", "use": ["c-proxy"]}],
            "rules": [f"DST-PORT,{ready},DIRECT", "RULE-SET,c-rule,REJECT", "MATCH,CG"],
        }
        with running_service(binary, json.dumps(skip_runtime_cfg), proxy_port2, environment=skip_true):
            wait_for_stream(proxy_port2, ready)
            results["safe-paths-runtime-skip"] = [
                _forwards(proxy_port2, "denied-c.test", origin),
                stream_probe(proxy_port2, "ok-c.test", origin, b"via-skip-proxy"),
            ]

    return results
