"""代理订阅与规则订阅定时刷新、文件变化时写到标准输出的 `[Provider]` 日志，与固定版对比。

HTTP 订阅覆盖内容不变（`debug`）、内容变化、返回 404，本地缓存早于更新间隔时的强制刷新，以及首次下载失败后
按退避间隔重试；文件订阅覆盖内容变化与改成无法解析的内容。刷新次数取决于计时，所以只比较去重并排序后的日志行。
"""

from contextlib import contextmanager
import http.server
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports

LOG_LINE = re.compile(r'level=(\w+) msg=("(?:[^"\\]|\\.)*"|\S*)')
PROXY = "proxies:\n  - {name: %s, type: socks5, server: 127.0.0.1, port: 1}\n"
RULES = "payload:\n  - DOMAIN,%s.test\n"


@contextmanager
def provider_origin():
    served = {"count": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            served["count"] += 1
            body = {
                "/same": PROXY % "same",
                "/change": PROXY % f"change{served['count']}",
                "/rules-same": RULES % "same",
                "/rules-change": RULES % f"change{served['count']}",
            }.get(self.path)
            if body is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = body.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{LOOPBACK}:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def provider_log(directory, origin):
    lines = set()
    for raw in (Path(directory) / "proxy.log").read_text(encoding="utf-8", errors="replace").splitlines():
        match = LOG_LINE.search(raw)
        if not match:
            continue
        message = json.loads(match[2]) if match[2].startswith('"') else match[2]
        if "rovider" in message and "compatible provider" not in message:
            lines.add(f"{match[1]} {message.replace(origin, '<origin>')}")
    return sorted(lines)


def exercise_provider_log(binary, running_service):
    with provider_origin() as origin, tempfile.TemporaryDirectory() as raw_directory:
        directory = Path(raw_directory)
        (directory / "p").mkdir()

        def seed(name, text, *, stale=False):
            path = directory / "p" / name
            path.write_text(text, encoding="utf-8")
            if stale:
                past = time.time() - 3600
                os.utime(path, (past, past))

        seed("stale.yaml", PROXY % "same", stale=True)
        seed("missing.yaml", PROXY % "missing", stale=True)
        seed("local.yaml", PROXY % "local")
        seed("rules-stale.yaml", RULES % "same", stale=True)
        seed("rules-local.yaml", RULES % "local")
        port, = available_ports(1)
        health = {"enable": False}

        def http_provider(path, url, interval, **extra):
            return {"type": "http", "url": f"{origin}{url}", "interval": interval,
                    "path": f"./p/{path}", **extra}

        config = {
            "mixed-port": port,
            "log-level": "debug",
            "proxy-providers": {
                "same": http_provider("same.yaml", "/same", 1, **{"health-check": health}),
                "change": http_provider("change.yaml", "/change", 1, **{"health-check": health}),
                "stale": http_provider("stale.yaml", "/same", 1000, **{"health-check": health}),
                "missing": http_provider("missing.yaml", "/missing", 1, **{"health-check": health}),
                "absent": http_provider("absent.yaml", "/absent", 1, **{"health-check": health}),
                "local": {"type": "file", "path": "./p/local.yaml", "health-check": health},
            },
            "rule-providers": {
                "rules-same": http_provider("rules-same.yaml", "/rules-same", 1, behavior="classical"),
                "rules-change": http_provider("rules-change.yaml", "/rules-change", 1, behavior="classical"),
                "rules-stale": http_provider("rules-stale.yaml", "/rules-same", 1000, behavior="classical"),
                "rules-local": {"type": "file", "behavior": "classical", "path": "./p/rules-local.yaml"},
            },
            "proxy-groups": [{"name": "G", "type": "select",
                              "use": ["same", "change", "stale", "missing", "absent", "local"]}],
            "rules": [*(f"RULE-SET,{name},G" for name in ("rules-same", "rules-change", "rules-stale",
                                                         "rules-local")), "MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), port, directory=directory):
            time.sleep(2.5)
            seed("local.yaml", PROXY % "local2")
            seed("rules-local.yaml", RULES % "local2")
            time.sleep(1.5)
            seed("local.yaml", "proxies: [bogus\n")
            time.sleep(1.5)
        return {"provider-log-refresh": provider_log(directory, origin)}


def exercise_provider_file_modes(binary, running_service):
    """订阅缓存按 0666 减 umask 创建、缺失的目录按 0755 创建，覆盖已有文件时保留原权限。"""
    with provider_origin() as origin, tempfile.TemporaryDirectory() as raw_directory:
        directory = Path(raw_directory)
        kept = directory / "kept.yaml"
        kept.write_text("proxies: [bogus\n", encoding="utf-8")
        kept.chmod(0o600)
        port, = available_ports(1)
        health = {"enable": False}
        config = {
            "mixed-port": port,
            "proxy-providers": {
                "hashed": {"type": "http", "url": f"{origin}/same", "health-check": health},
                "nested": {"type": "http", "url": f"{origin}/same", "path": "./a/b/nested.yaml",
                           "health-check": health},
                "kept": {"type": "http", "url": f"{origin}/same", "path": "./kept.yaml", "health-check": health},
            },
            "rule-providers": {
                "rules": {"type": "http", "behavior": "classical", "url": f"{origin}/rules-same"},
            },
            "proxy-groups": [{"name": "G", "type": "select", "use": ["hashed", "nested", "kept"]}],
            "rules": ["RULE-SET,rules,G", "MATCH,DIRECT"],
        }
        umask = os.umask(0o022)
        os.umask(umask)
        with running_service(binary, json.dumps(config), port, directory=directory):
            time.sleep(1)
        modes = {}
        for path in sorted(directory.rglob("*")):
            name = path.relative_to(directory).as_posix()
            if name.startswith(("proxies/", "rules/")):
                name = name.split("/")[0] + "/<hash>"
            if name in ("proxies", "rules", "a", "a/b", "a/b/nested.yaml", "kept.yaml",
                        "proxies/<hash>", "rules/<hash>"):
                mode = path.stat().st_mode & 0o777
                modes[name] = next(
                    (f"{oct(base)} &^ umask" for base in (0o666, 0o755, 0o644) if mode == base & ~umask),
                    oct(mode),
                )
        return {"provider-file-modes": modes}
