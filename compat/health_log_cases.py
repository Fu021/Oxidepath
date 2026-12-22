"""定时健康检查的调试日志，与固定版对比。

`url-test` 组与带健康检查的内联代理集各自定时测速，成员为直连和一个连不上的 SOCKS5 节点，测速地址是回环
HTTP 服务。另有两个引用同一代理集的组：一个的测速地址与代理集相同（忽略），两个使用同一额外地址（第二个
提示已存在）。懒惰模式且无人使用的代理集在到期时跳过检查。比较每轮开始与结束、每个成员检查前后的日志，
检查编号记为 `<id>`，成功的延迟记为 `<delay>`，按集合比较。
"""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
from threading import Thread
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports

LINE = re.compile(
    r'level=debug msg="((?:Start New Health|Finish A Health|Health Check|Skip once health|'
    r'health check url|ignore invalid health)(?:[^"\\]|\\.)*)"'
)
ID = re.compile(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}")


class NoContent(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(204)
        self.end_headers()

    do_GET = do_HEAD

    def log_message(self, *_):
        pass


@contextmanager
def http_origin():
    server = ThreadingHTTPServer((LOOPBACK, 0), NoContent)
    server.daemon_threads = True
    worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    worker.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        worker.join()


def closed_port():
    with socket.socket() as probe:
        probe.bind((LOOPBACK, 0))
        return probe.getsockname()[1]


def health_lines(directory, port):
    text = (Path(directory) / "proxy.log").read_text(encoding="utf-8", errors="replace")
    lines = set()
    for line in LINE.findall(text):
        line = ID.sub("{<id>}", json.loads(f'"{line}"')).replace(f":{port}/", ":<port>/")
        lines.add(re.sub(r"delay: (?!65535 )\d+ ms", "delay: <delay> ms", line))
    return sorted(lines)


def exercise_health_log(binary, running_service):
    with http_origin() as port:
        url = f"http://{LOOPBACK}:{port}/generate_204"
        extra = f"http://{LOOPBACK}:{port}/extra"
        mixed, = available_ports(1)
        down = {"name": "Down", "type": "socks5", "server": LOOPBACK, "port": closed_port()}
        config = {
            "mixed-port": mixed, "log-level": "debug",
            "proxies": [down],
            "proxy-providers": {
                "Checked": {
                    "type": "inline", "payload": [down | {"name": "Inner"}],
                    "health-check": {"enable": True, "url": url, "interval": 1, "lazy": False},
                },
                "Lazy": {
                    "type": "inline", "payload": [down | {"name": "Idle"}],
                    "health-check": {"enable": True, "url": url, "interval": 1, "lazy": True},
                },
            },
            "proxy-groups": [
                {"name": "Auto", "type": "url-test", "proxies": ["DIRECT", "Down"], "url": url,
                 "interval": 1, "lazy": False},
                {"name": "Same", "type": "fallback", "use": ["Checked"], "url": url, "interval": 1},
                {"name": "Extra", "type": "fallback", "use": ["Checked"], "url": extra, "interval": 1},
                {"name": "ExtraAgain", "type": "fallback", "use": ["Checked"], "url": extra, "interval": 1},
                {"name": "LazyGroup", "type": "select", "use": ["Lazy"]},
            ],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), mixed) as directory:
            time.sleep(2.5)
            lines = health_lines(directory, port)
    return {"health-log": lines}
