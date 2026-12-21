"""控制器测速在真实拨号失败时的状态码与错误文案，与固定版对比。

`GET /proxies/{name}/delay` 与 `GET /group/{name}/delay` 测速时，节点端口拒绝连接、源站拒绝连接、
源站不应答直到超时、源站读完请求后断开、状态码不符合 `expected`、测速 URL 无法解析或主机名不存在。
用例记录状态码与 JSON 正文，以及测速后节点的 `alive` 与最近一条历史记录的延迟。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from threading import Thread
from urllib.parse import quote, urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "delay_failure_expected.json"


def origin(behavior):
    """A loopback HTTP origin: `ok`, `status-500`, `close` after the request, or `silent`."""
    listener = socket.create_server((LOOPBACK, 0))

    def serve(connection):
        with connection:
            connection.settimeout(5)
            try:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = connection.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                if behavior == "ok":
                    connection.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                elif behavior == "status-500":
                    connection.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                elif behavior == "silent":
                    connection.recv(4096)
            except OSError:
                pass

    def accept():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            Thread(target=serve, args=(connection,), daemon=True).start()

    Thread(target=accept, daemon=True).start()
    return listener


def exercise(binary):
    from run import running_process

    listeners = {behavior: origin(behavior) for behavior in ("ok", "status-500", "close", "silent")}
    url = {behavior: f"http://{LOOPBACK}:{listener.getsockname()[1]}/" for behavior, listener in listeners.items()}
    controller, closed, socks = available_ports(3)
    config = {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "log-level": "silent",
        "mixed-port": socks,
        "proxies": [
            {"name": "Closed", "type": "socks5", "server": LOOPBACK, "port": closed},
            {"name": "Relay", "type": "socks5", "server": LOOPBACK, "port": socks},
        ],
        "proxy-groups": [
            {"name": "AllClosed", "type": "select", "proxies": ["Closed"]},
            {"name": "Mixed", "type": "select", "proxies": ["Closed", "DIRECT"]},
        ],
        "rules": ["MATCH,DIRECT"],
    }
    cases = {
        "closed-proxy": ("proxies", "Closed", url["ok"], 2000, None),
        "closed-origin": ("proxies", "DIRECT", f"http://{LOOPBACK}:{closed}/", 2000, None),
        "silent-origin": ("proxies", "DIRECT", url["silent"], 600, None),
        "close-origin": ("proxies", "DIRECT", url["close"], 2000, None),
        "status-mismatch": ("proxies", "DIRECT", url["status-500"], 2000, "200"),
        "status-match": ("proxies", "DIRECT", url["status-500"], 2000, "500"),
        "status-default": ("proxies", "DIRECT", url["status-500"], 2000, None),
        "relay-ok": ("proxies", "Relay", url["ok"], 2000, None),
        "bad-url": ("proxies", "DIRECT", "not a url", 2000, None),
        "unknown-host": ("proxies", "DIRECT", "http://nonexistent.invalid/", 2000, None),
        "group-all-closed": ("group", "AllClosed", url["ok"], 2000, None),
        "group-mixed": ("group", "Mixed", url["ok"], 2000, None),
        "group-mismatch": ("group", "Mixed", url["status-500"], 2000, "200"),
    }
    results = {}
    try:
        with running_process(binary, json.dumps(config), socks):
            wait_for_controller(controller)
            for name, (prefix, target, test_url, timeout, expected) in cases.items():
                query = {"url": test_url, "timeout": timeout}
                if expected is not None:
                    query["expected"] = expected
                response = request(controller, f"/{prefix}/{quote(target)}/delay?{urlencode(query)}")
                body = response["body"]
                if prefix == "group" and isinstance(body, dict) and response["status"] == 200:
                    body = {key: value > 0 for key, value in body.items()}
                elif isinstance(body, dict) and "delay" in body:
                    body = {"delay": body["delay"] > 0}
                results[name] = [response["status"], body]
            for proxy in ("Closed", "Relay"):
                view = request(controller, f"/proxies/{proxy}")["body"]
                history = view.get("history") or []
                results[f"{proxy}-state"] = {
                    "alive": view.get("alive"), "last-delay-positive": bool(history and history[-1]["delay"] > 0),
                }
    finally:
        for listener in listeners.values():
            listener.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite delay_failure_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"delay-failure: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
