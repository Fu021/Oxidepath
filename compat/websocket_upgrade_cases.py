"""VLESS、VMess 和 Trojan WebSocket 入站对 HTTP 请求的应答，与固定版对比。

固定版 v1.19.35 起，WebSocket 路径上没有 `Upgrade: websocket` 的请求得到 400 `Bad Request`，不再先写
101；`Upgrade` 的值不区分大小写。用例向三种入站的 WebSocket 路径发送普通 GET、大小写混合的升级请求、
不带 `Sec-WebSocket-Key` 的原始升级请求和错误路径，记录状态行、`Content-Type` 与正文。固定版处理 400 后
保持连接，Oxidepath 关闭连接，二者都不影响记录的字段。
"""

import argparse
import base64
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402
from reload_cases import available_ports  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "websocket_upgrade_expected.json"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
KEY = base64.b64encode(b"oxidepath-ws-key").decode()
REQUESTS = {
    "plain-get": "GET {path} HTTP/1.1\r\nHost: ws.test\r\n\r\n",
    "upgrade-mixed-case": (
        "GET {path} HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: WebSocket\r\n"
        f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {KEY}\r\n\r\n"
    ),
    "upgrade-raw": "GET {path} HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    "upgrade-other": "GET {path} HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
    "wrong-path": (
        "GET /elsewhere HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {KEY}\r\n\r\n"
    ),
}


def response(port, request):
    with socket.create_connection((LOOPBACK, port), timeout=5) as stream:
        stream.sendall(request.encode())
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = stream.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0") or 0)
        stream.settimeout(2)
        while len(body) < length:
            chunk = stream.recv(4096)
            if not chunk:
                break
            body += chunk
        return {
            "status": lines[0] if lines else "",
            "content-type": headers.get("content-type"),
            "upgrade": headers.get("upgrade"),
            "accept": "sec-websocket-accept" in headers,
            "body": body[:length].decode("latin-1") if length else "",
        }


def wait_for_port(port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            socket.create_connection((LOOPBACK, port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"port {port} did not open")


def exercise(binary):
    from run import running_process

    vless, vmess, trojan, mixed = available_ports(4)
    listeners = [
        {"name": "vless", "type": "vless", "listen": LOOPBACK, "port": vless,
         "users": [{"username": "u", "uuid": UUID}], "ws-path": "/vless", "allow-insecure": True},
        {"name": "vmess", "type": "vmess", "listen": LOOPBACK, "port": vmess,
         "users": [{"username": "u", "uuid": UUID, "alterId": 0}], "ws-path": "/vmess"},
        {"name": "trojan", "type": "trojan", "listen": LOOPBACK, "port": trojan,
         "users": [{"username": "u", "password": "pw"}], "ws-path": "/trojan", "allow-insecure": True},
    ]
    config = {"mixed-port": mixed, "log-level": "warning", "listeners": listeners, "rules": ["MATCH,DIRECT"]}
    results = {}
    with running_process(binary, json.dumps(config), mixed):
        for listener in listeners:
            wait_for_port(listener["port"])
            for label, template in REQUESTS.items():
                request = template.format(path=listener["ws-path"])
                results[f"{listener['name']}-{label}"] = response(listener["port"], request)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite websocket_upgrade_expected.json.")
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
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {json.dumps(expected.get(key))}")
                print(f"{' ' * len(key)}  got {json.dumps(actual.get(key))}")
            if failures:
                raise SystemExit(1)
            print(f"websocket-upgrade: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
