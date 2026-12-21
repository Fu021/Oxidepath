"""VMess JSON 分享链接的 WebSocket 路径改写，与固定版对比。

固定版用 Go 的 `url.Parse` 解析 `path`，`ed` 是整数时删除它，用 `Values.Encode` 按键排序重写查询串，
再用 `URL.String` 生成路径；`eh` 不论 `ed` 是否有效都改写早期数据头名，解析失败时路径原样保留。
用例覆盖相对路径、排序与转义、空格与 `+`、`;`、片段、权威部分、不透明 URL、`+`/`-` 号与前导零的
`ed`、无效的 `ed` 和路径转义，以及 HTTP Upgrade 的 Fast Open。录制服务端记下升级请求的请求目标、
`Host` 和非标准请求头名，并在回应前等待片刻，判断客户端是否已提前发出数据。
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from threading import Thread
from queue import Empty, Queue

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request  # noqa: E402
from group_cases import select, selector  # noqa: E402
from proxy_provider_cases import wait_for_members  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "vmess_link_path_expected.json"
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
STANDARD = {"host", "user-agent", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version"}

CASES = {
    "plain": ("ws", "/p"),
    "early": ("ws", "/p?ed=2048"),
    "early-sorted": ("ws", "/p?ed=2048&b=2&a=1&b=1"),
    "early-space": ("ws", "/p?ed=2048&x=a+b&y=c%20d"),
    "early-escaped": ("ws", "/p?ed=2048&x=%2F%3D%26"),
    "early-semicolon": ("ws", "/p?ed=2048&x=1;y&z=2"),
    "early-bad-query": ("ws", "/p?ed=2048&x=%zz&z=2"),
    "early-relative": ("ws", "p?ed=2048"),
    "early-fragment": ("ws", "/p?ed=2048#frag"),
    "early-authority": ("ws", "//h.test/p?ed=2048"),
    "early-opaque": ("ws", "ws:x?ed=2048"),
    "early-space-path": ("ws", "/a b?ed=2048"),
    "early-escaped-path": ("ws", "/a%20b%2Fc?ed=2048"),
    "early-plus": ("ws", "/p?ed=+16"),
    "early-zero": ("ws", "/p?ed=02048"),
    "early-negative": ("ws", "/p?ed=-1"),
    "early-invalid": ("ws", "/p?ed=abc&b=1&a=2"),
    "early-empty": ("ws", "/p?ed=&b=1&a=2"),
    "early-header": ("ws", "/p?ed=2048&eh=X-Early"),
    "header-only": ("ws", "/p?eh=X-Early&b=1&a=2"),
    "bad-path-escape": ("ws", "/p%zz?ed=2048"),
    "upgrade": ("httpupgrade", "/p?ed=2048&b=1&a=2"),
    "upgrade-invalid": ("httpupgrade", "/p?ed=x"),
    "upgrade-header": ("httpupgrade", "/p?eh=X-Early"),
}


def recorder():
    listener = socket.create_server((LOOPBACK, 0))
    requests = Queue()

    def serve(connection):
        with connection:
            connection.settimeout(TIMEOUT)
            data = b""
            try:
                while b"\r\n\r\n" not in data:
                    chunk = connection.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                head, _, rest = data.partition(b"\r\n\r\n")
                connection.settimeout(0.3)
                try:
                    rest += connection.recv(4096)
                except TimeoutError:
                    pass
            except OSError:
                return
            lines = head.decode("latin-1").split("\r\n")
            headers = {}
            for line in lines[1:]:
                key, _, value = line.partition(":")
                headers[key.strip().lower()] = value.strip()
            requests.put({
                "target": lines[0].split(" ")[1] if " " in lines[0] else lines[0],
                "host": headers.get("host"),
                "headers": sorted(set(headers) - STANDARD),
                "early-bytes": bool(rest),
            })
            response = ["HTTP/1.1 101 Switching Protocols", "Connection: Upgrade", "Upgrade: websocket"]
            if key := headers.get("sec-websocket-key"):
                accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
                response.append(f"Sec-WebSocket-Accept: {accept}")
            try:
                connection.sendall(("\r\n".join(response) + "\r\n\r\n").encode())
                connection.settimeout(0.2)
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
    return listener, requests


def socks_probe(proxy):
    # The greeting, request and first payload go out together; the dial starts after the request.
    with socket.create_connection((LOOPBACK, proxy), timeout=TIMEOUT) as stream:
        stream.sendall(b"\x05\x01\x00" + b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50" + b"payload")
        stream.settimeout(1)
        try:
            while stream.recv(4096):
                pass
        except OSError:
            pass


def exercise(binary):
    from run import running_process

    listener, requests = recorder()
    port = listener.getsockname()[1]
    links = []
    for name, (network, path) in CASES.items():
        document = {
            "v": "2", "ps": name, "add": LOOPBACK, "port": str(port), "id": UUID, "aid": "0",
            "scy": "auto", "net": network, "path": path, "host": "h.test",
        }
        links.append("vmess://" + base64.b64encode(json.dumps(document).encode()).decode())
    proxy, controller = available_ports(2)
    config = json.dumps({
        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent", "proxy-providers": {"links": {"type": "file", "path": "links.txt"}},
        "proxy-groups": [selector("Use", [], use=["links"])], "rules": ["MATCH,Use"],
    })
    results = {}
    try:
        with running_process(binary, config, proxy, {"links.txt": "\n".join(links) + "\n"}):
            wait_for_controller(controller)
            wait_for_members(controller, "Use", list(CASES))
            for name in CASES:
                assert select(controller, "Use", name)["status"] == 204
                while not requests.empty():
                    requests.get_nowait()
                socks_probe(proxy)
                try:
                    results[name] = requests.get(timeout=TIMEOUT)
                except Empty:
                    results[name] = None
            response = request(controller, "/providers/proxies/links")
            results["inventory"] = [entry["name"] for entry in response["body"]["proxies"]]
    finally:
        listener.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite vmess_link_path_expected.json.")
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
            print(f"vmess-link-path: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
