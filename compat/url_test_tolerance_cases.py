"""`url-test` 代理组的 `tolerance` 与固定版对比。

三个 HTTP 节点 A、B、C 指向回环上的伪代理。伪代理收到 CONNECT 后按当前设定延迟回复，再对隧道内的
测速请求返回 204；设为不可用时直接断开。两个代理组都包含 A、B、C 并使用同一测速地址，一个的
`tolerance` 为 300 毫秒，另一个使用默认值。每轮先设定各节点延迟，经控制器对两个组测速（固定版
借此清空选择缓存），再读取组的当前节点。各轮依次覆盖：首次选择、新的最快节点在容差内或超出
容差、当前节点是列表第一个成员、当前节点不可用、第一个成员不可用、全部不可用，
最后只测单个节点，比较 10 秒选择缓存内外读取的当前节点。
"""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import socketserver
import sys
import tempfile
import threading
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "url_test_tolerance_expected.json"
TEST_URL = "http://url-test.invalid/generate_204"
NODES = ("A", "B", "C")
DEAD = None
# 固定版不对列表第一个成员应用容差（#2945），延迟稍有起伏就切走。Oxidepath 对任何位置的当前节点都适用，
# 因此从 `first-member-no-tolerance` 起停在 A，直到它不可用，原因见兼容性矩阵。
KEPT = {"first-member-no-tolerance": "A", "current-dead": "A", "first-dead": "B"}
# Phase name and the CONNECT reply delay in milliseconds of A, B and C; None closes the connection.
PHASES = [
    ("initial", (600, 50, 400)),
    ("within-tolerance", (600, 400, 200)),
    ("beyond-tolerance", (600, 700, 50)),
    ("first-member", (50, 700, 700)),
    ("first-member-no-tolerance", (200, 100, 700)),
    ("current-dead", (400, DEAD, 300)),
    ("first-dead", (DEAD, 100, 300)),
    ("all-dead", (DEAD, DEAD, DEAD)),
    ("recovered", (600, 400, 50)),
]


def read_head(connection):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(4096)
        if not chunk:
            return None
        data += chunk
    return data


@contextmanager
def delayed_proxy(delays, name):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            delay = delays[name]
            self.request.settimeout(5)
            try:
                head = read_head(self.request)
                if head is None or delay is DEAD:
                    return
                time.sleep(delay / 1000)
                if head.startswith(b"CONNECT "):
                    self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    if read_head(self.request) is None:
                        return
                self.request.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with Server((LOOPBACK, 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


def exercise(binary):
    from run import running_process

    delays = {name: 600 for name in NODES}
    results = {}
    with ExitStack() as stack:
        ports = {name: stack.enter_context(delayed_proxy(delays, name)) for name in NODES}
        mixed, controller = available_ports(2)
        group = {"type": "url-test", "proxies": list(NODES), "url": TEST_URL, "interval": 3600}
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [{"name": name, "type": "http", "server": LOOPBACK, "port": port} for name, port in ports.items()],
            "proxy-groups": [{"name": "Tolerant", "tolerance": 300, **group}, {"name": "Strict", **group}],
            "rules": ["MATCH,Tolerant"],
        }
        stack.enter_context(running_process(binary, json.dumps(config), controller))
        wait_for_controller(controller)
        # The reference controller listens before it applies the configuration.
        deadline = time.monotonic() + 10
        while request(controller, "/proxies/Strict")["status"] != 200:
            if time.monotonic() > deadline:
                raise RuntimeError("the groups did not load")
            time.sleep(0.05)
        query = f"/delay?url={quote(TEST_URL, safe='')}&timeout=3000"
        for phase, values in PHASES:
            delays.update(zip(NODES, values))
            observed = {}
            for name in ("Tolerant", "Strict"):
                response = request(controller, f"/group/{name}{query}")
                observed[name + "-alive"] = sorted(response["body"]) if response["status"] == 200 else response
            for name in ("Tolerant", "Strict"):
                response = request(controller, f"/proxies/{name}")
                observed[name] = response.get("body", {}).get("now", response)
            results[phase] = observed
        # Testing single nodes keeps the group's choice, which is cached for 10 seconds after the
        # last selection above; reads inside that window do not extend it.
        computed = time.monotonic()
        delays.update(zip(NODES, (600, 50, 900)))
        for name in NODES:
            assert request(controller, f"/proxies/{name}{query}")["status"] == 200
        cached = []
        for moment in (0, 5, 11):
            time.sleep(max(0, computed + moment - time.monotonic()))
            cached.append([request(controller, f"/proxies/{name}")["body"]["now"] for name in ("Tolerant", "Strict")])
        results["cache"] = cached
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite url_test_tolerance_expected.json.")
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
            for phase, node in KEPT.items():
                expected[phase]["Tolerant"] = node
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"url-test-tolerance: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
