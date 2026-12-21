"""HTTP 规则集与代理订阅下载失败后的重试间隔，与固定版对比。

每个用例单独启动被测进程，订阅地址指向回环 HTTP 服务。服务按用例先返回若干次 500，之后返回有效内容，
并记录每次请求相对首次请求的秒数（取 5 秒的整数倍）。固定版下载失败后按 10 秒起、每次翻倍、不超过
`interval` 的间隔重试，成功后恢复为 `interval`；启动时没有可用缓存而首次下载失败，会立刻再试一次；
缓存文件早于一个间隔时先强制刷新，随后定时器也立刻到期。各用例并行运行，每轮约 130 秒。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "provider_retry_expected.json"
OBSERVE = 130
RULES = b"payload:\n  - retry.test\n"
PROXIES = b"proxies:\n  - {name: p1, type: socks5, server: 127.0.0.1, port: 1080}\n"

# name: (kind, interval, failed responses before success, cached file age in seconds or None)
CASES = {
    "rule-recover": ("rule", 60, 2, None),
    "rule-failing": ("rule", 300, 99, None),
    "rule-stale-failing": ("rule", 300, 99, 400),
    "rule-short-interval": ("rule", 15, 99, None),
    "proxy-recover": ("proxy", 60, 2, None),
    "proxy-failing": ("proxy", 300, 99, None),
    "proxy-stale-failing": ("proxy", 300, 99, 400),
}


@contextmanager
def origin(failures, body):
    lock = threading.Lock()
    moments = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            with lock:
                moments.append(time.monotonic())
                failed = len(moments) <= failures
            if failed:
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer((LOOPBACK, 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1], moments
        finally:
            server.shutdown()
            worker.join()


def run_case(binary, label):
    from run import running_process

    kind, interval, failures, age = CASES[label]
    body = RULES if kind == "rule" else PROXIES
    with ExitStack() as stack:
        port, moments = stack.enter_context(origin(failures, body))
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        mixed, controller = available_ports(2)
        provider = {"type": "http", "url": f"http://{LOOPBACK}:{port}/{label}", "interval": interval,
                    "path": "./cache/provider.yaml"}
        config = {"mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET}
        if kind == "rule":
            config["rule-providers"] = {"remote": {"behavior": "domain", **provider}}
            config["rules"] = ["RULE-SET,remote,DIRECT", "MATCH,DIRECT"]
        else:
            config["proxy-providers"] = {"remote": provider}
            config["proxy-groups"] = [{"name": "G", "type": "select", "use": ["remote"]}]
            config["rules"] = ["MATCH,DIRECT"]
        if age is not None:
            cache = directory / "cache" / "provider.yaml"
            cache.parent.mkdir()
            cache.write_bytes(body)
            stamp = time.time() - age
            os.utime(cache, (stamp, stamp))
        stack.enter_context(running_process(binary, json.dumps(config), controller, directory=directory))
        wait_for_controller(controller)
        deadline = time.monotonic() + OBSERVE
        while not moments and time.monotonic() < deadline:
            time.sleep(0.1)
        if moments:
            time.sleep(max(0, moments[0] + OBSERVE - time.monotonic()))
        start = moments[0] if moments else 0
        return [round((moment - start) / 5) * 5 for moment in moments]


def exercise(binary):
    with ThreadPoolExecutor(len(CASES)) as pool:
        futures = {label: pool.submit(run_case, binary, label) for label in CASES}
        return {label: future.result() for label, future in futures.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite provider_retry_expected.json.")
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
            print(f"provider-retry: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
