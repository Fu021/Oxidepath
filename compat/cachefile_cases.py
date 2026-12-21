"""从 mihomo 的 `cache.db` 继承状态。

每个场景先用固定版在同一配置目录中切换代理组、写入 `/storage`、分配 fake-IP 并加载带
`subscription-userinfo` 的代理订阅，然后结束固定版，再在该目录启动被测程序。对照组的
第二阶段同样使用固定版。比较第二阶段的代理组选择、存储内容、已有和新域名的 fake-IP，
以及订阅流量信息。
"""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from dns_cases import dns_query  # noqa: E402
from reload_cases import available_ports  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "cachefile_expected.json"
SUBSCRIPTION = "upload=11; download=22; total=333; expire=4102444800"
PROVIDER = "proxies:\n  - {name: remote-node, type: socks5, server: 127.0.0.1, port: 3}\n"
SCENARIOS = ("graceful", "killed", "corrupt", "without-cache")


@contextmanager
def subscription_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = PROVIDER.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/yaml")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("subscription-userinfo", SUBSCRIPTION)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer((LOOPBACK, 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def config(api, dns, provider):
    return {
        "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET, "log-level": "silent",
        "profile": {"store-selected": True, "store-fake-ip": True},
        "dns": {
            "enable": True, "listen": f"{LOOPBACK}:{dns}", "ipv6": False, "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16", "nameserver": [f"{LOOPBACK}:1"], "use-system-hosts": False,
        },
        "proxies": [
            {"name": "first", "type": "socks5", "server": LOOPBACK, "port": 1},
            {"name": "second", "type": "socks5", "server": LOOPBACK, "port": 2},
        ],
        "proxy-groups": [{"name": "pick", "type": "select", "proxies": ["first", "second", "DIRECT"]}],
        "proxy-providers": {"remote": {
            "type": "http", "url": f"http://{LOOPBACK}:{provider}/subscription", "path": "./remote.yaml",
            "interval": 3600, "health-check": {"enable": False},
        }},
        # 订阅下载同样按规则转发，回环地址须直连。
        "rules": ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,pick"],
    }


@contextmanager
def running(binary, home, api):
    process = subprocess.Popen(
        [str(binary), "-d", str(home), "-f", str(home / "config.yaml")],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 20
        while True:
            if process.poll() is not None:
                raise RuntimeError(f"{binary} exited with {process.returncode}")
            try:
                provider = request(api, "/providers/proxies/remote")
                if any(proxy["name"] == "remote-node" for proxy in provider.get("body", {}).get("proxies", [])):
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError("provider did not load")
            time.sleep(0.1)
        # 固定版在代理订阅加载后才恢复代理组选择。
        time.sleep(0.5)
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()


def fake(dns, name):
    return [answer[4] for answer in dns_query(dns, f"{name}.", "A")["answers"]]


def first_phase(reference, home, api, dns, scenario):
    with running(reference, home, api) as process:
        assert request(api, "/proxies/pick", "PUT", value={"name": "second"})["status"] == 204
        for key, value in (("older", [1, 2]), ("newer", {"panel": "settings"})):
            assert request(api, f"/storage/{key}", "PUT", value=value)["status"] == 204
            time.sleep(0.05)
        for name in ("one.example", "two.example"):
            fake(dns, name)
        # bbolt batches writes for up to 10 ms; give them time to commit before exiting.
        time.sleep(0.5)
        if scenario == "killed":
            process.kill()
        else:
            process.send_signal(signal.SIGTERM)
        process.wait(timeout=10)


def second_phase(binary, home, api, dns):
    with running(binary, home, api):
        provider = request(api, "/providers/proxies/remote")["body"]
        return {
            "selected": request(api, "/proxies/pick")["body"]["now"],
            "storage": [request(api, f"/storage/{key}").get("body") for key in ("older", "newer", "absent")],
            # 倒序查询：若地址池被重置，已有域名会得到不同的地址。
            "fake-ip": {name: fake(dns, name) for name in ("three.example", "two.example", "one.example")},
            "subscription": provider.get("subscriptionInfo"),
        }


def observe(reference, binary):
    results = {}
    for scenario in SCENARIOS:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            api, dns = available_ports(2)
            with subscription_server() as provider:
                (home / "config.yaml").write_text(json.dumps(config(api, dns, provider)), encoding="utf-8")
                if scenario == "without-cache":
                    (home / "remote.yaml").write_text(PROVIDER, encoding="utf-8")
                else:
                    first_phase(reference, home, api, dns, scenario)
            if scenario == "corrupt":
                (home / "cache.db").write_bytes(b"\0" * 8192)
            # 订阅服务已关闭：代理订阅从本地缓存加载，流量信息只能来自 cache.db。
            results[scenario] = second_phase(binary, home, api, dns)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite cachefile_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = observe(reference, reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = observe(reference, args.candidate.resolve())
            failures = [name for name, value in expected.items() if actual.get(name) != value]
            for name in failures:
                print(f"{name}: expected {expected[name]}, got {actual.get(name)}")
            if failures:
                raise SystemExit(1)
            print(f"cachefile: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
