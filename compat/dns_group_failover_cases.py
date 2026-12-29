"""DNS 经代理组拨号失败时检查切换、并发去重以及热重载隔离。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import tempfile
import threading
import time

from controller_cases import LOOPBACK, SECRET, request
from dns_cases import dns_query, dns_upstream
from doh_cases import http_upstream
from dot_cases import tls_upstream
from group_resilience_cases import ModeHttpRelay, _wait_until, probe_server
from reload_cases import available_ports, update, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate


class PausedRelay(ModeHttpRelay):
    """在重载用例中留下两个已开始、尚未失败的旧配置拨号。"""

    def __init__(self):
        self.release = threading.Event()
        self.waiting = 0
        super().__init__()

    def _handle(self, conn):
        if self.mode == "fail" and not self.release.is_set():
            with self._lock:
                self.waiting += 1
            if not self.release.wait(8):
                conn.close()
                return
        super()._handle(conn)


def inspect(binary, directory, authority, case, endpoint):
    from run import running_service

    with (
        closing(PausedRelay()) as primary, closing(ModeHttpRelay()) as backup,
        probe_server() as (probe, health), tempfile.TemporaryDirectory(dir=directory) as work,
    ):
        mixed, ctrl, listen = available_ports(3, udp=True)
        url = f"http://{LOOPBACK}:{probe}"
        group = {"name": "Pool", "type": "fallback", "proxies": ["P1", "P2"], "url": url + "/old",
                 "interval": 3600, "lazy": False, "expected-status": "204",
                 "max-failed-times": 3 if case == "threshold" else 2}
        config = {"mixed-port": mixed, "external-controller": f"{LOOPBACK}:{ctrl}", "secret": SECRET,
                  "dns": {"enable": True, "listen": f"{LOOPBACK}:{listen}", "nameserver": [endpoint]},
                  "proxies": [{"name": name, "type": "http", "server": LOOPBACK, "port": relay.port}
                              for name, relay in (("P1", primary), ("P2", backup))],
                  "proxy-groups": [group, {"name": "Route", "type": "select", "proxies": ["Pool"]}],
                  "rules": ["MATCH,Route" if case == "rules" else "MATCH,REJECT"]}

        def now():
            return request(ctrl, "/proxies/Pool")["body"]["now"]

        def lookup(host):
            result = dns_query(listen, host + ".test.", "A", timeout=8)
            code = int(result["flags"], 16) & 15
            assert code in (0, 2) and bool(result["answers"]) == (code == 0), result
            return code

        def ready(path):
            # 组检查有一秒的合并窗口，确保本轮启动检查已结束。
            def checked():
                proxies = request(ctrl, "/proxies")["body"]["proxies"]
                return all((proxies[name].get("extra") or {}).get(url + path, {}).get("alive")
                           for name in ("P1", "P2"))

            assert _wait_until(checked) and health["hits"][path] == 2
            time.sleep(1.2)
            assert now() == "P1"

        with running_service(binary, json.dumps(config), mixed, directory=Path(work),
                             environment={"SSL_CERT_FILE": str(authority[0])}):
            wait_for_controller(ctrl)
            ready("/old")
            if case == "reload":
                with closing(ModeHttpRelay()) as replacement, ThreadPoolExecutor(2) as pool:
                    primary.mode = "fail"
                    pending = [pool.submit(lookup, name) for name in ("forward", "canonical")]
                    try:
                        assert _wait_until(lambda: primary.waiting == 2)
                        config["proxies"][0]["port"] = replacement.port
                        group["url"] = url + "/new"
                        assert update(ctrl, payload=json.dumps(config))["status"] == 204
                        ready("/new")
                    finally:
                        primary.release.set()
                    for query in pending:
                        query.result()
                    assert lookup("dial") == 0 and replacement.connect_hits >= 2
                    assert not _wait_until(lambda: health["hits"]["/new"] > 2, timeout=0.4)
                    return now(), health["hits"]["/new"], 0

            primary.release.set()
            if case == "threshold":
                # 一次未合并的查询失败会在后台重试。完整 HTTP CONNECT 的成功
                # 不触发首次写回调，三次失败仍在同一检查窗口内累计。
                primary.mode = "fail"
                assert lookup("canonical") == 2
                assert _wait_until(lambda: primary.connect_hits >= 3)
                assert now() == "P1"
                primary.mode = "ok"
                assert lookup("forward") == 0
                primary.mode = "fail"
            elif case != "response":
                primary.stop_listener()

            if case == "burst":
                with ThreadPoolExecutor(4) as pool:
                    codes = list(pool.map(lookup, ("forward", "cache", "canonical", "resolve-rule")))
                assert 2 in codes
            else:
                assert lookup("cache") == 2
            if case in ("response", "node"):
                assert not _wait_until(lambda: health["hits"]["/old"] > 2, timeout=0.4)
            else:
                _wait_until(lambda: now() == "P2" and health["hits"]["/old"] >= 3)
            result = lookup("dial")
            if result == 0:
                # 两轮健康检查之外至少有一次 DNS 建连，DoT 或 DoH 可复用后台重试的连接。
                assert backup.connect_hits >= 3
            if case == "response":
                assert primary.connect_hits > 1
            return now(), health["hits"]["/old"], result


def exercise(binary, directory):
    authority = certificate_authority(directory)
    cert, key = issue_certificate(directory, authority, "group-dns",
                                  "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    with dns_upstream() as plain, http_upstream(cert, key) as doh, tls_upstream(cert, key) as dot:
        tcp = f"tcp://{LOOPBACK}:{plain.server_address[1]}"
        https = f"https://{LOOPBACK}:{doh.server_address[1]}"
        endpoints = {"tcp": tcp + "#Route", "dot": f"tls://{LOOPBACK}:{dot.server_address[1]}#Route",
                     "doh": https + "/dns-query#Route", "rules": tcp + "#RULES", "burst": tcp + "#Route",
                     "threshold": tcp + "#Route", "response": https + "/status-error#Route",
                     "node": tcp + "#P1", "reload": tcp + "#Route"}
        for case, endpoint in endpoints.items():
            result = inspect(binary, directory, authority, case, endpoint)
            expected = {"response": ("P1", 2, 2), "node": ("P1", 2, 2), "reload": ("P1", 2, 0)}
            print(binary.name, case, result, flush=True)
            assert result == expected.get(case, ("P2", 3, 0)), (case, result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not (args.candidate or args.reference_archive):
        parser.error("请提供 --candidate 或 --reference-archive")
    temporary = Path(__file__).resolve().parents[1] / "tmp"
    temporary.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=temporary) as folder:
        directory = Path(folder)
        if args.reference_archive:
            from run import install_reference
            exercise(install_reference(args.reference_archive, directory), directory)
        if args.candidate:
            exercise(args.candidate.resolve(strict=True), directory)


if __name__ == "__main__":
    main()
