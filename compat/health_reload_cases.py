"""代理组复查占满并发名额后重载，确认已删除的组不会继续启动探测。"""

import argparse
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time

from controller_cases import LOOPBACK, SECRET, request
from group_resilience_cases import ModeHttpRelay, _try_connect, _wait_until
from reload_cases import available_ports, update, wait_for_controller
from run import echo_origin, install_reference, running_service


def observe(binary, remove):
    pause = threading.Event()
    release = threading.Event()
    calls = []

    class Origin(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            calls.append(release.is_set())
            if pause.is_set() and not release.wait(6):
                return
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

    class Server(ThreadingHTTPServer):
        request_queue_size = 32

    with (
        Server((LOOPBACK, 0), Origin) as origin, closing(ModeHttpRelay()) as primary,
        closing(ModeHttpRelay()) as backup, echo_origin() as echo,
    ):
        mixed, ctrl = available_ports(2)
        names = [f"P{i}" for i in range(13)]
        new = {"mixed-port": mixed, "external-controller": f"{LOOPBACK}:{ctrl}", "secret": SECRET,
               "log-level": "debug", "rules": ["MATCH,DIRECT"]}
        url = f"http://{LOOPBACK}:{origin.server_port}/check"
        config = new | {
            "proxy-groups": [{"name": "Pool", "proxies": names, "url": url, "type": "fallback",
                              "interval": 3600, "expected-status": "204"}],
            "proxies": [{"name": name, "type": "http", "server": LOOPBACK,
                         "port": primary.port if i == 0 else backup.port} for i, name in enumerate(names)],
            "rules": ["MATCH,Pool"],
        }
        worker = threading.Thread(target=origin.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            with running_service(binary, json.dumps(config), mixed) as root:
                wait_for_controller(ctrl)
                log = root / "proxy.log"

                def checked():
                    return log.read_text().count("Finish A Health Checking")

                assert _wait_until(lambda: checked() >= 1) and len(calls) == 13, (calls, checked())
                time.sleep(1.2)  # 避开上一轮检查完成后的一秒合并窗口。
                primary.stop_listener()
                pause.set()
                activity = threading.Thread(target=_try_connect, args=(mixed, echo.server_address[1]), daemon=True)
                activity.start()
                try:
                    # 首个节点拒绝连接，其余十二个中有十个请求已经抵达，两个仍在排队。
                    assert _wait_until(lambda: len(calls) == 23), (calls, log.read_text()[-1200:])
                    result = update(ctrl, payload=json.dumps(new) if remove else "rules: [")
                    assert result["status"] == (204 if remove else 400), result
                    assert ("Pool" in request(ctrl, "/proxies")["body"]["proxies"]) != remove
                finally:
                    release.set()
                activity.join(7)
                assert not activity.is_alive()
                # 等到第二轮确认结束，并检查已在途的十个请求仍能成功，避免靠取消整轮通过。
                assert _wait_until(lambda: checked() >= 2), (calls, log.read_text()[-1200:])
                successes = sum("Health Checked, proxy:" in line and "alive: true" in line
                                for line in log.read_text().splitlines())
                assert successes == len(calls), (successes, calls, log.read_text()[-1200:])
                return sum(calls)
        finally:
            origin.shutdown()
            worker.join(2)


def exercise(binary, reference):
    for remove in (False, True):
        late = observe(binary, remove)
        print(binary.name, "remove" if remove else "invalid", "late", late, flush=True)
        assert late == (0 if remove and not reference else 2), late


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
        if args.reference_archive:
            exercise(install_reference(args.reference_archive, Path(folder)), True)
        if args.candidate:
            exercise(args.candidate.resolve(strict=True), False)


if __name__ == "__main__":
    main()
