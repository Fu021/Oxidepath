"""HTTP 代理客户端保持连接时，到源站的空闲连接何时关闭，与固定版对比。

同一客户端连接先后访问几个源站：只请求一次、隔一段时间再请求一次、应答正文一直没有发完，以及连接已关闭
后再次请求。时间取整到秒，从应答结束时算起。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "http_origin_idle_expected.json"
AGAIN, LIMIT = 15, 112
# 直连出站也从 127.0.0.1 拨号，换一个源地址以免端口相同时被回环检测拒绝。
CLIENT = "127.0.0.3", 0
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
PARTIAL = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nok"


def receive(stream, ending):
    data = b""
    while not data.endswith(ending):
        received = stream.recv(4096)
        if not received:
            raise EOFError(data)
        data += received
    return data


def measure(proxy, kind):
    with socket.create_server((LOOPBACK, 0)) as origin, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as stream:
        origin.settimeout(TIMEOUT)
        port = origin.getsockname()[1]
        request = (
            f"GET http://{LOOPBACK}:{port}/ HTTP/1.1\r\nHost: {LOOPBACK}:{port}\r\n"
            "Proxy-Connection: keep-alive\r\n\r\n"
        ).encode()

        def exchange(site, reply=OK):
            stream.sendall(request)
            if site is None:
                site, _ = origin.accept()
                site.settimeout(TIMEOUT)
            receive(site, b"\r\n\r\n")
            site.sendall(reply)
            receive(stream, b"ok")
            return site

        site = exchange(None, PARTIAL if kind == "unfinished" else OK)
        if kind == "asked-again":
            time.sleep(AGAIN)
            exchange(site)
        start = time.monotonic()
        site.settimeout(LIMIT - (AGAIN if kind == "asked-again" else 0))
        with site:
            try:
                closed = site.recv(1) == b"" and round(time.monotonic() - start)
            except TimeoutError:
                closed = None
        result = {"closed-after": closed}
        if kind == "asked-after-closing":
            exchange(None).close()
            result["reconnected"] = True
        return result


def warm(proxy):
    """固定版开始监听时可能还没进入运行状态，此时到达的请求会被丢弃。"""
    with socket.create_server((LOOPBACK, 0)) as origin:
        origin.settimeout(1)
        for _ in range(10):
            with socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as stream:
                stream.sendall(f"GET http://{LOOPBACK}:{origin.getsockname()[1]}/ HTTP/1.1\r\n\r\n".encode())
                try:
                    origin.accept()[0].close()
                    return
                except TimeoutError:
                    continue
    raise RuntimeError("proxy never relayed a request")


def exercise(binary):
    from reload_cases import available_ports
    from run import running_service

    proxy, = available_ports(1)
    config = {"mixed-port": proxy, "rules": ["MATCH,DIRECT"]}
    kinds = "asked-once", "asked-again", "asked-after-closing", "unfinished"
    with running_service(binary, json.dumps(config), proxy), ThreadPoolExecutor(len(kinds)) as pool:
        warm(proxy)
        return dict(zip(kinds, pool.map(lambda kind: measure(proxy, kind), kinds)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite http_origin_idle_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
        for name in sorted(failures):
            print(f"{name}: expected {expected.get(name)}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"http-origin-idle: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
