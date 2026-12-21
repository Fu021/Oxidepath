"""HTTP 与混合入站首个请求头的解析边界，与固定版对比。

固定版逐行读取请求头：一行未读完时继续等待，读完的一行无法解析时直接断开、不回任何响应；
请求能解析但目标不完整时回 `400`。用例在默认 HTTP 端口和混合端口上
发送残缺、畸形和分段到达的请求头，以及带有后续负载的 CONNECT，记录收到的原始字节以及连接
是被关闭还是仍在等待。
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "http_request_head_expected.json"
WAIT = 1.0
ORIGIN_REPLY = b"HTTP/1.1 204 No Content\r\nX-Origin: compat\r\nConnection: close\r\n\r\n"


@contextmanager
def http_origin():
    """Answers every request with a fixed 204 and closes, so only the status line is compared."""
    server = socket.create_server((LOOPBACK, 0))
    server.settimeout(0.1)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            with connection:
                connection.settimeout(WAIT)
                head = b""
                try:
                    while b"\r\n\r\n" not in head and (chunk := connection.recv(4096)):
                        head += chunk
                    connection.sendall(ORIGIN_REPLY)
                except OSError:
                    pass

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield server.getsockname()[1]
    finally:
        stop.set()
        worker.join()
        server.close()


def exchange(port, *chunks):
    with socket.create_connection((LOOPBACK, port), timeout=WAIT) as client:
        for index, chunk in enumerate(chunks):
            if index:
                time.sleep(0.2)
            client.sendall(chunk)
        received = b""
        try:
            while chunk := client.recv(4096):
                received += chunk
            ending = "closed"
        except TimeoutError:
            ending = "waiting"
        except ConnectionResetError:
            ending = "reset"
    if b"x-origin: compat" in received.lower():
        received = received.split(b"\r\n", 1)[0] + b" (origin)"
    return [received.decode("latin-1"), ending]


def exercise(binary):
    from run import running_process

    port, mixed, controller = available_ports(3)
    config = {
        "port": port, "mixed-port": mixed, "mode": "direct",
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
    }
    results = {}
    with (
        running_process(binary, json.dumps(config), controller),
        stream_origin() as echo,
        http_origin() as origin,
    ):
        wait_for_controller(controller)
        authority = f"{LOOPBACK}:{origin}"
        url = f"http://{authority}/"
        cases = {
            "incomplete-line": [b"GARBAGE"],
            "tls-record-prefix": [b"\x16\x03\x01\x00"],
            "bad-request-line": [b"garbage\r\n"],
            "bad-request-line-blank": [b"garbage\r\n\r\n"],
            "bad-version": [f"GET {url} HTTP/1.x\r\n".encode()],
            "bad-header-line": [f"GET {url} HTTP/1.1\r\nbad header\r\n".encode()],
            "partial-headers": [f"GET {url} HTTP/1.1\r\nHost: {authority}\r\n".encode()],
            "split-headers": [
                f"GET {url} HTTP/1.1\r\nHo".encode(), f"st: {authority}\r\n\r\n".encode(),
            ],
            "split-request-line": [b"GE", f"T {url} HTTP/1.1\r\n\r\n".encode()],
            "empty-host": [b"GET / HTTP/1.1\r\nHost: \r\n\r\n"],
            "relative-target": [b"GET /x HTTP/1.1\r\n\r\n"],
            "complete": [f"GET {url} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()],
            "custom-method": [f"FOO {url} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()],
            "bare-newlines": [f"GET {url} HTTP/1.1\nHost: {authority}\n\n".encode()],
            "connect-pipelined": [f"CONNECT {LOOPBACK}:{echo} HTTP/1.1\r\n\r\nping".encode()],
        }
        for listener, target in (("http", port), ("mixed", mixed)):
            for name, chunks in cases.items():
                results[f"{listener}-{name}"] = exchange(target, *chunks)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite http_request_head_expected.json.")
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
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"http-request-head: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
