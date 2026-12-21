"""HTTP 与混合入站保活连接上后续请求头的解析边界，与固定版对比。

固定版只在请求带 `Proxy-Connection: keep-alive` 时继续读取下一个请求，每个请求头都逐行读取：
读完的一行无法解析时直接断开，不回任何响应；请求体按 `Content-Length` 或分块编码读完后才
开始解析下一个请求头。用例先发一个保活请求，再在同一连接上发送合法、畸形、残缺或紧随请求体
的后续请求，记录各响应的状态码以及连接最后是被关闭还是仍在等待。
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "http_keepalive_head_expected.json"
WAIT = 1.0
ORIGIN_REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Origin: compat\r\n\r\nok"


def read_request(connection, buffered):
    while b"\r\n\r\n" not in buffered:
        chunk = connection.recv(4096)
        if not chunk:
            return None
        buffered += chunk
    head, rest = buffered.split(b"\r\n\r\n", 1)
    lowered = head.lower()
    if b"transfer-encoding: chunked" in lowered:
        while b"0\r\n\r\n" not in rest:
            chunk = connection.recv(4096)
            if not chunk:
                return None
            rest += chunk
        return rest.split(b"0\r\n\r\n", 1)[1]
    length = re.search(rb"content-length: *(\d+)", lowered)
    length = int(length.group(1)) if length else 0
    while len(rest) < length:
        chunk = connection.recv(4096)
        if not chunk:
            return None
        rest += chunk
    return rest[length:]


@contextmanager
def keepalive_origin():
    """Answers each request on a connection with a fixed `200` carrying a two-byte body."""
    server = socket.create_server((LOOPBACK, 0))
    server.settimeout(0.1)
    stop = threading.Event()

    def handle(connection):
        with connection:
            connection.settimeout(5)
            buffered = b""
            try:
                while (buffered := read_request(connection, buffered)) is not None:
                    connection.sendall(ORIGIN_REPLY)
            except OSError:
                pass

    def serve():
        while not stop.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            threading.Thread(target=handle, args=(connection,), daemon=True).start()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield server.getsockname()[1]
    finally:
        stop.set()
        worker.join()
        server.close()


def exchange(port, *chunks):
    """Sends each chunk after the previous one has been answered, and returns the status codes."""
    received = b""
    ending = "closed"
    with socket.create_connection((LOOPBACK, port), timeout=WAIT) as client:
        for index, chunk in enumerate(chunks):
            if index:
                time.sleep(0.3)
            try:
                client.sendall(chunk)
            except OSError:
                ending = "send-failed"
                break
        else:
            try:
                while chunk := client.recv(4096):
                    received += chunk
            except TimeoutError:
                ending = "waiting"
            except ConnectionResetError:
                ending = "reset"
    statuses = re.findall(rb"HTTP/1\.[01] (\d{3})", received)
    return [[status.decode() for status in statuses], ending]


def variants(url, keep):
    """Request heads that pass the line syntax but break other checks of Go's request reader."""
    line = f"GET {url} HTTP/1.1\r\n"
    heads = {
        "duplicate-host": f"{keep}Host: other.test\r\n",
        "same-content-lengths": f"{keep}Content-Length: 0\r\nContent-Length: 0\r\n",
        "different-content-lengths": f"{keep}Content-Length: 0\r\nContent-Length: 1\r\n",
        "letter-content-length": f"{keep}Content-Length: abc\r\n",
        "negative-content-length": f"{keep}Content-Length: -1\r\n",
        "signed-content-length": f"{keep}Content-Length: +0\r\n",
        "empty-content-length": f"{keep}Content-Length: \r\n",
        "gzip-transfer-encoding": f"{keep}Transfer-Encoding: gzip\r\n",
        "gzip-chunked-transfer-encoding": f"{keep}Transfer-Encoding: gzip, chunked\r\n",
        "repeated-transfer-encoding": f"{keep}Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        "upper-chunked": f"{keep}Transfer-Encoding: CHUNKED\r\n",
        "control-in-value": f"{keep}X-Test: a\x01b\r\n",
        "space-before-colon": f"{keep}X-Test : a\r\n",
    }
    cases = {name: (line + extra + "\r\n").encode("latin-1") for name, extra in heads.items()}
    cases["upper-chunked"] += b"0\r\n\r\n"
    cases["repeated-transfer-encoding"] += b"0\r\n\r\n"
    cases["http10-gzip-transfer-encoding"] = f"GET {url} HTTP/1.0\r\n{keep}Transfer-Encoding: gzip\r\n\r\n".encode()
    cases["version-2-0"] = f"GET {url} HTTP/2.0\r\n{keep}\r\n".encode()
    cases["version-1-2"] = f"GET {url} HTTP/1.2\r\n{keep}\r\n".encode()
    cases["lowercase-method"] = f"get {url} HTTP/1.1\r\n{keep}\r\n".encode()
    cases["bare-relative-target"] = f"GET x HTTP/1.1\r\n{keep}\r\n".encode()
    cases["asterisk-target"] = f"OPTIONS * HTTP/1.1\r\n{keep}\r\n".encode()
    cases["opaque-target"] = f"GET a:b HTTP/1.1\r\n{keep}\r\n".encode()
    cases["space-in-target"] = f"GET {url}a b HTTP/1.1\r\n{keep}\r\n".encode()
    return cases


def exercise(binary):
    from run import running_process

    port, mixed, controller = available_ports(3)
    config = {
        "port": port, "mixed-port": mixed, "mode": "direct",
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
    }
    results = {}
    with running_process(binary, json.dumps(config), controller), keepalive_origin() as origin:
        wait_for_controller(controller)
        authority = f"{LOOPBACK}:{origin}"
        url = f"http://{authority}/"
        keep = f"Host: {authority}\r\nProxy-Connection: keep-alive\r\n"

        def get(extra=""):
            return f"GET {url} HTTP/1.1\r\n{keep}{extra}\r\n".encode()

        def post(body, framing):
            return f"POST {url} HTTP/1.1\r\n{keep}{framing}\r\n".encode() + body

        sized = "Content-Length: {}\r\n"
        chunked = "Transfer-Encoding: chunked\r\n"
        cases = {
            "close-then-valid": [f"GET {url} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode(), get()],
            "second-valid": [get(), get()],
            "pipelined-valid": [get() + get()],
            "second-bad-request-line": [get(), b"garbage\r\n"],
            "second-bad-request-line-blank": [get(), b"garbage\r\n\r\n"],
            "second-bad-version": [get(), f"GET {url} HTTP/1.x\r\n".encode()],
            "second-bad-header-line": [get(), f"GET {url} HTTP/1.1\r\nbad header\r\n".encode()],
            "second-incomplete-line": [get(), b"GARBAGE"],
            "second-partial-headers": [get(), f"GET {url} HTTP/1.1\r\nHost: {authority}\r\n".encode()],
            "second-split-headers": [
                get(), f"GET {url} HTTP/1.1\r\nHo".encode(), f"st: {authority}\r\nProxy-Connection: keep-alive\r\n\r\n".encode(),
            ],
            "second-relative-target": [get(), b"GET /x HTTP/1.1\r\nProxy-Connection: keep-alive\r\n\r\n"],
            "second-bare-newlines": [get(), f"GET {url} HTTP/1.1\nHost: {authority}\nProxy-Connection: keep-alive\n\n".encode()],
            "sized-body-then-garbage": [post(b"hello", sized.format(5)) + b"garbage\r\n"],
            "sized-body-then-valid": [post(b"hello", sized.format(5)) + get()],
            "sized-garbage-body-then-valid": [post(b"garbage\r\n", sized.format(9)), get()],
            "split-sized-body-then-garbage": [post(b"hel", sized.format(5)), b"lo", b"garbage\r\n"],
            "chunked-body-then-garbage": [post(b"5\r\nhello\r\n0\r\n\r\ngarbage\r\n", chunked)],
            "chunked-body-then-valid": [post(b"5\r\nhello\r\n0\r\n\r\n", chunked) + get()],
            "chunked-extension-trailer-then-valid": [
                post(b"5;x=y\r\nhello\r\n0\r\nX-Trailer: a\r\n\r\n", chunked), get(),
            ],
            "chunked-garbage-body-then-valid": [post(b"9\r\ngarbage\r\n\r\n0\r\n\r\n", chunked), get()],
            "keep-alive-despite-connection-close": [get("Connection: close\r\n"), get()],
            "connection-keep-alive-only": [
                f"GET {url} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n\r\n".encode(), get(),
            ],
            "http10-without-keep-alive": [f"GET {url} HTTP/1.0\r\nHost: {authority}\r\n\r\n".encode(), get()],
            "http10-keep-alive": [f"GET {url} HTTP/1.0\r\n{keep}\r\n".encode(), get()],
            "proxy-connection-close": [
                f"GET {url} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: close\r\n\r\n".encode(), get(),
            ],
            "proxy-connection-mixed-case": [
                f"GET {url} HTTP/1.1\r\nHost: {authority}\r\nproxy-connection:  Keep-Alive \r\n\r\n".encode(), get(),
            ],
            "third-bad-header-line": [get(), get(), f"GET {url} HTTP/1.1\r\nbad header\r\n".encode()],
        }
        for name, head in variants(url, keep).items():
            cases[f"first-{name}"] = [head]
            cases[f"second-{name}"] = [get(), head]
        for target in (port, mixed):
            exchange(target, get())
        for listener, target in (("http", port), ("mixed", mixed)):
            for name, chunks in cases.items():
                results[f"{listener}-{name}"] = exchange(target, *chunks)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite http_keepalive_head_expected.json.")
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
            print(f"http-keepalive-head: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
