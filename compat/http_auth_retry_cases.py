"""HTTP 代理首次回复 407 后，POST 能否按响应头的约定在同一连接重试。"""

import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import tempfile
from threading import Thread

from controller_cases import LOOPBACK, SECRET
from reload_cases import available_ports, wait_for_controller
from run import install_reference, running_service


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.server.bodies.append(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


def response(stream):
    # 保留中间应答，检查 Expect 请求没有先收到让客户端继续上传的 100。
    line = stream.readline()
    if not line:
        return None, None
    status = int(line.split()[1])
    headers = {}
    while (line := stream.readline()) not in (b"\r\n", b""):
        key, _, value = line.partition(b":")
        headers[key.lower()] = value.strip().lower()
    if status == 407:
        assert headers.get(b"content-length", b"0") == b"0"
        assert b"proxy-authenticate" in headers
    keep = headers.get(b"connection") == b"keep-alive"
    if not keep and status == 407:
        assert headers.get(b"connection") == b"close"
        assert headers.get(b"proxy-connection") != b"keep-alive"
        assert b"keep-alive" not in headers
    return status, keep


def probe(origin, port, token, extra, initial, body):
    origin.bodies = []
    address = f"{LOOPBACK}:{origin.server_port}"
    head = f"POST http://{address}/ HTTP/1.1\r\nHost: {address}\r\nProxy-Connection: Keep-Alive\r\n"
    retried = None
    with socket.create_connection((LOOPBACK, port), timeout=5) as sock, sock.makefile("rb") as stream:
        sock.sendall((head + extra + "\r\n").encode() + initial)
        status, keep = response(stream)
        assert status == 407 and not origin.bodies, status
        if not keep:
            try:
                assert not stream.read(1)
            except ConnectionResetError:
                pass
        elif body is not None:
            credentials = f"Proxy-Authorization: Basic {token}\r\n"
            try:
                sock.sendall((head + credentials + f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
                retried, _ = response(stream)
            except (ConnectionResetError, BrokenPipeError):
                pass
    # 用整个请求序列校验，保证被拒绝的首个正文没有转发，重试也只送到源站一次。
    expected = [body] if retried == 200 else []
    assert origin.bodies == expected, (len(origin.bodies), len(expected))
    return [keep, retried]


def exercise(binary, reference):
    port, ctrl = available_ports(2)
    pair = "fixture:" + secrets.token_urlsafe(12)
    token = base64.b64encode(pair.encode()).decode()
    config = {"mixed-port": port, "authentication": [pair], "rules": ["MATCH,DIRECT"],
              "external-controller": f"{LOOPBACK}:{ctrl}", "secret": SECRET, "log-level": "warning"}
    payload = b"p" * 16384
    chunk = b"4000\r\n" + payload + b"\r\n"
    limit = payload * 4
    cases = {
        "empty": ("Content-Length: 0\r\n", b"", b""),
        "small": ("Content-Length: 4\r\n", payload[:4], payload[:4]),
        "post": ("Content-Length: 16384\r\n", payload, payload),
        "chunked": ("Transfer-Encoding: chunked\r\n", chunk + b"0\r\n\r\n", payload),
        "limit": ("Content-Length: 65536\r\n", limit, b"retry-at-limit"),
        "over-limit": ("Content-Length: 65537\r\n", limit + b"p", None),
        "chunked-trailer": ("Transfer-Encoding: chunked\r\nTrailer: X-Content-Info\r\n",
                            b"3\r\nabc\r\n3\r\ndef\r\n0\r\nX-Content-Info: end\r\n\r\n", b"retry-after-trailer"),
        "expect": ("Expect: 100-continue\r\nContent-Length: 4\r\n", b"", None),
        "large": ("Content-Length: 8388608\r\n", b"", None),
        "chunked-large": ("Transfer-Encoding: chunked\r\n", chunk * 5 + b"0\r\n\r\n", None),
        "pending": ("Content-Length: 4\r\n", b"", None),
        "partial": ("Content-Length: 4\r\n", b"p", None),
    }
    with (
        ThreadingHTTPServer((LOOPBACK, 0), Origin) as origin,
        running_service(binary, json.dumps(config), port),
    ):
        wait_for_controller(ctrl)
        Thread(target=origin.serve_forever, args=(0.02,), daemon=True).start()
        try:
            results = {name: probe(origin, port, token, *case) for name, case in cases.items()}
        finally:
            origin.shutdown()
    print(json.dumps({"reference": reference, "results": results}, sort_keys=True))
    for name, (_, _, body) in cases.items():
        if reference:
            # 固定版在首次请求带有正文时仍承诺可复用，却无法正常重试。
            if name in ("limit", "chunked-trailer"):
                # 未消费的正文会影响下一次解析。记录重试结果，不绑定具体错误码。
                assert results[name][0] is True, (name, results[name])
                continue
            expected = [True, {"empty": 200, "small": 501, "post": 501}.get(name)]
        else:
            expected = [False, None] if body is None else [True, 200]
        assert results[name] == expected, (name, results[name], expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not (args.candidate or args.reference_archive):
        parser.error("请提供 --candidate 或 --reference-archive")
    if args.reference_archive:
        with tempfile.TemporaryDirectory() as directory:
            exercise(install_reference(args.reference_archive, Path(directory)), True)
    if args.candidate:
        exercise(args.candidate.resolve(strict=True), False)


if __name__ == "__main__":
    main()
