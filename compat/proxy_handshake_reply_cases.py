"""SOCKS5 与 HTTP 上游代理的异常握手回复，与固定版对比。

用例为每种回复各起一个回环上游，让 SOCKS5 或 HTTP 节点经 HTTP 正向代理访问，记录应答、
耗时区间以及上游收到的连接数。固定版的 SOCKS5 客户端只检查方法协商：版本不是 5、选择了
未配置的用户名密码认证或其他方法时握手失败并重试；CONNECT 回复的版本号与状态码不被检查，
拒绝回复也算握手成功，连接随后在使用时失败。HTTP 客户端对 `200` 以外的状态和无法解析的
回复都会重试。
"""

import argparse
from contextlib import ExitStack, contextmanager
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
from direct_dial_retry_cases import bucket, read_all  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "proxy_handshake_reply_expected.json"
# 固定版把 CONNECT 的拒绝回复当作握手成功（#3671）。Oxidepath 与其他握手失败一样重试，原因见兼容性矩阵。
KEPT = dict.fromkeys(("socks5-refused", "socks5-general-failure"), ["HTTP/1.1 502 Bad Gateway", "retried", 10])
TARGET = "127.0.0.2"
BOUND = b"\x00\x01\x7f\x00\x00\x01\x00\x50"
# Method selection reply, then the CONNECT reply; `None` closes after the method reply.
SOCKS = {
    "succeeded": (b"\x05\x00", b"\x05\x00" + BOUND),
    "refused": (b"\x05\x00", b"\x05\x05" + BOUND),
    "general-failure": (b"\x05\x00", b"\x05\x01" + BOUND),
    "reply-version-4": (b"\x05\x00", b"\x04\x00" + BOUND),
    "reply-reserved-set": (b"\x05\x00", b"\x05\x00\x07\x01\x7f\x00\x00\x01\x00\x50"),
    "reply-bad-address-type": (b"\x05\x00", b"\x05\x00\x00\x09\x7f\x00\x00\x01\x00\x50"),
    "reply-truncated": (b"\x05\x00", b"\x05\x00\x00"),
    "close-after-method": (b"\x05\x00", b""),
    "no-acceptable-method": (b"\x05\xff", None),
    "method-version-4": (b"\x04\x00", None),
    "unoffered-password-method": (b"\x05\x02", None),
    "unoffered-gssapi-method": (b"\x05\x01", None),
}
HTTP = {
    "ok": b"HTTP/1.1 200 OK\r\n\r\n",
    "created": b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n",
    "continue-then-ok": b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
    "forbidden": b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
    "auth-required": b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
    "not-allowed": b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
    "bad-gateway": b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
    "unavailable": b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
    "garbage": b"garbage\r\n\r\n",
    "http10-ok": b"HTTP/1.0 200 OK\r\n\r\n",
}


@contextmanager
def upstream(answer):
    """Counts connections and answers each with `answer(connection)`, then closes it."""
    server = socket.create_server((LOOPBACK, 0))
    server.settimeout(0.1)
    stop = threading.Event()
    accepted = [0]

    def handle(connection):
        with connection:
            connection.settimeout(2)
            try:
                answer(connection)
            except OSError:
                pass

    def serve():
        while not stop.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            accepted[0] += 1
            threading.Thread(target=handle, args=(connection,), daemon=True).start()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield server.getsockname()[1], accepted
    finally:
        stop.set()
        worker.join()
        server.close()


def socks_answer(method, reply):
    def answer(connection):
        connection.recv(64)
        connection.sendall(method)
        if reply is not None:
            connection.recv(512)
            connection.sendall(reply)

    return answer


def http_answer(reply):
    def answer(connection):
        request = b""
        while b"\r\n\r\n" not in request and (chunk := connection.recv(512)):
            request += chunk
        connection.sendall(reply)

    return answer


def forward(port, target_port):
    with socket.create_connection((LOOPBACK, port), timeout=10) as client:
        started = time.monotonic()
        authority = f"{TARGET}:{target_port}"
        client.sendall(f"GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
        reply = read_all(client)
        return reply.split(b"\r\n", 1)[0].decode(), bucket(time.monotonic() - started)


def exercise(binary):
    from run import running_process

    mixed, controller = available_ports(2)
    results = {}
    with ExitStack() as stack:
        echo = stack.enter_context(stream_origin())
        upstreams = {}
        for name, (method, reply) in SOCKS.items():
            upstreams[f"socks5-{name}"] = ("socks5", *stack.enter_context(upstream(socks_answer(method, reply))))
        for name, reply in HTTP.items():
            upstreams[f"http-{name}"] = ("http", *stack.enter_context(upstream(http_answer(reply))))
        names = list(upstreams)
        proxies = [
            {"name": name, "type": kind, "server": LOOPBACK, "port": port}
            for name, (kind, port, _) in upstreams.items()
        ]
        rules = [f"DST-PORT,{echo},DIRECT"] + [f"DST-PORT,{20000 + index},{name}" for index, name in enumerate(names)]
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": proxies, "rules": [*rules, "MATCH,DIRECT"],
        }
        with running_process(binary, json.dumps(config), controller):
            wait_for_controller(controller)
            wait_for_stream(mixed, echo)
            for index, name in enumerate(names):
                accepted = upstreams[name][2]
                before = accepted[0]
                status, elapsed = forward(mixed, 20000 + index)
                time.sleep(0.1)
                results[name] = [status, elapsed, accepted[0] - before]
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite proxy_handshake_reply_expected.json.")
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
            expected = json.loads(EXPECTED.read_text(encoding="utf-8")) | KEPT
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"proxy-handshake-reply: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
