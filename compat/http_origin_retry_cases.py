"""HTTP 代理复用的源站连接在收到请求后关闭时，是否换一条连接重发，与固定版对比。

源站在同一连接上先正常应答，再对下一个请求执行指定动作：直接关闭、复位、只应答一部分后关闭等。比较客户端
得到的状态码、源站收到的请求（按连接编号）和请求正文。另覆盖首条连接就失败、重发后再次失败，以及能否重发
的请求方法与标头。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402
from http_origin_idle_cases import CLIENT, OK, warm  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "http_origin_retry_expected.json"
RESET = struct.pack("ii", 1, 0)
# 动作按源站收到请求的先后依次使用，用完后正常应答。
CASES = {
    "close": ("GET", {}, b"", ["ok", "close"]),
    "reset": ("GET", {}, b"", ["ok", "reset"]),
    "close-first": ("GET", {}, b"", ["close"]),
    "close-twice": ("GET", {}, b"", ["ok", "close", "close"]),
    "partial-status": ("GET", {}, b"", ["ok", "partial"]),
    "informational": ("GET", {}, b"", ["ok", "informational"]),
    "garbage": ("GET", {}, b"", ["ok", "garbage"]),
    "head": ("HEAD", {}, b"", ["ok", "close"]),
    "options": ("OPTIONS", {}, b"", ["ok", "close"]),
    "trace": ("TRACE", {}, b"", ["ok", "close"]),
    "delete": ("DELETE", {}, b"", ["ok", "close"]),
    "put": ("PUT", {}, b"body", ["ok", "close"]),
    "post": ("POST", {}, b"body", ["ok", "close"]),
    "post-empty": ("POST", {}, b"", ["ok", "close"]),
    "get-body": ("GET", {}, b"body", ["ok", "close"]),
    "post-key": ("POST", {"Idempotency-Key": "1"}, b"", ["ok", "close"]),
    "post-x-key": ("POST", {"X-Idempotency-Key": "1"}, b"", ["ok", "close"]),
    "post-key-body": ("POST", {"Idempotency-Key": "1"}, b"body", ["ok", "close"]),
    "lowercase": ("get", {}, b"", ["ok", "close"]),
}


class Origin:
    def __init__(self, actions):
        self.listener = socket.create_server((LOOPBACK, 0))
        self.listener.settimeout(2)
        self.port = self.listener.getsockname()[1]
        self.actions, self.seen = list(actions), []

    def serve(self, connection, stream):
        with stream, stream.makefile("rb") as reader:
            while line := reader.readline():
                fields, length = {}, 0
                while (header := reader.readline().strip()):
                    name, _, value = header.partition(b":")
                    fields[name.lower()] = value.strip()
                length = int(fields.get(b"content-length", 0))
                body = reader.read(length)
                self.seen.append([connection, line.split()[0].decode(), body.decode()])
                action = self.actions.pop(0) if self.actions else "ok"
                if action == "ok":
                    stream.sendall(OK if line.split()[0] != b"HEAD" else OK[:-2])
                    continue
                if action == "partial":
                    stream.sendall(b"HTTP/1.1 20")
                elif action == "informational":
                    stream.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n")
                elif action == "garbage":
                    stream.sendall(b"garbage\r\n\r\n")
                elif action == "reset":
                    stream.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET)
                return

    def run(self, pool):
        connection = 0
        while True:
            try:
                stream, _ = self.listener.accept()
            except OSError:
                return
            connection += 1
            stream.settimeout(TIMEOUT)
            pool.submit(self.serve, connection, stream)


def answer(reader, method):
    line = reader.readline()
    if not line:
        return "closed"
    length = 0
    while (header := reader.readline().strip()):
        if header.lower().startswith(b"content-length:"):
            length = int(header.split(b":")[1])
    body = b"" if method == "HEAD" else reader.read(length)
    return [int(line.split()[1]), body.decode() if line.split()[1] == b"200" else ""]


def measure(proxy, case):
    method, headers, body, actions = CASES[case]
    origin = Origin(actions)
    with ThreadPoolExecutor(5) as pool, origin.listener, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as client, client.makefile("rb") as reader:
        pool.submit(origin.run, pool)

        def ask(method, headers, body):
            fields = {"Host": f"{LOOPBACK}:{origin.port}", "Proxy-Connection": "keep-alive"} | headers
            if body or method == "POST":
                fields["Content-Length"] = len(body)
            head = "".join(f"{name}: {value}\r\n" for name, value in fields.items())
            client.sendall(f"{method} http://{LOOPBACK}:{origin.port}/ HTTP/1.1\r\n{head}\r\n".encode() + body)
            while (result := answer(reader, method))[0] == 103:
                pass
            return result

        replies = [ask("GET", {}, b"")] if actions[0] == "ok" else []
        replies.append(ask(method, headers, body))
        return {"replies": replies, "requests": origin.seen}


def exercise(binary):
    from reload_cases import available_ports
    from run import running_service

    proxy, = available_ports(1)
    config = {"mixed-port": proxy, "rules": ["MATCH,DIRECT"]}
    with running_service(binary, json.dumps(config), proxy), ThreadPoolExecutor(6) as pool:
        warm(proxy)
        return dict(zip(CASES, pool.map(lambda case: measure(proxy, case), CASES)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite http_origin_retry_expected.json.")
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
        print(f"http-origin-retry: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
