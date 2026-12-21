"""HTTPS 测速地址与连接异常，与固定版对比。

被测进程以 `SSL_CERT_FILE` 信任回环测试 CA。`GET /proxies/DIRECT/delay` 依次测：受信任的 HTTPS 源站、
另一 CA 签发的证书、名称不符的证书、HTTPS 上返回 404 且期望 204、TLS 握手后立即断开，以及明文源站
接受后立即断开、只回状态行后断开、返回 302。记录状态码、是否给出正延迟和错误正文，并记录测速后
`DIRECT` 在该地址上的存活状态。
"""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "delay_https_expected.json"
NAME = "delay.test"


@contextmanager
def origin(answer, context=None):
    listener = socket.create_server((LOOPBACK, 0))
    listener.settimeout(0.1)
    stop = threading.Event()

    def handle(raw):
        with raw:
            raw.settimeout(5)
            try:
                if context is None:
                    answer(raw)
                else:
                    with context.wrap_socket(raw, server_side=True) as secured:
                        answer(secured)
            except (OSError, ssl.SSLError):
                pass

    def serve():
        while not stop.is_set():
            try:
                raw, _ = listener.accept()
            except TimeoutError:
                continue
            threading.Thread(target=handle, args=(raw,), daemon=True).start()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        worker.join()
        listener.close()


def respond(status):
    def answer(connection):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                return
            data += chunk
        connection.sendall(status + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    return answer


def close_after_request(connection):
    connection.recv(4096)


def status_line_only(connection):
    connection.recv(4096)
    connection.sendall(b"HTTP/1.1 204 No Content\r\n")


def server_context(directory, authority, name, label):
    certificate, key = issue_certificate(
        directory, authority, label, f"subjectAltName=DNS:{name}\nextendedKeyUsage=serverAuth\n",
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    return context


def exercise(binary):
    from run import running_process

    results = {}
    with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
        directory = Path(temporary)
        trusted = certificate_authority(directory)
        other = directory / "other"
        other.mkdir()
        untrusted = certificate_authority(other)
        good = server_context(directory, trusted, NAME, "good")
        foreign = server_context(other, untrusted, NAME, "foreign")
        misnamed = server_context(directory, trusted, "other.test", "misnamed")
        ok = respond(b"HTTP/1.1 204 No Content")
        cases = {
            "https-trusted": ("https", stack.enter_context(origin(ok, good)), "*"),
            "https-untrusted": ("https", stack.enter_context(origin(ok, foreign)), "*"),
            "https-misnamed": ("https", stack.enter_context(origin(ok, misnamed)), "*"),
            "https-unexpected-status": (
                "https", stack.enter_context(origin(respond(b"HTTP/1.1 404 Not Found"), good)), "204",
            ),
            "https-closed-after-handshake": ("https", stack.enter_context(origin(close_after_request, good)), "*"),
            "http-closed-after-request": ("http", stack.enter_context(origin(close_after_request)), "*"),
            "http-status-line-only": ("http", stack.enter_context(origin(status_line_only)), "*"),
            "http-redirect": ("http", stack.enter_context(origin(respond(b"HTTP/1.1 302 Found\r\nLocation: /x"))), "*"),
        }
        mixed, controller = available_ports(2)
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "hosts": {NAME: LOOPBACK}, "rules": ["MATCH,DIRECT"],
        }
        environment = {"SSL_CERT_FILE": str(trusted[0])}
        stack.enter_context(running_process(binary, json.dumps(config), controller, environment=environment))
        wait_for_controller(controller)
        # The reference controller listens before it applies the configuration.
        deadline = time.monotonic() + 10
        while not request(controller, "/rules").get("body", {}).get("rules"):
            if time.monotonic() > deadline:
                raise RuntimeError("the rules did not load")
            time.sleep(0.05)
        for label, (scheme, port, expected) in cases.items():
            url = f"{scheme}://{NAME}:{port}/generate_204"
            query = f"?url={quote(url, safe='')}&timeout=3000&expected={expected}"
            response = request(controller, "/proxies/DIRECT/delay" + query)
            body = response.get("body", {})
            state = request(controller, "/proxies/DIRECT")["body"]
            extra = state.get("extra", {}).get(url, {})
            results[label] = {
                "status": response["status"],
                "positive": body.get("delay", 0) > 0,
                "message": body.get("message"),
                "alive": extra.get("alive"),
                "history-delay-positive": [item["delay"] > 0 for item in extra.get("history", [])],
            }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite delay_https_expected.json.")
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
            print(f"delay-https: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
