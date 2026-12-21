"""`REJECT-DROP` 满 60 秒后的关闭方式，与固定版对比。

固定版的 `dropConn` 让下载方向的读取挂起 60 秒后返回结束，写入则立即失败，只结束上传方向。
客户端在这 60 秒内发过数据或关闭了写端时，到期后整条连接关闭；一直空闲时到期只关闭下载方向，
之后客户端再发数据才关闭连接。用例经 SOCKS5 和 HTTP CONNECT 并行建立几条连接，记录收到结束
的时刻（以秒取整），以及之后每隔 0.3 秒写入、直到写入失败前成功的次数：半关闭的连接还会读走
第一次写入，完全关闭的连接则用 RST 拒绝。
"""

import argparse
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
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "reject_drop_hold_expected.json"
TARGET = (LOOPBACK, 80)
HOLD_LIMIT = 90
BEHAVIOURS = ("idle", "data", "data-late", "shutdown")


def socks_connect(port):
    client = socket.create_connection((LOOPBACK, port), timeout=5)
    client.sendall(b"\x05\x01\x00")
    assert client.recv(2) == b"\x05\x00"
    client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET[0]) + TARGET[1].to_bytes(2, "big"))
    reply = client.recv(10)
    return client, reply[:2].hex()


def http_connect(port):
    client = socket.create_connection((LOOPBACK, port), timeout=5)
    client.sendall(f"CONNECT {TARGET[0]}:{TARGET[1]} HTTP/1.1\r\n\r\n".encode())
    reply = b""
    while b"\r\n\r\n" not in reply:
        chunk = client.recv(1)
        assert chunk, reply
        reply += chunk
    return client, reply.split(b"\r\n", 1)[0].decode()


def late_writes(client):
    """Counts writes accepted before the connection refuses them."""
    for count in range(3):
        try:
            client.sendall(b"late")
        except OSError:
            return count
        time.sleep(0.3)
    return 3


def observe(connect, port, behaviour, results, key):
    client, reply = connect(port)
    with client:
        started = time.monotonic()
        if behaviour == "data":
            client.sendall(b"early")
        elif behaviour == "data-late":
            time.sleep(30)
            client.sendall(b"late-start")
        elif behaviour == "shutdown":
            client.shutdown(socket.SHUT_WR)
        client.settimeout(HOLD_LIMIT)
        try:
            ending = "eof" if client.recv(64) == b"" else "data"
        except ConnectionResetError:
            ending = "reset"
        except TimeoutError:
            ending = "timeout"
        elapsed = round(time.monotonic() - started)
        writes = late_writes(client) if behaviour != "shutdown" else None
    results[key] = {"reply": reply, "ending": ending, "seconds": elapsed, "late-writes": writes}


def exercise(binary):
    from run import running_process

    socks, mixed, controller = available_ports(3)
    results = {}
    with stream_origin() as echo:
        config = {
            "socks-port": socks, "mixed-port": mixed,
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            # The reference closes connections that arrive before it finishes loading.
            "rules": [f"DST-PORT,{echo},DIRECT", "MATCH,REJECT-DROP"],
        }
        with running_process(binary, json.dumps(config), controller):
            wait_for_controller(controller)
            wait_for_stream(mixed, echo)
            threads = [
                threading.Thread(target=observe, args=(connect, port, behaviour, results, f"{label}-{behaviour}"))
                for label, connect, port in (("socks5", socks_connect, socks), ("http-connect", http_connect, mixed))
                for behaviour in BEHAVIOURS
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite reject_drop_hold_expected.json.")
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
            print(f"reject-drop-hold: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
