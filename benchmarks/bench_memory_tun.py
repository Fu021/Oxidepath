#!/usr/bin/env python3
"""比较 TUN 入站在空闲、300 条连接、传输期间、传输后和断开后的常驻内存。

脚本在 `unshare -rn` 的网络命名空间中运行，不改动宿主网络。客户端连接经 TUN 进入，由规则转给回环 SOCKS5 服务。mihomo 的
`system` 栈使用内核套接字，其缓冲不计入进程内存；`gvisor` 栈与 Oxidepath 一样在进程内保存缓冲。
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import resource
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import time

from bench_memory import download, memory, transfer_all, upload

LOOPBACK = "127.0.0.1"
DEVICE = "memtun0"
CONNECTIONS = 300
# meow-rs 默认只接受 256 条并发连接。
EXTRA = {"meow": {"max-connections": 0}}


def receive(connection, size):
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def serve(connection):
    """长度非零时返回数据，零前缀后跟上传长度，核对内容后确认。"""
    block = b"x" * 65536
    with connection:
        try:
            receive(connection, receive(connection, 2)[1])
            connection.sendall(b"\x05\x00")
            kind = receive(connection, 4)[3]
            receive(connection, {1: 4, 4: 16}[kind] + 2)
            connection.sendall(b"\x05\x00\x00\x01" + bytes(6))
            while True:
                remaining = struct.unpack("!I", receive(connection, 4))[0]
                if remaining == 0:
                    checked_payload(connection, struct.unpack("!I", receive(connection, 4))[0])
                    connection.sendall(b"1")
                    continue
                while remaining:
                    count = min(remaining, len(block))
                    connection.sendall(block[:count])
                    remaining -= count
        except (EOFError, OSError):
            pass


def accept(listener):
    while True:
        connection, _ = listener.accept()
        Thread(target=serve, args=(connection,), daemon=True).start()


def checked_download(client, size):
    """同一连接再次传输时，验证内容以及长度，不能把断流计作下载完成。"""
    client.sendall(struct.pack("!I", size))
    checked_payload(client, size)


def checked_payload(client, size):
    while size:
        data = client.recv(min(65536, size))
        if not data or data != b"x" * len(data):
            raise ConnectionError(f"invalid transfer with {size} bytes remaining")
        size -= len(data)


def reuse_connections(clients, pid, samples, transfer=checked_download):
    # 首次进入时已经等过 1 秒。每轮复用全部原连接，不重新拨号。
    size = 1_000_000
    for pause in (1, 5, 15):
        if pause > 1:
            time.sleep(pause)
        samples[f"open-idle-{pause}s"] = memory(pid)
        start = time.monotonic()
        peak = transfer_all(clients, size, pid, transfer, batch=50)
        elapsed = time.monotonic() - start
        samples[f"resumed-{pause}s-peak"] = peak | {
            "seconds": round(elapsed, 6),
            "payload_mbit_s": round(len(clients) * size * 8 / elapsed / 1e6, 2),
        }


@contextmanager
def proxy(binary, stack, port, extra):
    """在当前独立网络命名空间内启动代理，路由安装成功后返回进程号。"""
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "config.yaml"
        config.write_text(json.dumps({
            "mixed-port": 18080,
            "tun": {"enable": True, "stack": stack, "device": DEVICE, "inet4-address": ["198.18.0.1/30"],
                    "auto-route": False, "auto-detect-interface": False},
            "proxies": [{"name": "socks", "type": "socks5", "server": LOOPBACK, "port": port}],
            "rules": ["MATCH,socks"],
        } | extra))
        with (Path(directory) / "proxy.log").open("w") as log:
            process = subprocess.Popen([binary, "-d", directory, "-f", config], stdout=log, stderr=subprocess.STDOUT)
        try:
            route = ["ip", "route", "add", "203.0.113.0/24", "dev", DEVICE]
            deadline = time.monotonic() + 10
            while subprocess.run(route, capture_output=True).returncode:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"failed to install route for {DEVICE} (exit={process.returncode})")
                time.sleep(0.2)
            yield process.pid
        finally:
            process.terminate()
            try:
                process.wait(20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise


def measure(binary, stack, port, extra, *, reuse=False, uploading=False):
    samples = {}
    with proxy(binary, stack, port, extra) as pid:
        time.sleep(3)
        samples["idle"] = memory(pid)
        clients = [
            socket.create_connection((f"203.0.113.{index % 250 + 1}", 80), timeout=30) for index in range(CONNECTIONS)
        ]
        time.sleep(3)
        samples["connected"] = memory(pid)
        direction, transfer = ("upload", upload) if uploading else ("download", download)
        for size in (20_000, 1_000_000):
            samples[f"{direction}-peak-{size}"] = transfer_all(clients, size, pid, transfer, batch=50)
            time.sleep(1)
            samples[f"{direction}ed-{size}"] = memory(pid)
        if reuse:
            reuse_connections(clients, pid, samples, upload if uploading else checked_download)
        for client in clients:
            client.close()
        time.sleep(28)
        samples["disconnected"] = memory(pid)
    return samples


def start_origin():
    _, limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(limit, 20_000), limit))
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    listener = socket.create_server((LOOPBACK, 0), backlog=2048)
    Thread(target=accept, args=(listener,), daemon=True).start()
    return listener


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="*", metavar="NAME=PATH")
    parser.add_argument("--meow", type=Path, help="meow-rs release pinned by meow-lock.json")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--reuse", action="store_true", help="保持原连接，分别静置 1、5、15 秒后再传输并核对内容")
    parser.add_argument("--upload", action="store_true", help="改为经 TUN 上传，服务端逐段核对内容并回复确认")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.inside:
        if args.meow is None:
            parser.error("--meow is required")
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))
        from run import install_reference

        with tempfile.TemporaryDirectory() as directory:
            reference = install_reference(args.reference_archive, Path(directory))
            command = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), "--inside"]
            if args.reuse:
                command.append("--reuse")
            if args.upload:
                command.append("--upload")
            raise SystemExit(subprocess.call([*command, f"mihomo={reference}", f"meow={args.meow.resolve(strict=True)}", *args.binaries]))
    listener = start_origin()
    report = {}
    for stack in ("system", "gvisor"):
        for name, path in (binary.split("=", 1) for binary in args.binaries):
            samples = measure(os.path.abspath(path), stack, listener.getsockname()[1], EXTRA.get(name, {}),
                              reuse=args.reuse, uploading=args.upload)
            report.setdefault(stack, {})[name] = samples
            print(stack, name, {stage: sample["rss_mib"] for stage, sample in samples.items()}, file=sys.stderr, flush=True)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
