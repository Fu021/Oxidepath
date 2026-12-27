#!/usr/bin/env python3
"""测量 Linux 回环上普通 HTTP 代理的长连接、单次 POST 及在途请求的内存。"""

import argparse
import asyncio
from contextlib import suppress
import json
from pathlib import Path
import platform
import resource
import sys
import tempfile

from bench_memory import EXTRA, LOOPBACK, available_ports, describe, install_reference, memory, running_process

# 客户端与直连出站若共用同一源地址和临时端口，会触发代理的回环检测。
CLIENT_IP = "127.0.0.2"


async def head(reader):
    text = await reader.readuntil(b"\r\n\r\n")
    start, *fields = text.decode("latin1").split("\r\n")
    headers = {}
    for field in fields:
        if field:
            name, value = field.split(":", 1)
            name = name.lower()
            if name == "connection" and name in headers:
                value = headers[name] + "," + value
            headers[name] = value.strip()
    if "transfer-encoding" in headers:
        raise ValueError("expected a fixed-length message")
    length = int(headers.get("content-length", "0"))
    if length < 0:
        raise ValueError("negative length")
    close = "close" in {part.strip().lower() for part in headers.get("connection", "").split(",")}
    return start, length, close


async def verify(reader, expected, *, request_name=""):
    status, length, closing = await head(reader)
    if status.split()[1:2] != ["200"] or length != len(expected) or await reader.readexactly(length) != expected:
        path = f" for {request_name}" if request_name else ""
        raise ValueError(f"HTTP reply mismatch{path} ({status}, {length} bytes)")
    return closing


async def close(writer):
    writer.close()
    with suppress(OSError):
        await writer.wait_closed()


class Origin:
    def __init__(self):
        self.total = self.active = self.pending = self.requests = 0
        self.invalid = []

    async def serve(self, reader, writer):
        self.total += 1
        self.active += 1
        try:
            while True:
                start, size, _ = await head(reader)
                method, path, _ = start.split()
                if method == "POST" and size:
                    self.pending += 1
                    try:
                        body = await reader.readexactly(size)
                    finally:
                        self.pending -= 1
                elif method == "GET" and not size:
                    body = path.encode()
                else:
                    raise ValueError("unexpected request")
                self.requests += 1
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode())
                writer.write(body)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        except ValueError as error:
            self.invalid.append(str(error))
        finally:
            self.active -= 1
            await close(writer)


async def measure(port, pid, args):
    origin = Origin()
    clients = []
    samples = []
    limit = asyncio.Semaphore(16)
    payload = bytes(range(256)) * (args.bytes // 256)
    prefix = payload[:-4]

    def sample():
        return memory(pid) | {
            "origin_active": origin.active, "origin_total": origin.total, "origin_pending": origin.pending,
            "fds": len(list(Path(f"/proc/{pid}/fd").iterdir())),
        }

    async def monitor():
        while True:
            samples.append(sample())
            await asyncio.sleep(0.02)

    async with await asyncio.start_server(origin.serve, LOOPBACK, 0, backlog=1024) as server:
        address = f"{LOOPBACK}:{server.sockets[0].getsockname()[1]}"

        def request(path, length=0):
            method = "POST" if length else "GET"
            policy = "close" if args.single_post else "keep-alive"
            return (
                f"{method} http://{address}/{path} HTTP/1.1\r\nHost: {address}\r\n"
                f"Proxy-Connection: {policy}\r\nContent-Length: {length}\r\n\r\n"
            ).encode()

        async def connect(index):
            async with limit:
                reader, writer = await asyncio.open_connection(LOOPBACK, port, local_addr=(CLIENT_IP, 0))
                clients.append((reader, writer, index))
                if args.single_post:
                    return False
                writer.write(request(f"before/{index}"))
                await writer.drain()
                return await verify(reader, f"/before/{index}".encode(), request_name=f"GET /before/{index}")

        async def start(writer, index):
            writer.write(request(f"data/{index}", args.bytes))
            writer.write(prefix)
            await writer.drain()

        async def finish(reader, writer, index):
            suffix = index.to_bytes(4, "big")
            writer.write(suffix)
            await writer.drain()
            closing = await verify(reader, prefix + suffix, request_name=f"POST /data/{index}")
            if args.single_post:
                return
            if closing:
                raise ValueError("unexpected close after POST on a persistent connection")
            writer.write(request(f"after/{index}"))
            await writer.drain()
            await verify(reader, f"/after/{index}".encode(), request_name=f"GET /after/{index}")

        await asyncio.sleep(1)
        result = {"idle": sample()}
        try:
            async with asyncio.timeout(90):
                closes = await asyncio.gather(*(connect(i) for i in range(args.count)))
                if args.ready_hold:
                    await asyncio.sleep(args.ready_hold)
                result["ready"] = sample()
                if any(closes):
                    # 首轮 GET 已全部校验。明确拒绝复用的程序无法完成同一连接上的第二次请求。
                    if not all(closes) or origin.requests != args.count or origin.invalid:
                        raise ValueError("inconsistent keep-alive support")
                    return result | {"requests": origin.requests, "unsupported": "Connection: close after GET"}
                sampler = asyncio.create_task(monitor())
                try:
                    # 保留最后四字节的连接编号，让所有 POST 同时处于未完成状态。
                    await asyncio.gather(*(start(w, i) for _, w, i in clients))
                    await asyncio.sleep(0.5)
                    result["sending"] = sample()
                    samples.append(result["sending"])
                    await asyncio.gather(*(finish(*client) for client in clients))
                    samples.append(sample())
                finally:
                    sampler.cancel()
                    with suppress(asyncio.CancelledError):
                        await sampler
                result["peak"] = max(samples, key=lambda point: point["rss_mib"])
                result["samples"] = len(samples)
                await asyncio.sleep(args.hold)
                result["held"] = sample()
        except Exception as error:
            error.add_note(f"origin connections={origin.total}, pending={origin.pending}, requests={origin.requests}")
            raise
        finally:
            await asyncio.gather(*(close(w) for _, w, _ in clients))
        await asyncio.sleep(args.cooldown)
        result["after"] = sample()
        result["requests"] = origin.requests
        expected = args.count if args.single_post else 3 * args.count
        if origin.invalid or origin.requests != expected or origin.pending:
            raise RuntimeError(f"unexpected origin requests: {origin.requests}, errors: {origin.invalid[:2]}")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meow", required=True, type=Path)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--count", type=int, default=500)
    parser.add_argument("--bytes", type=int, default=65_536)
    parser.add_argument("--ready-hold", type=int, default=0, help="Seconds to hold all clients before starting POSTs.")
    parser.add_argument("--hold", type=int, default=2)
    parser.add_argument("--cooldown", type=int, default=10)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--single-post", action="store_true", help="send only the POST on each client connection")
    parser.add_argument("--log-level", choices=("silent", "warning"), default="silent",
                        help="Collect proxy warnings for a failed measurement.")
    args = parser.parse_args()
    if min(args.rounds, args.count, args.bytes) < 1 or args.bytes % 256 or min(args.ready_hold, args.hold, args.cooldown) < 0:
        parser.error("use positive counts, payloads in multiples of 256 and non-negative waits")
    _, limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(limit, 20_000), limit))
    with tempfile.TemporaryDirectory() as tmp:
        binaries = {
            "mihomo": install_reference(args.reference_archive, Path(tmp)),
            "meow": args.meow.resolve(strict=True),
            "baseline": args.baseline.resolve(strict=True),
            "candidate": args.candidate.resolve(strict=True),
        }
        port, = available_ports(1, udp=True)
        config = {"log-level": args.log_level, "mixed-port": port, "rules": ["MATCH,DIRECT"]}
        report = {
            "machine": platform.machine(), "count": args.count, "bytes": args.bytes, "client_ip": CLIENT_IP,
            "scenario": "single-post" if args.single_post else "keep-alive",
            "ready_hold_seconds": args.ready_hold, "hold_seconds": args.hold,
            "cooldown_seconds": args.cooldown, "config": config,
            "binaries": {n: describe(b) for n, b in binaries.items()}, "rounds": [],
        }
        order = list(binaries)
        for number in range(1, args.rounds + 1):
            row = {}
            for name in order:
                body = json.dumps(config | EXTRA.get(name, {}))
                try:
                    with running_process(binaries[name], body, port) as (_, process):
                        res = asyncio.run(measure(port, process.pid, args))
                except Exception as error:
                    error.add_note(f"{report['scenario']} round={number}, program={name}")
                    raise
                row[name] = res
                if "unsupported" in res:
                    print(name, res["requests"], res["unsupported"], file=sys.stderr, flush=True)
                    continue
                columns = ("idle", "ready", "sending", "peak", "held", "after")
                print(name, res["requests"], [res[k]["rss_mib"] for k in columns], res["sending"]["origin_pending"],
                      res["held"]["origin_total"], file=sys.stderr, flush=True)
            report["rounds"].append(row)
            order = order[1:] + order[:1]
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
