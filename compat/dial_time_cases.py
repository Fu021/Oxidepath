"""核对首次握手与重拨共用的时限，以及 GOST Relay 延迟回复的处理。"""

from contextlib import ExitStack
import json
from queue import Empty, Queue
import socket
import socketserver
import struct
import time

from controller_cases import LOOPBACK
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from udp_cases import udp_socket


class SlowUpstream(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(12)
        kind = self.server.kind
        if kind == "http":
            assert self.rfile.readline().startswith(b"CONNECT ")
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
        elif kind == "socks5":
            assert self.rfile.read(3) == b"\x05\x01\x00"
        else:
            version, command, size = struct.unpack(">BBH", self.rfile.read(4))
            assert version == 1 and command in (1, 0x81)
            assert len(self.rfile.read(size)) == size
        self.server.requests.put(None)
        first = self.server.requests.qsize() == 1
        if first:
            self.server.started = time.monotonic()
        if self.server.retry and first:
            time.sleep(1.5)
            return
        if kind == "gost-relay":
            # 自 v1.19.35 起写完请求即完成拨号，回复在首次读取时处理，失败也不再重拨。
            if not self.server.retry and not first:
                return
            time.sleep(max(0, self.server.started + self.server.delay - time.monotonic()))
            if not self.server.retry:
                self.wfile.write(b"\x01\x02\0\0")
                self.server.done.put("refused")
                return
            self.wfile.write(b"\x01\0\0\0")
            expected = b"\0\x03one" if command == 0x81 else b"one"
            if self.rfile.read(len(expected)) != expected:
                self.server.done.put("gone")
                return
            self.wfile.write(expected)
            self.server.done.put("accepted")
            return
        try:
            assert not self.rfile.read(1)
        except ConnectionError:
            pass
        self.server.done.put(time.monotonic())


def gost_client_reply(client, udp, frame, proxy):
    """返回客户端最终收到的回显，连接失败或超时时为空。"""
    client.settimeout(3)
    try:
        if udp:
            return client.recvfrom(65535) == (frame, (LOOPBACK, proxy))
        with client.makefile("rb") as stream:
            status = stream.readline().split()
            while stream.readline() not in (b"\r\n", b""):
                pass
            return {"status": status[1].decode() if len(status) > 1 else None, "data": stream.read(3).decode()}
    except OSError:
        return None


def exercise_dial_time(binary, running_service, socks_address):
    results = {}
    with ExitStack() as stack:
        ready = stack.enter_context(stream_origin())
        proxy, = available_ports(1, udp=True)
        proxies, servers = [], {}
        rules = [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT"]
        for kind, udp, delay in (
            ("http", False, 0),
            ("socks5", False, 0),
            ("socks5", True, 0),
            ("gost-relay", False, 6.25),
            ("gost-relay", True, 6.25),
            ("gost-relay", False, 11.5),
            ("gost-relay", True, 11.5),
        ):
            for retry in (False, True):
                name = f"{kind}-{'udp' if udp else 'tcp'}-{'retry' if retry else 'first'}"
                if delay > 10:
                    name = "delayed-" + name
                relay = stack.enter_context(forward_relay(SlowUpstream))
                relay.kind, relay.retry, relay.done = kind, retry, Queue()
                relay.delay = delay
                port = 12340 + len(proxies)
                proxies.append({
                    "type": kind, "name": name, "server": LOOPBACK,
                    "port": relay.server_address[1], "udp": udp,
                })
                servers[name] = (relay, udp, port)
                rules.append(f"DST-PORT,{port},{name}")
        config = {"mixed-port": proxy, "proxies": proxies, "rules": rules + ["MATCH,REJECT"]}
        with running_service(binary, json.dumps(config), proxy):
            wait_for_stream(proxy, ready)
            clients = {}
            for name, (_, udp, port) in servers.items():
                if udp:
                    client = stack.enter_context(udp_socket(timeout=3))
                    client.sendto(b"\0\0\0" + socks_address(LOOPBACK, port) + b"one", (LOOPBACK, proxy))
                else:
                    client = stack.enter_context(socket.create_connection((LOOPBACK, proxy), 3))
                    target = f"{LOOPBACK}:{port}"
                    client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\none".encode())
                clients[name] = client
            for name, (relay, udp, port) in servers.items():
                key = "dial-retry-time-" + name
                if relay.kind == "gost-relay":
                    # 握手失败后关闭的连接不一定再拨，等待窗口内无结果时记为空。
                    try:
                        end = relay.done.get(timeout=16)
                    except Empty:
                        end = None
                    results[key] = {"late-reply": end, "client": gost_client_reply(
                        clients[name], udp, b"\0\0\0" + socks_address(LOOPBACK, port) + b"one", proxy)}
                else:
                    end = relay.done.get(timeout=16)
                    elapsed = end - relay.started
                    results[key] = {"five-seconds": 4.25 <= elapsed < 5.9}
            # 拒绝回复后保留观察窗口，覆盖首个 10 毫秒退避。
            time.sleep(0.25)
            for name, (relay, _, _) in servers.items():
                results["dial-retry-time-" + name]["attempts"] = relay.requests.qsize()
    return results
