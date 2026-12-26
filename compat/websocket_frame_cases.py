"""VLESS 与 Trojan 的 WebSocket 传输对各种帧的处理，与固定版对比。

入站由用例扮演 WebSocket 客户端，出站由用例扮演 WebSocket 服务端。连接双向通过数据后，用例发出一组帧或
结束其中一端，记录另一端收到的数据、被测程序回应的帧和两端连接的结局，再从另一端回写一次。覆盖文本帧、
分片、保留位和保留操作码、掩码不符、残缺帧、Ping、Pong、关闭帧及两个方向的半关闭。

另经中继连接固定版的 VMess 和 VLESS 对端，记录应用或目标一侧结束后，被测程序在线路上写出的帧。
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
from threading import Thread
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "websocket_frame_expected.json"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD = "ws-frame"
MASK = bytes([0x11, 0x22, 0x33, 0x44])
SETTLE = 0.5
CONTINUATION, TEXT, BINARY, CLOSE, PING, PONG = 0, 1, 2, 8, 9, 10


def frame(opcode, payload=b"", fin=True, reserved=0, flip=False, declared=None, extended=None):
    """`flip` 使掩码与发送方的角色不符，`extended` 指定长度字段的写法，`declared` 指定声明的长度。"""
    def encode(masked):
        length = len(payload) if declared is None else declared
        kind = extended or (127 if length > 0xFFFF else 126 if length > 125 else 0)
        head = bytes([fin << 7 | reserved << 4 | opcode, (masked != flip) << 7 | (kind or length)])
        head += {0: b"", 126: struct.pack(">H", length & 0xFFFF), 127: struct.pack(">Q", length)}[kind]
        if masked == flip:
            return head + payload
        return head + MASK + bytes(byte ^ MASK[index % 4] for index, byte in enumerate(payload))
    return encode


def closing(code, reason=b""):
    return frame(CLOSE, struct.pack(">H", code) + reason)


FRAMES = {
    "binary": [frame(BINARY, b"data")],
    "empty": [frame(BINARY), frame(BINARY, b"after")],
    "text": [frame(TEXT, b"data")],
    "text-invalid-utf8": [frame(TEXT, b"\xff\xfe\x80")],
    "lone-continuation": [frame(CONTINUATION, b"lost"), frame(BINARY, b"after")],
    "lone-continuation-fragments": [
        frame(CONTINUATION, b"lost", fin=False), frame(CONTINUATION, b"lost"), frame(BINARY, b"after"),
    ],
    **{f"opcode-{code}": [frame(code, b"data"), frame(BINARY, b"after")] for code in (3, 4, 5, 6, 7, 11, 15)},
    **{f"reserved-{bits}": [frame(BINARY, b"data", reserved=bits), frame(BINARY, b"after")] for bits in (1, 4, 7)},
    "wrong-masking": [frame(BINARY, b"data", flip=True), frame(BINARY, b"after")],
    "fragments": [
        frame(BINARY, b"one", fin=False), frame(CONTINUATION, b"two", fin=False), frame(CONTINUATION, b"three"),
        frame(BINARY, b"after"),
    ],
    "fragments-unfinished": [frame(BINARY, b"one", fin=False)],
    "fragments-with-ping": [
        frame(BINARY, b"one", fin=False), frame(PING, b"ping"), frame(CONTINUATION, b"two"), frame(BINARY, b"after"),
    ],
    "fragments-with-close": [frame(BINARY, b"one", fin=False), closing(1000)],
    "fragments-restarted": [
        frame(BINARY, b"one", fin=False), frame(BINARY, b"two"), frame(BINARY, b"after"),
    ],
    "extended-16": [frame(BINARY, b"data", extended=126)],
    "extended-64": [frame(BINARY, b"data", extended=127)],
    "length-high-bit": [frame(BINARY, b"data", declared=1 << 63 | 4)],
    "huge-declared": [frame(BINARY, b"start", declared=1 << 30)],
    "partial": [frame(BINARY, b"start", declared=100)],
    "large": [frame(BINARY, bytes(100_000))],
    "ping-empty": [frame(PING), frame(BINARY, b"after")],
    "ping-data": [frame(PING, b"ping"), frame(BINARY, b"after")],
    "ping-125": [frame(PING, bytes(125)), frame(BINARY, b"after")],
    "ping-126": [frame(PING, bytes(126)), frame(BINARY, b"after")],
    "ping-reserved": [frame(PING, b"ping", reserved=2), frame(BINARY, b"after")],
    "ping-wrong-masking": [frame(PING, b"ping", flip=True), frame(BINARY, b"after")],
    "pong-empty": [frame(PONG), frame(BINARY, b"after")],
    "pong-data": [frame(PONG, b"pong"), frame(BINARY, b"after")],
    "pong-200": [frame(PONG, bytes(200)), frame(BINARY, b"after")],
    "close-empty": [frame(CLOSE)],
    "close-one-byte": [frame(CLOSE, b"\x03")],
    "close-1000": [closing(1000)],
    "close-1001-reason": [closing(1001, b"going away")],
    "close-long-reason": [closing(1000, b"r" * 200)],
    "close-invalid-utf8": [closing(1000, b"\xff\xfe")],
    **{f"close-{code}": [closing(code)] for code in (0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 3000, 4999, 5000)},
    "close-then-data": [closing(1000), frame(BINARY, b"late")],
}
# 名称 -> (发送的字节之后，被测方向结束的方式)
ENDINGS = {
    "end-at-boundary": ([frame(BINARY, b"last")], "near-eof"),
    "end-in-header": ([lambda masked: frame(BINARY, b"last")(masked)[:1]], "near-eof"),
    "end-in-payload": ([frame(BINARY, b"start", declared=100)], "near-eof"),
    "end-in-fragments": ([frame(BINARY, b"one", fin=False)], "near-eof"),
    "near-reset": ([], "near-reset"),
    "far-end": ([], "far-eof"),
    "far-reset": ([], "far-reset"),
}


def connect_inbound(port):
    # 多个入站同时连着不同目标。先绑定端口，避免内核为测试客户端复用
    # 直连出站仍在使用的源地址，误触发代理自身的回环检测。
    return socket.create_connection((LOOPBACK, port), 10, source_address=(LOOPBACK, 0))


def enter(proxy, address, user=None):
    """以 SOCKS5 连接代理端口并请求目标；给出用户名时，由入口按用户名选择节点。"""
    stream = connect_inbound(proxy)
    if user is None:
        stream.sendall(b"\x05\x01\0")
    else:
        name = user.encode()
        stream.sendall(b"\x05\x01\x02\x01" + bytes([len(name)]) + name + b"\x01x")
        stream.recv(2)
    stream.recv(2)
    stream.sendall(b"\x05\x01\0\x01" + socket.inet_aton(address[0]) + struct.pack(">H", address[1]))
    stream.recv(10)
    return stream


def entrance(port, names):
    """一个按用户名选择节点的入口及其规则，免得每个节点占用一个监听端口。"""
    users = [{"username": name, "password": "x"} for name in names]
    listener = {"name": "entrance", "type": "mixed", "listen": LOOPBACK, "port": port, "users": users}
    return listener, [f"IN-USER,{name},{name}" for name in names]


class Watched:
    """记录收到的字节和连接的结局。"""

    def __init__(self, stream, data=b""):
        self.stream, self.data, self.end = stream, data, "open"

    def collect(self, duration=SETTLE):
        deadline = time.monotonic() + duration
        while self.end == "open" and (left := deadline - time.monotonic()) > 0:
            self.stream.settimeout(left)
            try:
                chunk = self.stream.recv(65536)
            except TimeoutError:
                break
            except OSError:
                # 还有未读数据时关闭会变成重置，只区分是否关闭。
                self.end = "closed"
                break
            if not chunk:
                self.end = "closed"
            self.data += chunk

    def take(self):
        data, self.data = self.data, b""
        return data

    def send(self, data):
        try:
            self.stream.sendall(data)
        except OSError:
            pass

    def finish(self, how):
        if how == "eof":
            self.stream.shutdown(socket.SHUT_WR)
            return
        self.stream.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.stream.close()
        self.end = "gone"


def decode(data, client):
    """把收到的字节拆成 `[首字节, 掩码, 内容]`，末尾不完整的部分原样列出。"""
    frames = []
    while data:
        if len(data) < 2:
            return frames + [data.hex()]
        kind, offset = data[1] & 0x7F, 2
        length = kind
        if kind > 125:
            size = 2 if kind == 126 else 8
            length, offset = int.from_bytes(data[2:2 + size], "big"), 2 + size
        mask, state = bytes(4), "none"
        if data[1] & 0x80:
            mask, offset = data[offset:offset + 4], offset + 4
            state = "random" if any(mask) else "zero"
        payload = data[offset:offset + length]
        if len(payload) < length:
            return frames + [data.hex()]
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        if client and state == "none":
            # 固定版客户端以 1002 关闭时打乱内容却不标记掩码，间隔四字节的异或与掩码无关。
            state, payload = "unmarked", bytes(a ^ b for a, b in zip(payload, payload[4:]))
        frames.append([f"{data[0]:02x}", state, printable(payload)])
        data = data[offset + length:]
    return frames


def printable(data):
    if len(data) > 256:
        return f"{len(data)} bytes {hashlib.sha256(data).hexdigest()[:16]}"
    return data.decode() if data.isascii() and data.decode().isprintable() else data.hex()


def receive_until(stream, marker, data=b""):
    while marker not in data:
        chunk = stream.recv(4096)
        if not chunk:
            raise EOFError(data)
        data += chunk
    return data


def request_header(protocol, port):
    address = socket.inet_aton(LOOPBACK)
    if protocol == "vless":
        return b"\0" + uuid.UUID(UUID).bytes + b"\0\x01" + struct.pack(">H", port) + b"\x01" + address
    secret = hashlib.sha224(PASSWORD.encode()).hexdigest().encode()
    return secret + b"\r\n\x01\x01" + address + struct.pack(">H", port) + b"\r\n"


def inbound(protocol, port):
    """返回扮演客户端的 WebSocket 一侧和目标一侧。"""
    with socket.create_server((LOOPBACK, 0)) as target:
        target.settimeout(10)
        near = connect_inbound(port)
        near.sendall((
            "GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(bytes(16)).decode()}\r\n\r\n"
        ).encode())
        receive_until(near, b"\r\n\r\n")
        header = request_header(protocol, target.getsockname()[1])
        near.sendall(frame(BINARY, header + b"hello")(True))
        far, _ = target.accept()
        far.settimeout(10)
    receive_until(far, b"hello")
    far.sendall(b"world")
    receive_until(near, b"world")
    return Watched(near), Watched(far)


def outbound(server, port):
    """返回扮演服务端的 WebSocket 一侧和本地客户端一侧。"""
    far = connect_inbound(port)
    far.sendall(b"\x05\x01\0")
    far.recv(2)
    far.sendall(b"\x05\x01\0\x01" + socket.inet_aton("192.0.2.1") + struct.pack(">H", 80))
    far.recv(10)
    far.sendall(b"hello")
    near, _ = server.accept()
    near.settimeout(10)
    head = receive_until(near, b"\r\n\r\n")
    key = next(line.split(b": ", 1)[1] for line in head.split(b"\r\n") if line.lower().startswith(b"sec-websocket-key"))
    accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    near.sendall(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n"
        b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
    )
    data = head.partition(b"\r\n\r\n")[2]
    while not any(isinstance(item, list) and item[2].endswith(("hello", b"hello".hex())) for item in decode(data, True)):
        data += near.recv(4096) or b""
    near.sendall(frame(BINARY, b"\0\0world")(False))
    receive_until(far, b"world")
    return Watched(near), Watched(far)


def observe(near, far, masked, frames, ending):
    for item in frames:
        near.send(item(masked))
    if ending is not None:
        side, how = ending.split("-")
        time.sleep(SETTLE / 2)
        (near if side == "near" else far).finish(how)
    result = {}
    with ThreadPoolExecutor(2) as pool:
        for step in ("first", "reply"):
            if step == "reply":
                # 从另一端回写，看这个方向是否仍可用。
                if far.end == "gone" or ending == "far-eof":
                    near.send(frame(BINARY, b"more")(masked))
                else:
                    far.send(b"answer")
            list(pool.map(lambda side: side.end == "gone" or side.collect(), (near, far)))
            result[step] = {
                "frames": decode(near.take(), not masked), "near": near.end,
                "data": printable(far.take()), "far": far.end,
            }
    near.stream.close()
    far.stream.close()
    return result


def exercise(binary):
    from reload_cases import available_ports
    from run import running_process
    from http_origin_idle_cases import warm
    from websocket_upgrade_cases import wait_for_port

    vless, trojan, mixed = available_ports(3)
    with socket.create_server((LOOPBACK, 0)) as server:
        server.settimeout(10)
        config = {
            "mixed-port": mixed, "log-level": "warning",
            "listeners": [
                {"name": "vless", "type": "vless", "listen": LOOPBACK, "port": vless, "proxy": "DIRECT",
                 "users": [{"username": "u", "uuid": UUID}], "ws-path": "/ws", "allow-insecure": True},
                {"name": "trojan", "type": "trojan", "listen": LOOPBACK, "port": trojan, "proxy": "DIRECT",
                 "users": [{"username": "u", "password": PASSWORD}], "ws-path": "/ws", "allow-insecure": True},
            ],
            "proxies": [{
                "name": "node", "type": "vless", "server": LOOPBACK, "port": server.getsockname()[1], "uuid": UUID,
                "network": "ws", "ws-opts": {"path": "/ws"},
            }],
            "rules": ["IP-CIDR,127.0.0.1/32,DIRECT", "MATCH,node"],
        }
        plans = {name: (frames, None) for name, frames in FRAMES.items()} | ENDINGS
        results = {}
        with running_process(binary, json.dumps(config), mixed), ThreadPoolExecutor(8) as pool:
            wait_for_port(vless)
            wait_for_port(trojan)
            warm(mixed)
            pending = {}
            for name, (frames, ending) in plans.items():
                sides = {"outbound": (outbound(server, mixed), False), "vless": (inbound("vless", vless), True)}
                if ending is not None or name in ("binary", "close-1000"):
                    sides["trojan"] = (inbound("trojan", trojan), True)
                for side, (pair, masked) in sides.items():
                    pending[f"{side}-{name}"] = pool.submit(observe, *pair, masked, frames, ending)
            for name, result in pending.items():
                results[name] = result.result()
    return results


ENDS = {
    "app-eof": ["app-eof", "target-eof"], "target-eof": ["target-eof", "app-eof"],
    "app-reset": ["app-reset"], "target-reset": ["target-reset"],
}


class Relay:
    """转发一条连接，记录被测一侧写出的字节及其结束。"""

    def __init__(self, port, upward):
        self.port, self.upward = port, upward
        self.data, self.ended = b"", False
        self.listener = socket.create_server((LOOPBACK, 0))
        Thread(target=self.serve, daemon=True).start()

    def serve(self):
        with self.listener:
            client, _ = self.listener.accept()
        server = connect_inbound(self.port)
        server.settimeout(None)
        Thread(target=self.copy, args=(client, server, self.upward), daemon=True).start()
        Thread(target=self.copy, args=(server, client, not self.upward), daemon=True).start()

    def copy(self, source, target, recorded):
        try:
            while data := source.recv(65536):
                if recorded:
                    self.data += data
                try:
                    target.sendall(data)
                except OSError:
                    # 对端可能已经断开，被测一侧写出的内容仍要记完。
                    if not recorded:
                        break
        except OSError:
            pass
        if recorded:
            self.ended = True
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def peer_nodes(port_of):
    """`port_of` 给出各协议的端口，返回节点和监听器。"""
    transport = {"network": "ws", "ws-opts": {"path": "/ws"}}
    users = {"vless": {"uuid": UUID}, "vmess": {"uuid": UUID, "alterId": 0}}
    nodes = [
        {"name": name, "type": name, "server": LOOPBACK, "port": port_of[name], **user, **transport}
        | ({"cipher": "aes-128-gcm"} if name == "vmess" else {})
        for name, user in users.items()
    ]
    return nodes, [
        {"name": name, "type": name, "listen": LOOPBACK, "port": port_of[name], "proxy": "DIRECT",
         "users": [{"username": "u", **user}], "ws-path": "/ws"}
        | ({} if name == "vmess" else {"allow-insecure": True})
        for name, user in users.items()
    ]


def finish_through_peer(proxy, relay, ending):
    with socket.create_server((LOOPBACK, 0)) as target:
        target.settimeout(10)
        near = connect_inbound(proxy)
        near.sendall(b"\x05\x01\0")
        near.recv(2)
        near.sendall(b"\x05\x01\0\x01" + socket.inet_aton(LOOPBACK) + struct.pack(">H", target.getsockname()[1]))
        near.recv(10)
        near.sendall(b"hello")
        far, _ = target.accept()
        far.settimeout(10)
    receive_until(far, b"hello")
    far.sendall(b"world")
    receive_until(near, b"world")
    time.sleep(SETTLE / 2)
    result = {}
    sides = {"app": Watched(near), "target": Watched(far)}
    before = len(relay.data)
    for step, action in enumerate(ending):
        name, how = action.split("-")
        sides[name].finish(how)
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda side: side.end == "gone" or side.collect(), sides.values()))
        # 两端都结束时收集提前返回，中继可能还没记完。
        time.sleep(SETTLE / 2)
        written, before = relay.data[before:], len(relay.data)
        result[f"{step}-{action}"] = {
            "frames": [item[2] if item[0] == "88" else item for item in decode(written, relay.upward)],
            "ended": relay.ended, **{name: side.end for name, side in sides.items()},
        }
    near.close()
    far.close()
    return result


def exercise_peers(binary, reference):
    from reload_cases import available_ports
    from run import running_process
    from http_origin_idle_cases import warm
    from websocket_upgrade_cases import wait_for_port

    results = {}
    names = ("vless", "vmess")
    for direction, excluded in (("outbound", "target-reset"), ("inbound", "app-reset")):
        proxy, gateway, *ports = available_ports(4)
        # 固定版对端发完关闭帧就断开，能否记到被测一侧的回应取决于时机。
        endings = {name: steps for name, steps in ENDS.items() if name != excluded}
        # 每个用例单独经过一个中继，节点按中继端口生成。
        relays = {
            (name, label): Relay(port, direction == "outbound")
            for name, port in zip(names, ports) for label in endings
        }
        nodes = []
        for label in endings:
            found, _ = peer_nodes({name: relays[name, label].listener.getsockname()[1] for name in names})
            nodes += [node | {"name": f"{node['name']}-{label}"} for node in found]
        _, listeners = peer_nodes(dict(zip(names, ports)))
        entries = available_ports(len(nodes))
        client = {
            "mixed-port": proxy, "log-level": "warning", "proxies": nodes,
            "listeners": [
                {"name": node["name"], "type": "mixed", "listen": LOOPBACK, "port": port, "proxy": node["name"]}
                for node, port in zip(nodes, entries)
            ],
        }
        server = {"mixed-port": gateway, "log-level": "warning", "listeners": listeners}
        client_binary, server_binary = (binary, reference) if direction == "outbound" else (reference, binary)
        with running_process(server_binary, json.dumps(server), gateway), \
                running_process(client_binary, json.dumps(client), proxy), ThreadPoolExecutor(6) as pool:
            for port in ports + entries:
                wait_for_port(port)
            warm(gateway)
            warm(proxy)
            pending = {
                node["name"]: pool.submit(
                    finish_through_peer, port, relays[tuple(node["name"].split("-", 1))],
                    endings[node["name"].split("-", 1)[1]],
                )
                for node, port in zip(nodes, entries)
            }
            for name, result in pending.items():
                results[f"peer-{direction}-{name}"] = result.result()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite websocket_frame_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference) | exercise_peers(reference, reference)
            text = json.dumps(observed, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
            if args.observe:
                print(text, end="")
            if args.update:
                EXPECTED.write_text(text, encoding="utf-8")
        if args.candidate is None:
            return
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        candidate = args.candidate.resolve()
        actual = exercise(candidate) | exercise_peers(candidate, reference)
        failures = sorted(key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key))
        for key in failures:
            print(f"{key}: expected {json.dumps(expected.get(key), ensure_ascii=False)}")
            print(f"{' ' * len(key)}  got {json.dumps(actual.get(key), ensure_ascii=False)}")
        if failures:
            raise SystemExit(f"websocket-frame: {len(failures)} of {len(expected)} cases failed")
        print(f"websocket-frame: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
