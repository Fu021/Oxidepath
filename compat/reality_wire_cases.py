"""REALITY 入站完成认证后在线路上的形态，与固定版对比。

客户端始终是固定版的 VLESS 出站，经记录代理连接被测入站。伪装站点由脚本扮演：读到 ClientHello 后回一个指定套件、曲线和随机数的
ServerHello，再发送长度可控的加密记录。REALITY 服务端只应借用这些记录的长度，因此比较回给客户端的 ServerHello 是否沿用站点的
随机数与会话标识、扩展顺序，每条握手记录的类型和长度，以及代理能否连通。站点行为异常时比较转发给客户端的内容和连接是否关闭。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from threading import Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402
from reality_cases import COVER_NAME, SHORT_ID, TARGET, keypair  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from run import running_service  # noqa: E402
from shadowsocks_cases import stream_origin, stream_probe  # noqa: E402
from tls_probe_cases import MLKEM, X25519, record, vector, words  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "reality_wire_expected.json"
RANDOM = bytes(range(100, 132))
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
CIPHER_CHANGE = record(b"\1", kind=20, version=0x0303)

# 每项为：套件、曲线、加密记录长度（含 5 字节记录头）与其他设置。
FULL = (36, 900, 281, 58)
CASES = {
    "separate": dict(sizes=FULL),
    "ticket": dict(sizes=(*FULL, 250)),
    "two-tickets": dict(sizes=(*FULL, 250, 300)),
    "aes256": dict(suite=0x1302, sizes=(36, 900, 281, 74)),
    "chacha": dict(suite=0x1303, sizes=FULL),
    "x25519": dict(group=X25519, sizes=FULL),
    "one-record": dict(sizes=(3500,)),
    "one-record-and-more": dict(sizes=(3500, 200)),
    "limit-512": dict(sizes=(512, 900, 281, 58)),
    "limit-513": dict(sizes=(513, 900, 281, 58)),
    "large-certificate": dict(sizes=(36, 9000, 281, 58)),
    "smallest-extensions": dict(sizes=(32, 900, 281, 58)),
    "small-extensions": dict(sizes=(31, 900, 281, 58)),
    "small-certificate": dict(sizes=(36, 150, 281, 58)),
    "small-signature": dict(sizes=(36, 900, 90, 58)),
    "small-finished": dict(sizes=(36, 900, 281, 57)),
    "small-finished-aes256": dict(suite=0x1302, sizes=(36, 900, 281, 58)),
    "small-one-record": dict(sizes=(520,)),
    "smallest-ticket": dict(sizes=(*FULL, 22)),
    "split-writes": dict(sizes=(*FULL, 250), pause=0.05),
    "missing-finished": dict(sizes=(36, 900, 281), hold=1.5),
    "closed-before-finished": dict(sizes=(36, 900, 281), hold=0),
    "retry": dict(random=RETRY, share=False, sizes=()),
    "tls12": dict(version=False, sizes=()),
    "unknown-group": dict(group=23, sizes=()),
    "alert": dict(raw=record(b"\2\x28", kind=21, version=0x0303)),
    "plain": dict(raw=b"HTTP/1.1 400 Bad Request\r\n\r\n"),
    "alert-after-hello": dict(sizes=(), extra=record(b"\2\x28", kind=21, version=0x0303)),
    "no-cipher-change": dict(sizes=FULL, change=b""),
    "handshake-after-change": dict(sizes=(), extra=record(bytes(40), version=0x0303)),
}


def share_groups(hello):
    """ClientHello 中的会话标识与密钥份额的曲线。"""
    body = hello[5:]
    session = body[39:39 + body[38]]
    offset = 39 + body[38]
    offset += 2 + int.from_bytes(body[offset:offset + 2], "big")
    offset += 1 + body[offset] + 2
    groups = []
    while offset < len(body):
        kind, length = (int.from_bytes(body[offset + at:offset + at + 2], "big") for at in (0, 2))
        data = body[offset + 4:offset + 4 + length]
        offset += 4 + length
        if kind == 51:
            position = 2
            while position < len(data):
                groups.append(int.from_bytes(data[position:position + 2], "big"))
                position += 4 + int.from_bytes(data[position + 2:position + 4], "big")
    return session, groups


def receive_record(connection):
    data = b""
    while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
        chunk = connection.recv(65536)
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


class Cover:
    def __init__(self, case):
        self.case = case
        self.listener = socket.create_server((LOOPBACK, 0))
        self.port = self.listener.getsockname()[1]
        self.sent = []
        Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            Thread(target=self.serve, args=(connection,), daemon=True).start()

    def answer(self, hello):
        case = self.case
        if "raw" in case:
            return [case["raw"]]
        session, groups = share_groups(hello)
        group = case.get("group") or (MLKEM if MLKEM in groups else X25519)
        share = words([group])
        if case.get("share", True):
            share += vector(b"\x09" * {MLKEM: 1120, X25519: 32}.get(group, 65))
        # 与固定版的编码顺序相反，便于看出扩展是否重新编码。
        extensions = words([51]) + vector(share)
        if case.get("version", True):
            extensions += words([43]) + vector(b"\3\4")
        body = b"\3\3" + case.get("random", RANDOM) + vector(session, 1) + words([case.get("suite", 0x1301)])
        body += b"\0" + vector(extensions)
        messages = [record(b"\2" + vector(body, 3), version=0x0303)]
        if case["sizes"] or "extra" in case:
            messages.append(case.get("change", CIPHER_CHANGE))
        messages += [record(os.urandom(size - 5), kind=23, version=0x0303) for size in case["sizes"]]
        return [*messages, case.get("extra", b"")]

    def serve(self, connection):
        with connection:
            try:
                messages = self.answer(receive_record(connection))
                self.sent.append(b"".join(messages))
                if pause := self.case.get("pause"):
                    for message in messages:
                        connection.sendall(message)
                        time.sleep(pause)
                else:
                    connection.sendall(b"".join(messages))
                if hold := self.case.get("hold", 10):
                    connection.settimeout(hold)
                    while connection.recv(65536):
                        pass
            except OSError:
                pass


class Recorder:
    """转发并保存服务端方向的字节，记下客户端发出第二批数据时已收到的长度。"""

    def __init__(self, target):
        self.listener = socket.create_server((LOOPBACK, 0))
        self.port = self.listener.getsockname()[1]
        self.target = target
        self.sessions = []
        Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            server = socket.create_connection((LOOPBACK, self.target))
            session = {"download": bytearray(), "handshake": None, "closed": False, "hello": b""}
            self.sessions.append(session)
            Thread(target=self.upload, args=(client, server, session), daemon=True).start()
            Thread(target=self.download, args=(server, client, session), daemon=True).start()

    @staticmethod
    def upload(client, server, session):
        try:
            session["hello"] = receive_record(client)
            server.sendall(session["hello"])
            while data := client.recv(65536):
                if session["handshake"] is None:
                    session["handshake"] = len(session["download"])
                server.sendall(data)
            server.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    @staticmethod
    def download(server, client, session):
        try:
            while data := server.recv(65536):
                session["download"] += data
                client.sendall(data)
        except OSError:
            pass
        session["closed"] = session["handshake"] is None
        try:
            client.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def describe(session, cover):
    end = session["handshake"]
    data = bytes(session["download"][:end] if end is not None else session["download"])
    forwarded = bool(cover.sent) and data == cover.sent[0]
    shape = {"records": [], "forwarded": forwarded, "answered": end is not None}
    if forwarded:
        return shape
    offset = 0
    while offset + 5 <= len(data):
        length = int.from_bytes(data[offset + 3:offset + 5], "big")
        shape["records"].append([data[offset], data[offset + 1:offset + 3].hex(), length])
        if offset == 0 and data[0] == 22 and data[5] == 2:
            hello = data[5:5 + length]
            shape["random"] = hello[6:38] == RANDOM
            shape["session"] = hello[39:71] == session["hello"][44:76]
            shape["suite"] = hello[71:73].hex()
            position, shape["extensions"] = 76, []
            while position < len(hello):
                kind, size = (int.from_bytes(hello[position + at:position + at + 2], "big") for at in (0, 2))
                group = int.from_bytes(hello[position + 4:position + 6], "big") if kind == 51 else 0
                shape["extensions"].append([kind, size, group])
                position += 4 + size
        offset += 5 + length
    return shape


def attempt(binary, reference, case, private, public):
    cover = Cover(case)
    server, server_mixed, proxy = available_ports(3)
    with cover.listener, stream_origin() as origin:
        listener = {
            "name": "server", "type": "vless", "listen": LOOPBACK, "port": server,
            "users": [{"username": "u", "uuid": UUID}],
            "reality-config": {
                "dest": f"{LOOPBACK}:{cover.port}", "private-key": private, "short-id": [SHORT_ID],
                "server-names": [COVER_NAME],
            },
        }
        service = {
            "mixed-port": server_mixed, "listeners": [listener], "hosts": {TARGET: LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(service), server):
            time.sleep(0.5)
            recorder = Recorder(server)
            node = {
                "name": "node", "type": "vless", "server": LOOPBACK, "port": recorder.port, "uuid": UUID,
                "tls": True, "servername": COVER_NAME, "client-fingerprint": "chrome",
                "reality-opts": {
                    "public-key": public, "short-id": SHORT_ID, "support-x25519mlkem768": True,
                },
            }
            client = {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,node"]}
            with recorder.listener, running_service(reference, json.dumps(client), proxy):
                # 固定版开始监听后仍在应用配置，此时接受的连接会被关闭。
                time.sleep(0.8)
                try:
                    connected = stream_probe(proxy, TARGET, origin, b"reality-wire" * 512, timeout=2)
                except (OSError, AssertionError):
                    connected = False
                time.sleep(0.2)
                if recorder.sessions:
                    return describe(recorder.sessions[0], cover) | {"connected": bool(connected)}
    return None


def exercise(binary, reference):
    results = {}
    private, public = keypair()
    for name, case in CASES.items():
        # 端口偶尔被其他进程占用，此时客户端没有连到记录代理，换一组端口重来。
        for _ in range(3):
            if shape := attempt(binary, reference, case, private, public):
                break
        results[name] = shape
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--update", action="store_true", help="Rewrite reality_wire_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.update:
            observed, again = exercise(reference, reference), exercise(reference, reference)
            unstable = {key: (observed[key], again[key]) for key in observed if observed[key] != again[key]}
            assert not unstable, json.dumps(unstable, indent=1)
            EXPECTED.write_text(json.dumps(observed, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = exercise(args.candidate.resolve(), reference)
            failures = [name for name in expected if actual.get(name) != expected[name]]
            for name in failures:
                print(f"{name}:\n  expected {json.dumps(expected[name])}\n  got      {json.dumps(actual.get(name))}")
            print(f"reality-wire: {len(expected) - len(failures)}/{len(expected)} cases passed")
            if failures:
                raise SystemExit(1)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
