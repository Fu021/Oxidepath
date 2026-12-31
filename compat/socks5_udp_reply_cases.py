"""SOCKS5 出站 UDP ASSOCIATE 的回复与中继回包，与固定版对比。

用例让 SOCKS5 节点指向回环上的伪服务端。服务端按用例回复 UDP ASSOCIATE：正常的 IPv4 地址、
IPv4 或 IPv6 未指定地址、非零 REP、错误的版本号、域名地址、未知地址类型和零端口。客户端经被测
进程的 SOCKS5 UDP ASSOCIATE 发出两个数据报，记录服务端收到的 TCP 连接数、中继收到的数据报和
客户端收到的回包。随后在正常关联下，中继依次发回保留字段非零、分片号非零、地址类型未知、域名
地址的回包，以及从另一个端口发出的回包，再发一个正常回包，检查哪些回包送达客户端，
以及第二个数据报是否重新建立关联。最后让节点经同时解析到 `127.0.0.1` 与 `::1`、优先 IPv6 的
域名连接服务端，比较未指定中继地址时数据报发往哪个地址族。用第二个 IPv4 地址与同端口的
IPv6 地址区分显式中继和控制连接，检查 IPv4 映射地址，并在每条关联上完成两次回显。
"""

import argparse
import errno
from contextlib import contextmanager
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
from proxy_handshake_reply_cases import upstream  # noqa: E402
from proxy_udp_dial_retry_cases import SETTLE as RETRY_SETTLE, associate  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "socks5_udp_reply_expected.json"
# 固定版不检查 REP（#3671），服务端拒绝后仍向它给出的地址发送。Oxidepath 重试关联，原因见兼容性矩阵。
KEPT = {"rep-failure": [[10, [], []], [20, [], []]]}
TARGET = "127.0.0.2"
SETTLE = 4
OTHER = "127.0.0.3"


def ipv4(address, port):
    return b"\x01" + socket.inet_aton(address) + port.to_bytes(2, "big")


def bind_cases(relay):
    return {
        "ipv4": b"\x05\x00\x00" + ipv4(LOOPBACK, relay),
        "unspecified": b"\x05\x00\x00" + ipv4("0.0.0.0", relay),
        "unspecified6": b"\x05\x00\x00\x04" + bytes(16) + relay.to_bytes(2, "big"),
        "rep-failure": b"\x05\x01\x00" + ipv4(LOOPBACK, relay),
        "version4": b"\x04\x00\x00" + ipv4(LOOPBACK, relay),
        "domain": b"\x05\x00\x00\x03\x09localhost" + relay.to_bytes(2, "big"),
        "bad-atyp": b"\x05\x00\x00\x05" + socket.inet_aton(LOOPBACK) + relay.to_bytes(2, "big"),
        "port-zero": b"\x05\x00\x00" + ipv4(LOOPBACK, 0),
    }


def relay_cases(port):
    def ipv6(host):
        return b"\x05\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, host) + port.to_bytes(2, "big")

    return {
        "other": b"\x05\x00\x00" + ipv4(OTHER, port),
        "mapped": ipv6("::ffff:" + OTHER),
        "mapped-any": ipv6("::ffff:0.0.0.0"),
        "ipv6": ipv6("::1"),
    }


VALID = b"\x00\x00\x00" + ipv4("127.0.0.9", 9) + b"valid"
REPLIES = {
    "valid": [VALID],
    "reserved": [b"\x00\x01\x00" + ipv4("127.0.0.9", 9) + b"bad", VALID],
    "fragment": [b"\x00\x00\x01" + ipv4("127.0.0.9", 9) + b"bad", VALID],
    "atyp": [b"\x00\x00\x00\x07" + bytes(6) + b"bad", VALID],
    "domain": [b"\x00\x00\x00\x03\x01a\x00\x09bad", VALID],
    "ipv6": [b"\x00\x00\x00\x04" + bytes(15) + b"\x01" + (9).to_bytes(2, "big") + b"six"],
    "stranger": ["stranger", VALID],
}


class Relay:
    """A UDP relay on 127.0.0.1, 127.0.0.3 and ::1 with one port that records datagrams and answers the
    first one of each round."""

    def __init__(self):
        while True:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.socket.bind((LOOPBACK, 0))
            self.port = self.socket.getsockname()[1]
            self.socket6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            self.other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                self.other.bind((OTHER, self.port))
                self.socket6.bind(("::1", self.port))
                break
            except OSError as error:
                self.socket.close()
                self.socket6.close()
                self.other.close()
                if error.errno != errno.EADDRINUSE:
                    raise
        self.stranger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.stranger.bind((LOOPBACK, 0))
        self.received = []
        self.replies = []
        self.stop = threading.Event()
        self.workers = [
            threading.Thread(target=self.serve, args=(relay, label), daemon=True)
            for relay, label in ((self.socket, ""), (self.other, "other:"), (self.socket6, "v6:"))
        ]
        for worker in self.workers:
            worker.start()

    def serve(self, relay, label):
        relay.settimeout(0.1)
        while not self.stop.is_set():
            try:
                packet, source = relay.recvfrom(65535)
            except TimeoutError:
                continue
            self.received.append(label + packet.hex())
            replies, self.replies = self.replies, []
            for reply in replies:
                if reply == "stranger":
                    self.stranger.sendto(b"\x00\x00\x00" + ipv4("127.0.0.9", 9) + b"stranger", source)
                else:
                    relay.sendto(reply, source)
                time.sleep(0.05)

    def close(self):
        self.stop.set()
        for worker in self.workers:
            worker.join()
        for relay in (self.socket, self.other, self.socket6, self.stranger):
            relay.close()


@contextmanager
def dual_stack_server(answer):
    """Like `upstream`, but listening on both loopback families."""
    server = socket.create_server(("::", 0), family=socket.AF_INET6, dualstack_ipv6=True)
    server.settimeout(0.1)
    stop = threading.Event()
    accepted = [0]

    def serve():
        while not stop.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            accepted[0] += 1

            def handle(connection=connection):
                with connection:
                    try:
                        answer(connection)
                    except OSError:
                        pass

            threading.Thread(target=handle, daemon=True).start()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield server.getsockname()[1], accepted
    finally:
        stop.set()
        worker.join()
        server.close()


def hold(reply):
    def answer(connection):
        connection.recv(64)
        connection.sendall(b"\x05\x00")
        connection.recv(512)
        connection.sendall(reply)
        connection.settimeout(SETTLE * 3)
        while connection.recv(512):
            pass
    return answer


def received(client):
    packets = []
    client.settimeout(0.3)
    while True:
        try:
            packets.append(client.recv(65535).hex())
        except TimeoutError:
            return packets


def round_trip(mixed, port, relay, accepted, replies):
    """Sends two datagrams through one client association."""
    control, address = associate(mixed)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        header = b"\x00\x00\x00" + ipv4(TARGET, port)
        start = accepted[0]
        relay.received.clear()
        relay.replies = list(replies)
        client.sendto(header + b"first", address)
        time.sleep(SETTLE)
        # 重拨最多持续 5 秒，过早发第二个包会赶上第一次关联的随机退避。
        if accepted[0] - start > 1:
            time.sleep(RETRY_SETTLE - SETTLE)
        first = [accepted[0] - start, list(relay.received), received(client)]
        relay.received.clear()
        client.sendto(header + b"second", address)
        time.sleep(RETRY_SETTLE if first[0] > 1 else SETTLE)
        second = [accepted[0] - start, list(relay.received), received(client)]
        return [first, second]


def relay_echo(mixed, relay, accepted):
    """For successful associations each reply confirms delivery before the next send."""
    control, address = associate(mixed)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(SETTLE)
        header = b"\x00\x00\x00" + ipv4(TARGET, 20000)
        start = accepted[0]
        observed = []
        for payload in (b"first", b"second"):
            relay.received.clear()
            relay.replies = [VALID]
            client.sendto(header + payload, address)
            try:
                reply = [client.recv(65535).hex()]
            except TimeoutError:
                reply = []
            observed.append([accepted[0] - start, list(relay.received), reply])
        return observed


def exercise(binary):
    from run import running_process

    results = {}
    relay = Relay()
    try:
        cases = [*bind_cases(relay.port).items(), *(("reply-" + name, None) for name in REPLIES)]
        cases += [(f"dual-{name}", bind_cases(relay.port)[name]) for name in ("unspecified", "unspecified6", "ipv4")]
        echoes = relay_cases(relay.port)
        cases += [(prefix + name, value) for prefix in ("", "dual-") for name, value in echoes.items()]
        for label, reply in cases:
            answer = reply if reply is not None else bind_cases(relay.port)["ipv4"]
            dual = label.startswith("dual-")
            server_context = dual_stack_server(hold(answer)) if dual else upstream(hold(answer))
            with stream_origin() as echo, server_context as (server, accepted):
                mixed, controller = available_ports(2)
                node = {"name": "S", "type": "socks5", "server": LOOPBACK, "port": server, "udp": True}
                config = {
                    "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                    "proxies": [node],
                    "rules": [f"DST-PORT,{echo},DIRECT", "MATCH,S"],
                }
                if dual:
                    # The control connection prefers IPv6, while the relay address is resolved again.
                    node.update({"server": "dual.test", "ip-version": "ipv6-prefer"})
                    config["hosts"] = {"dual.test": ["127.0.0.1", "::1"]}
                with running_process(binary, json.dumps(config), controller):
                    wait_for_controller(controller)
                    wait_for_stream(mixed, echo)
                    if label.removeprefix("dual-") in echoes:
                        observed = relay_echo(mixed, relay, accepted)
                    else:
                        replies = REPLIES.get(label.removeprefix("reply-"), []) if reply is None else []
                        observed = round_trip(mixed, 20000, relay, accepted, replies)
                    if dual:
                        # Happy Eyeballs may reach the server over both families, so only the
                        # relay family is compared.
                        observed = [phase[1:] for phase in observed]
                    results[label] = observed
    finally:
        relay.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite socks5_udp_reply_expected.json.")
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
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"socks5-udp-reply: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
