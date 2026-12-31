"""接收端读得慢时的数据完整性。

发送端以随机长度的小块写入，接收端先停顿再分批读取，使隧道两侧的套接字反复写满。
转发层在写入受阻期间会继续读取来源，此时编码层若误报已写长度，数据会从流的中间丢失。
被测程序分别作为客户端和服务端，另一端为固定版，逐个协议比较上传和下载内容的长度与摘要。

VMess 另作逐字节回显，次数超过其 16 位帧计数器，确认计数回绕后连接不中断。
"""

import argparse
import hashlib
import json
from pathlib import Path
import random
import socket
import socketserver
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from transport_fixtures import transfer_protocols  # noqa: E402

LOOPBACK = "127.0.0.1"
SIZE = 24 * 1024 * 1024
DEADLINE = 60
CONTENT = random.Random(2022).randbytes(SIZE)
SENT = [SIZE, hashlib.sha256(CONTENT).hexdigest()]
ECHOES = 66_000


def send_in_pieces(stream):
    lengths = random.Random(7)
    view, offset = memoryview(CONTENT), 0
    while offset < SIZE:
        end = min(SIZE, offset + lengths.randrange(1, 24_000))
        stream.sendall(view[offset:end])
        offset = end


def receive_slowly(stream):
    digest, received = hashlib.sha256(), 0
    time.sleep(0.3)
    resume = 1024 * 1024
    while received < SIZE:
        chunk = stream.recv(min(65536, SIZE - received))
        if not chunk:
            break
        digest.update(chunk)
        received += len(chunk)
        if received >= resume:
            resume += 1024 * 1024
            time.sleep(0.02)
    return [received, digest.hexdigest()]


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(DEADLINE)
        try:
            mode = self.request.recv(1)
            if mode == b"D":
                send_in_pieces(self.request)
            elif mode == b"E":
                self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                while data := self.request.recv(4096):
                    self.request.sendall(data)
            else:
                self.request.sendall(json.dumps(receive_slowly(self.request)).encode() + b"\n")
        except OSError:
            pass


def transfer(proxy, origin, direction):
    with socket.socket() as client:
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        client.settimeout(DEADLINE)
        client.connect((LOOPBACK, proxy))
        target = f"{LOOPBACK}:{origin}"
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            byte = client.recv(1)
            if not byte:
                return "closed"
            head += byte
        if head.split()[1:2] != [b"200"]:
            return head.split(b"\r\n")[0].decode()
        if direction == "download":
            client.sendall(b"D")
            return receive_slowly(client)
        if direction == "echo":
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.sendall(b"E")
            for index in range(ECHOES):
                byte = bytes([index & 255])
                client.sendall(byte)
                if client.recv(1) != byte:
                    return f"stopped after {index}"
            return SENT
        client.sendall(b"U")
        send_in_pieces(client)
        with client.makefile("rb") as stream:
            return json.loads(stream.readline() or b'"closed"')


def observe(server_binary, client_binary, only=None):
    from reload_cases import available_ports
    from run import running_service
    from shadowsocks_cases import stream_origin, wait_for_stream
    from tls_fixtures import certificate_authority, issue_certificate
    from udp_cases import udp_socket

    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin(handler=Origin) as origin,
        stream_origin() as echo, udp_socket(timeout=0) as fallback,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "lab",
            "subjectAltName=DNS:lab.test\nextendedKeyUsage=serverAuth\n",
        )
        cases = transfer_protocols(
            certificate.read_text(), key.read_text(), ca=authority[0].read_text(), fallback_port=fallback.getsockname()[1],
        )
        if only:
            cases = {name: case for name, case in cases.items() if name in only}
        ports = available_ports(2 * len(cases) + 2)
        server_ready, client_ready = ports[-2:]
        listeners, nodes, entries = [], [], []
        for (name, (inbound, outbound)), upstream, proxy in zip(cases.items(), ports[::2], ports[1::2]):
            listeners.append({"name": name, "listen": LOOPBACK, "port": upstream, **inbound})
            nodes.append({"name": name, "server": LOOPBACK, "port": upstream, **outbound})
            entries.append({"name": name, "type": "mixed", "listen": LOOPBACK, "port": proxy, "proxy": name})
        server = {"mixed-port": server_ready, "listeners": listeners, "rules": ["MATCH,DIRECT"]}
        client = {"mixed-port": client_ready, "proxies": nodes, "listeners": entries, "rules": ["MATCH,DIRECT"]}
        with (
            running_service(server_binary, json.dumps(server), server_ready),
            running_service(client_binary, json.dumps(client), client_ready),
        ):
            for name, proxy in zip(cases, ports[1::2]):
                wait_for_stream(proxy, echo)
                for direction in ("download", "upload", *(("echo",) if name == "vmess" else ())):
                    try:
                        outcome = transfer(proxy, origin, direction)
                    except OSError as error:
                        outcome = type(error).__name__
                    results[f"{name}-{direction}"] = outcome
        try:
            fallback.recv(1)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("ShadowQUIC transfer reached the fallback")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, help="Defaults to the reference on both sides.")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--only", nargs="+", choices=transfer_protocols("", ""), help="Protocols to run.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        candidate = args.candidate.resolve() if args.candidate else reference
        passed = failed = 0
        for role, server, client in (("server", candidate, reference), ("client", reference, candidate)):
            for name, outcome in observe(server, client, args.only).items():
                if outcome == SENT:
                    passed += 1
                else:
                    failed += 1
                    print(f"{role}-{name}: sent {SENT}, received {outcome}")
        if failed:
            raise SystemExit(f"backpressure: {failed} of {passed + failed} cases failed")
        print(f"backpressure: {passed} cases passed")


if __name__ == "__main__":
    main()
