"""对照 Snell 复用时正常串行请求、上游重启及分片回包。"""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import select
import socket
import socketserver
import tempfile
from threading import Event
import time

from connection_cases import wait_stream_closed
from controller_cases import LOOPBACK, SECRET, TIMEOUT
from http_inbound_cases import forward_relay
from reload_cases import available_ports, wait_for_controller
from snell_cases import PSK, TARGET_NAME, SnellOrigin, snell_probe


class Relay(socketserver.BaseRequestHandler):
    """记录实际建立的底层连接，分开发回每批应答的首字节和剩余数据。"""

    def handle(self):
        tap = self.server
        tap.requests.put(self.client_address)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            with socket.create_connection((LOOPBACK, tap.upstream), TIMEOUT) as remote:
                while ready := select.select([self.request, remote], [], [], TIMEOUT * 2)[0]:
                    for source in ready:
                        data = source.recv(65536)
                        if source is self.request:
                            if not data:
                                return
                            remote.sendall(data)
                        elif not data:
                            self.request.shutdown(socket.SHUT_WR)
                            tap.closed.set()
                            return
                        else:
                            self.request.sendall(data[:1])
                            if len(data) > 1:
                                time.sleep(0.005)
                                self.request.sendall(data[1:])
                                tap.split.set()
        except (ConnectionError, TimeoutError):
            pass


class Echo(socketserver.StreamRequestHandler):
    timeout = TIMEOUT

    def handle(self):
        self.wfile.write(SnellOrigin.greeting)
        payload = self.rfile.read()
        self.server.requests.put(payload.decode())
        self.wfile.write(payload)


def inspect(binary, version, directory):
    from run import running_service

    @contextmanager
    def service(config, port):
        with tempfile.TemporaryDirectory(dir=directory) as path, running_service(binary, config, port, directory=Path(path)):
            yield

    with forward_relay(Relay) as tap, forward_relay(Echo) as origin:
        tap.upstream, proxy, controller = available_ports(3)
        tap.closed, tap.split = Event(), Event()
        common = {"type": "snell", "psk": PSK, "version": version}
        listener = common | {"name": "Server", "listen": LOOPBACK, "port": tap.upstream}
        node = common | {"name": "Relay", "server": LOOPBACK, "port": tap.server_address[1], "reuse": True}
        server = json.dumps({"listeners": [listener], "rules": ["MATCH,DIRECT"], "hosts": {TARGET_NAME: LOOPBACK}})
        client = json.dumps({"mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                             "secret": SECRET, "proxies": [node], "rules": ["MATCH,Relay"]})

        def send(tag):
            try:
                echoed = snell_probe(proxy, TARGET_NAME, origin.server_address[1], tag.encode(), half_close=True)
            except (ConnectionError, TimeoutError):
                echoed = False
            wait_stream_closed(controller, TARGET_NAME)
            return echoed

        with service(client, proxy):
            wait_for_controller(controller)
            with service(server, tap.upstream):
                assert send("a") and send("b")
                assert tap.requests.qsize() == 1 and tap.split.is_set()
            assert tap.closed.wait(TIMEOUT), "上游没有正常关闭复用连接"
            tap.split.clear()
            with service(server, tap.upstream):
                first = send("c")
                assert send("d")
                assert tap.requests.qsize() == 2 and tap.split.is_set()
        with origin.requests.mutex:
            received = list(origin.requests.queue)
        assert received == (["a", "b", "c", "d"] if first else ["a", "b", "d"]), received
        return {"first": first, "connections": tap.requests.qsize(), "received": received}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not (args.candidate or args.reference_archive):
        parser.error("请提供 --candidate 或 --reference-archive")
    temporary = Path(__file__).resolve().parents[1] / "tmp"
    temporary.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=temporary) as directory:
        binaries = []
        if args.reference_archive:
            from run import install_reference
            binaries.append((True, install_reference(args.reference_archive, Path(directory))))
        if args.candidate:
            binaries.append((False, args.candidate.resolve(strict=True)))
        failed = False
        for reference, binary in binaries:
            for version in (2, 4, 6):
                result = inspect(binary, version, directory)
                print(binary.name, version, json.dumps(result), flush=True)
                failed |= result["first"] == reference
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
