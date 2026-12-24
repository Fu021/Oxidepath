"""ShadowTLS 连接结束时线路上的记录，与固定版对比。

用例在客户端与服务端之间转发并记录 TLS 记录，被测程序分别担任两侧，另一侧为固定版，内层为 Shadowsocks。
双向通过数据后，由应用或目标结束、经控制器断开，或由用例向其中一侧插入坏记录、错误类型、告警、残缺记录和
连接结束。记录两侧此后写出的记录类型与长度，以及哪些连接已结束。两端都结束后各条连接的关闭次序不计入。
v1 握手后不再有记录层，只记录字节数。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
from threading import Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from anytls_shadowtls_cases import handshake_origin  # noqa: E402
from controller_cases import LOOPBACK, request  # noqa: E402
from websocket_frame_cases import Watched, enter, entrance, receive_until  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "shadowtls_close_expected.json"
SETTLE = 1
INNER = {"cipher": "aes-128-gcm", "password": "inner"}
VERSIONS = (1, 2, 3)
INJECTED = {
    "bad": b"\x17\x03\x03\x00\x10" + bytes(16),
    "short": b"\x17\x03\x03\x00\x02ab",
    "type": b"\x16\x03\x03\x00\x04abcd",
    "alert": b"\x15\x03\x03\x00\x02\x01\x00",
    "partial": b"\x17\x03\x03\x00\x40abcdef",
    "eof": b"",
}


class Wire:
    """转发一条连接，保留每个方向尚未取走的内容。"""

    def __init__(self, server, port, framed):
        self.framed = framed
        self.client, _ = server.accept()
        self.server = socket.create_connection((LOOPBACK, port), 10)
        self.data = {"client": b"", "server": b""}
        self.ends = {"client": "open", "server": "open"}
        for name, source, sink in (
            ("client", self.client, self.server), ("server", self.server, self.client),
        ):
            source.settimeout(None)
            source.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            Thread(target=self.pump, args=(name, source, sink), daemon=True).start()

    def pump(self, name, source, sink):
        while True:
            try:
                chunk = source.recv(65536)
            except OSError:
                chunk = b""
            if not chunk:
                self.ends[name] = "closed"
                break
            self.data[name] += chunk
            try:
                sink.sendall(chunk)
            except OSError:
                pass
        try:
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def records(self, name):
        data, self.data[name] = self.data[name], b""
        if not self.framed:
            return len(data)
        records = []
        while len(data) >= 5:
            length = int.from_bytes(data[3:5], "big")
            records.append([data[0], length])
            data = data[5 + length:]
        return records

    def inject(self, side, kind):
        stream = getattr(self, side)
        try:
            stream.sendall(INJECTED[kind])
            if kind in ("partial", "eof"):
                stream.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        self.client.close()
        self.server.close()


ENDINGS = {
    "app-eof": lambda app, target, wire, apis: app.finish("eof"),
    "app-reset": lambda app, target, wire, apis: app.finish("reset"),
    "target-eof": lambda app, target, wire, apis: target.finish("eof"),
    "target-reset": lambda app, target, wire, apis: target.finish("reset"),
    **{f"{side}-{kind}": lambda app, target, wire, apis, side=side, kind=kind: wire.inject(side, kind)
       for side in ("client", "server") for kind in INJECTED},
    "client-controller": lambda app, target, wire, apis: request(apis[0], "/connections", "DELETE"),
    "server-controller": lambda app, target, wire, apis: request(apis[1], "/connections", "DELETE"),
}


def observe(proxy, user, relay, port, version, ending, apis):
    with socket.create_server((LOOPBACK, 0)) as listener:
        listener.settimeout(10)
        app = enter(proxy, listener.getsockname(), user)
        app.sendall(b"hello")
        wire = Wire(relay, port, version > 1)
        target, _ = listener.accept()
    target.settimeout(10)
    receive_until(target, b"hello")
    target.sendall(b"world")
    receive_until(app, b"world")
    app, target = Watched(app), Watched(target)
    time.sleep(0.2)
    wire.data = {"client": b"", "server": b""}
    ENDINGS[ending](app, target, wire, apis)
    result = {}
    for step in ("ended", "answered"):
        if step == "answered":
            (app if ending.startswith("target") else target).send(b"answer")
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda side: side.end == "gone" or side.collect(SETTLE), (app, target)))
        # 两端都已结束时，线路上的告警可能还没到。
        time.sleep(0.3)
        result[step] = {
            "client": wire.records("client"), "server": wire.records("server"),
            "app": [app.take().decode("latin-1"), app.end], "target": [target.take().decode("latin-1"), target.end],
        }
        if "open" not in (app.end, target.end):
            break
        result[step]["wire"] = dict(wire.ends)
    wire.close()
    app.stream.close()
    target.stream.close()
    return result


def exercise(server_binary, client_binary):
    from http_origin_idle_cases import warm
    from reload_cases import available_ports
    from run import running_service
    from tls_fixtures import certificate_authority, issue_certificate

    names = [(version, ending) for version in VERSIONS for ending in ENDINGS]
    ports = available_ports(len(VERSIONS) + 5)
    upstreams = dict(zip(VERSIONS, ports))
    proxy = ports[len(VERSIONS)]
    entry, rules = entrance(proxy, [f"v{version}-{ending}" for version, ending in names])
    server_ready, client_ready, client_api, server_api = ports[-4:]
    relays = {name: socket.create_server((LOOPBACK, 0)) for name in names}
    for relay in relays.values():
        relay.settimeout(10)
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "lab",
            "subjectAltName=DNS:lab.test\nextendedKeyUsage=serverAuth\n",
        )
        tls12, tls13 = (handshake_origin(certificate, key, version)
                        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3))
        with tls12 as old, tls13 as new:
            secrets = {1: {}, 2: {"password": "outer"}, 3: {"users": [{"name": "u", "password": "outer"}]}}
            server = {
                "mixed-port": server_ready, "external-controller": f"{LOOPBACK}:{server_api}",
                "rules": ["MATCH,DIRECT"],
                "listeners": [{
                    "name": f"v{version}", "type": "shadowsocks", "listen": LOOPBACK, "port": upstreams[version], **INNER,
                    "shadow-tls": {"enable": True, "version": version, **secrets[version],
                                   "handshake": {"dest": f"{LOOPBACK}:{old if version == 1 else new}"}},
                } for version in VERSIONS],
            }
            client = {
                "mixed-port": client_ready, "external-controller": f"{LOOPBACK}:{client_api}",
                "rules": [*rules, "MATCH,DIRECT"],
                "listeners": [entry],
                "proxies": [{
                    "name": f"v{version}-{ending}", "type": "ss", "server": LOOPBACK, "port": relay.getsockname()[1],
                    **INNER, "plugin": "shadow-tls", "client-fingerprint": "chrome", "plugin-opts": {
                        "host": "lab.test", "password": "outer", "version": version, "skip-cert-verify": True,
                    },
                } for (version, ending), relay in relays.items()],
            }
            with (
                running_service(server_binary, json.dumps(server), server_ready),
                running_service(client_binary, json.dumps(client), client_ready),
                ThreadPoolExecutor(4) as pool,
            ):
                warm(server_ready)
                warm(client_ready)

                def run(name):
                    version, ending = name
                    return observe(
                        proxy, f"v{version}-{ending}", relays[name], upstreams[version], version, ending,
                        (client_api, server_api),
                    )

                quiet = [name for name in names if "controller" not in name[1]]
                results = dict(zip(quiet, pool.map(run, quiet)))
                # 控制器会断开所有连接，逐个进行。
                for name in names:
                    if name not in results:
                        results[name] = run(name)
    for relay in relays.values():
        relay.close()
    return {f"v{version}-{ending}": results[version, ending] for version, ending in names}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite shadowtls_close_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            text = json.dumps(exercise(reference, reference), indent=1, sort_keys=True, ensure_ascii=False) + "\n"
            if args.observe:
                print(text, end="")
            if args.update:
                EXPECTED.write_text(text, encoding="utf-8")
        if args.candidate is None:
            return
        candidate = args.candidate.resolve()
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        total, failures = 0, 0
        for role, server, client in (("server", candidate, reference), ("client", reference, candidate)):
            for name, outcome in exercise(server, client).items():
                total += 1
                if outcome != expected.get(name):
                    failures += 1
                    print(f"{role}-{name}: expected {json.dumps(expected.get(name))}")
                    print(f"{' ' * len(role + name)}   got {json.dumps(outcome)}")
        if failures:
            raise SystemExit(f"shadowtls-close: {failures} of {total} cases failed")
        print(f"shadowtls-close: {total} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
