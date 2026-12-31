"""HTTP/2 连接开头的参数。

客户端的 SETTINGS 与连接窗口在握手后第一时间发出，既决定高延迟线路上的单流速度，
也构成可被识别的特征。逐个协议记录固定版与候选程序发出的内容并直接比较：

- 客户端按发送顺序比较前三个帧的类型、SETTINGS 的顺序和取值、连接窗口增量。
- 服务端比较 SETTINGS 的顺序和取值、连接窗口增量。
- REALITY 认证失败而对端证书有效时，固定版的源码会另起协程访问首页，但外层拨号随即关闭连接，
  实际没有数据发出。用例确认握手后直接断开。
- 规则下载不协商 HTTP/2，比较协商结果和请求行。
"""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
from threading import Lock, Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from v2ray_h2_cases import PREFACE, SETTINGS, WINDOW_UPDATE

LOOPBACK = "127.0.0.1"
DEADLINE = 10
UUID = "5c5d62c4-7f4b-4b62-9a50-2b1f8a0a7c11"
PASSWORD = "h2-preface-loopback-secret"
NAMES = {0: "DATA", 1: "HEADERS", 4: "SETTINGS", 6: "PING", 8: "WINDOW_UPDATE"}


def frames(data):
    """拆出已完整到达的帧。"""
    result = []
    while len(data) >= 9 and len(data) >= 9 + (size := int.from_bytes(data[:3], "big")):
        result.append((data[3], data[4], int.from_bytes(data[5:9], "big"), data[9:9 + size]))
        data = data[9 + size:]
    return result


def settings(payload):
    return [
        [int.from_bytes(payload[index:index + 2], "big"), int.from_bytes(payload[index + 2:index + 6], "big")]
        for index in range(0, len(payload), 6)
    ]


def connection_window(received):
    return sum(
        int.from_bytes(payload, "big")
        for kind, _, stream, payload in received if kind == WINDOW_UPDATE and stream == 0
    )


class Recorder:
    """接受 TLS 连接，记下首个 HTTP/2 连接开头的帧。"""

    def __init__(self, certificate, key, protocols=("h2",)):
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(certificate, key)
        self.tls.set_alpn_protocols(list(protocols))
        self.socket = socket.create_server((LOOPBACK, 0))
        self.port = self.socket.getsockname()[1]
        self.lock = Lock()
        self.result = None
        self.expect_close = False
        Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.socket.accept()
            except OSError:
                return
            Thread(target=self.record, args=(client,), daemon=True).start()

    def record(self, client):
        data = b""
        try:
            client.settimeout(DEADLINE)
            with self.tls.wrap_socket(client, server_side=True) as stream:
                while len(frames(data.partition(PREFACE)[2])) < 3:
                    chunk = stream.recv(65536)
                    if not chunk:
                        if self.expect_close:
                            self.keep({"closed-after": len(data)})
                        return
                    data += chunk
                    if data.startswith(b"GET "):
                        self.keep({"alpn": stream.selected_alpn_protocol(), "request": data.split(b"\r\n")[0].decode()})
                        return
                received = frames(data.partition(PREFACE)[2])[:3]
                self.keep({
                    "frames": [NAMES.get(kind, kind) for kind, *_ in received],
                    "settings": settings(received[0][3]) if received[0][0] == SETTINGS else None,
                    "window": connection_window(received),
                })
        except OSError:
            return

    def keep(self, outcome):
        with self.lock:
            self.result = self.result or outcome

    def wait(self, trigger):
        deadline = time.monotonic() + DEADLINE
        while self.result is None and time.monotonic() < deadline:
            trigger()
            time.sleep(0.1)
        self.socket.close()
        return self.result


def client_nodes():
    tls = {"tls": True, "skip-cert-verify": True, "servername": "lab.test"}
    grpc = {"network": "grpc", "grpc-opts": {"grpc-service-name": "g"}}
    vmess = {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm", **tls}
    vless = {"type": "vless", "uuid": UUID, **tls}
    trojan = {"type": "trojan", "password": PASSWORD, "sni": "lab.test", "skip-cert-verify": True}
    return {
        "vmess-h2": vmess | {"network": "h2", "h2-opts": {"host": ["lab.test"], "path": "/h"}},
        "vmess-grpc": vmess | grpc,
        "vless-grpc": vless | grpc,
        "trojan-grpc": trojan | grpc,
        "vless-xhttp": vless | {"network": "xhttp", "alpn": ["h2"], "xhttp-opts": {"path": "/x"}},
        "vless-xhttp-window": vless | {"network": "xhttp", "alpn": ["h2"], "xhttp-opts": {
            "path": "/x", "max-receive-buffer-per-stream": 1 << 20,
        }},
        "reality-rejected": vless | {"client-fingerprint": "chrome", "reality-opts": {
            "public-key": base64.urlsafe_b64encode(b"\x09" + bytes(31)).decode().rstrip("="),
            "short-id": "01",
        }},
        "trojan-h2mux": trojan | {"smux": {"enabled": True, "protocol": "h2mux"}},
        "trojan-h2mux-padding": trojan | {"smux": {"enabled": True, "protocol": "h2mux", "padding": True}},
        "trusttunnel": {
            "type": "trusttunnel", "username": "u", "password": PASSWORD,
            "sni": "lab.test", "skip-cert-verify": True,
        },
    }


def poke(proxy, target):
    try:
        with socket.create_connection((LOOPBACK, proxy), 1) as client:
            client.settimeout(0.5)
            client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            client.recv(1024)
            client.sendall(b"ping")
            client.recv(1)
    except OSError:
        pass


def observe_clients(binary, certificate, key, trust, only):
    from masque_l4_cases import key_material
    from reload_cases import available_ports
    from run import running_service

    nodes = client_nodes()
    results = {}
    for name in (*nodes, "masque-h2", "doh", "rule-provider"):
        if only and name not in only:
            continue
        mixed, = available_ports(1)
        with tempfile.TemporaryDirectory() as temporary:
            files = certificate, key
            config = {"mixed-port": mixed, "ipv6": False, "rules": ["MATCH,DIRECT"]}
            target = "192.0.2.1:80"
            if name == "masque-h2":
                *files, private, public, _, _ = key_material(Path(temporary))
                node = {
                    "type": "masque", "network": "h2", "ip": "192.0.2.2/24", "udp": True,
                    "uri": "https://connect.masque.invalid/path",
                    "private-key": private, "public-key": public,
                }
            else:
                node = nodes.get(name)
            recorder = Recorder(*files, ("h2", "http/1.1") if name == "rule-provider" else ("h2",))
            recorder.expect_close = name == "reality-rejected"
            if node is not None:
                config["proxies"] = [{"name": "Node", "server": LOOPBACK, "port": recorder.port, **node}]
                config["rules"] = ["MATCH,Node"]
            elif name == "doh":
                config["dns"] = {
                    "enable": True, "ipv6": False,
                    "nameserver": [f"https://{LOOPBACK}:{recorder.port}/dns-query#skip-cert-verify=true"],
                }
                target = "resolve.lab.test:80"
            else:
                config["rule-providers"] = {"set": {
                    "type": "http", "behavior": "domain", "format": "text", "interval": 3600,
                    "url": f"https://{LOOPBACK}:{recorder.port}/set.txt", "path": "./set.txt",
                }}
                config["rules"] = ["RULE-SET,set,DIRECT", "MATCH,DIRECT"]
            with running_service(binary, json.dumps(config), mixed, environment=trust):
                results[f"client-{name}"] = recorder.wait(lambda: poke(mixed, target))
    return results


def server_preface(port, prefix=b""):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.set_alpn_protocols(["h2"])
    with (
        socket.create_connection((LOOPBACK, port), DEADLINE) as raw,
        tls.wrap_socket(raw, server_hostname="lab.test") as stream,
    ):
        stream.sendall(prefix + PREFACE + bytes((0, 0, 0, SETTINGS, 0, 0, 0, 0, 0)))
        stream.settimeout(1)
        data = b""
        try:
            while chunk := stream.recv(65536):
                data += chunk
        except TimeoutError:
            pass
    received = frames(data)
    first = next((payload for kind, flags, _, payload in received if kind == SETTINGS and not flags & 1), None)
    return {
        "settings": None if first is None else settings(first),
        "window": connection_window(received),
    }


def observe_servers(binary, certificate, key, only):
    from reload_cases import available_ports
    from run import running_service

    tls = {"certificate": certificate.read_text(), "private-key": key.read_text()}
    ids = [{"username": "u", "uuid": UUID}]
    users = [{"username": "u", "password": PASSWORD}]
    listeners = {
        "vmess-grpc": {"type": "vmess", "users": ids, "grpc-service-name": "g"},
        "vless-grpc": {"type": "vless", "users": ids, "grpc-service-name": "g"},
        "trojan-grpc": {"type": "trojan", "users": users, "grpc-service-name": "g"},
        "vless-xhttp": {"type": "vless", "users": ids, "xhttp-config": {"path": "/x"}},
        "trojan-h2mux": {"type": "trojan", "users": users},
        "trusttunnel": {"type": "trusttunnel", "users": users},
        "naive": {"type": "naive", "users": users},
    }
    # Trojan 请求头指向 sing-mux 的保留域名，随后两个字节选择版本 0 与 h2mux。
    domain = b"sp.mux.sing-box.arpa"
    mux = b"".join((
        hashlib.sha224(PASSWORD.encode()).hexdigest().encode(), b"\r\n\x01\x03",
        bytes((len(domain),)), domain, (444).to_bytes(2, "big"), b"\r\n", b"\x00\x02",
    ))
    mixed, controller, *ports = available_ports(len(listeners) + 2)
    config = {
        "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
        "external-controller-tls": f"{LOOPBACK}:{controller}", "tls": tls,
        "listeners": [
            {"name": name, "listen": LOOPBACK, "port": port, **fields, **tls}
            for port, (name, fields) in zip(ports, listeners.items())
        ],
    }
    results = {}
    with running_service(binary, json.dumps(config), mixed):
        for name, port in (*zip(listeners, ports), ("controller", controller)):
            if only and name not in only:
                continue
            deadline = time.monotonic() + DEADLINE
            while True:
                try:
                    outcome = server_preface(port, mux if name == "trojan-h2mux" else b"")
                    break
                except OSError as error:
                    outcome = type(error).__name__
                    if time.monotonic() > deadline:
                        break
                    time.sleep(0.1)
            results[f"server-{name}"] = outcome
    return results


def observe(binary, only=None):
    from tls_fixtures import certificate_authority, issue_certificate

    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "lab",
            "subjectAltName=DNS:lab.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        return observe_servers(binary, certificate, key, only) | observe_clients(
            binary, certificate, key, trust, only,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--only", nargs="*", help="Protocols to run.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        expected = observe(reference, args.only)
        if args.candidate is None:
            print(json.dumps(expected, indent=1))
            return
        actual = observe(args.candidate.resolve(), args.only)
        differences = [name for name in expected if expected[name] != actual[name]]
        for name in differences:
            print(f"{name}: reference {expected[name]}, candidate {actual[name]}")
        if differences:
            raise SystemExit(f"h2 preface: {len(differences)} of {len(expected)} cases differ")
        print(f"h2 preface: {len(expected)} cases match")


if __name__ == "__main__":
    main()
