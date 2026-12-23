"""JLS 出站的 ClientHello 与认证失败后的表现，与固定版对比。

脚本扮演伪装站点。第一部分只读 ClientHello，按 `client-fingerprint` 和 ALPN 比较套件、扩展顺序、曲线、密钥份额与版本，GREASE 与随机
内容归一。第二部分用真实证书完成握手但不认证 JLS，相当于节点背后是普通网站，比较客户端随后发出的内容、关闭方式和写入日志的告警。
"""
from contextlib import ExitStack
import json
from pathlib import Path
import re
import socket
import ssl
import tempfile
from threading import Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from node_failure_cases import LINE
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fingerprint_extra_cases import _parse_hello
from tls_fixtures import certificate_authority, issue_certificate
from vmess_cases import UUID

NAME = "jls-wire.test"
USER = {"username": "user", "password": "password"}
FINGERPRINTS = ("", "none", "chrome", "chrome120", "firefox", "safari", "ios", "android", "edge", "360", "qq")
SHUFFLED = ("chrome", "chrome120")


def nodes():
    trojan = {"type": "trojan", "password": "p", "sni": NAME, "jls-opts": USER}
    result = {f"trojan-{name or 'empty'}": trojan | {"client-fingerprint": name} for name in FINGERPRINTS}
    for label, alpn in (("h2", ["h2"]), ("http", ["http/1.1"]), ("none", [])):
        result[f"alpn-{label}"] = trojan | {"alpn": alpn}
        result[f"alpn-{label}-safari"] = trojan | {"alpn": alpn, "client-fingerprint": "safari"}
        result[f"alpn-{label}-chrome"] = trojan | {"alpn": alpn, "client-fingerprint": "chrome"}
    vless = {"type": "vless", "uuid": UUID, "tls": True, "servername": NAME, "jls-opts": USER}
    ss = {"type": "ss", "cipher": "aes-128-gcm", "password": "p", "plugin": "jls", "plugin-opts": USER | {"host": NAME}}
    return result | {
        "vless-ws-safari": vless | {"network": "ws", "client-fingerprint": "safari"},
        "vless-grpc-safari": vless | {"network": "grpc", "client-fingerprint": "safari"},
        "vless-h2": vless | {"network": "h2"},
        "anytls-safari": {"type": "anytls", "password": "p", "sni": NAME, "jls-opts": USER,
                          "client-fingerprint": "safari"},
        "shadowsocks": ss, "shadowsocks-safari": ss | {"client-fingerprint": "safari"},
    }


def describe(listener, name):
    hello = _parse_hello(listener)
    if any(name.endswith(fingerprint) for fingerprint in SHUFFLED):
        # 扩展顺序逐次随机，只保留 GREASE 的位置。
        hello["extension-order"] = None
    if name.endswith("chrome120"):
        # GREASE ECH 的长度随机，较短时整包不足 512 字节才补填充，约占四分之一。
        hello["padded"] = None
    return hello


def exercise_jls_hello(binary, running_service):
    results = {}
    cases = nodes()
    with ExitStack() as stack:
        listeners = {}
        for name in cases:
            listeners[name] = stack.enter_context(socket.create_server((LOOPBACK, 0)))
            listeners[name].settimeout(TIMEOUT)
        proxy, *entries = available_ports(1 + len(cases))
        config = {
            "mixed-port": proxy,
            "listeners": [
                {"name": name, "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": name}
                for name, entry in zip(cases, entries)
            ],
            "proxies": [
                {"name": name, "server": LOOPBACK, "port": listeners[name].getsockname()[1]} | node
                for name, node in cases.items()
            ],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), proxy):
            # 固定版先打开端口再接受连接，此时到达的连接会被直接关闭。
            wait_for_stream(proxy, stack.enter_context(stream_origin()))
            for name, entry in zip(cases, entries):
                with socket.create_connection((LOOPBACK, entry), timeout=TIMEOUT) as client:
                    client.sendall(b"CONNECT target.test:443 HTTP/1.1\r\n\r\n")
                    try:
                        results[f"jls-hello-{name}"] = describe(listeners[name], name)
                    except (OSError, ValueError):
                        # 例如 `android` 只支持 TLS 1.2，固定版连上后不发送任何内容。
                        results[f"jls-hello-{name}"] = None
    return results


def website(context, protocols, records):
    """完成握手后记下客户端发来的首段明文，HTTP/1.1 时回一个应答。"""
    context.set_alpn_protocols(protocols)
    server = socket.create_server((LOOPBACK, 0))

    def handle(connection):
        try:
            with context.wrap_socket(connection, server_side=True) as stream:
                stream.settimeout(3)
                data = stream.recv(4096)
                if data.startswith(b"PRI "):
                    while len(data) < 24 + 9:
                        data += stream.recv(4096)
                    records.append("h2 " + data[24:27].hex())
                    return
                records.append(re.sub(r"padding=0+", "padding=<zeros>", data.decode("latin-1")))
                if data:
                    stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        except (OSError, ValueError) as error:
            records.append(type(error).__name__)

    def serve():
        while True:
            try:
                Thread(target=handle, args=(server.accept()[0],), daemon=True).start()
            except OSError:
                return

    Thread(target=serve, daemon=True).start()
    return server


def exercise_jls_website(binary, running_service):
    results = {}
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        trusted = certificate_authority(directory)
        cases = {}
        for label, name in (("valid", NAME), ("wrong-name", "other.test")):
            pair = issue_certificate(directory, trusted, label, f"subjectAltName=DNS:{name}\n")
            for protocol in ("h2", "http/1.1"):
                for fingerprint in ("", "safari"):
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(*pair)
                    records = []
                    server = stack.enter_context(website(context, [protocol], records))
                    cases[f"{label}-{protocol}-{fingerprint or 'none'}"] = (server, records, fingerprint)
        proxy, *entries = available_ports(1 + len(cases))
        config = {
            "mixed-port": proxy, "log-level": "debug",
            "listeners": [
                {"name": name, "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": name}
                for name, entry in zip(cases, entries)
            ],
            "proxies": [{
                "name": name, "type": "trojan", "server": LOOPBACK, "port": server.getsockname()[1], "password": "p",
                "sni": NAME, "jls-opts": USER, "client-fingerprint": fingerprint,
            } for name, (server, _, fingerprint) in cases.items()],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(
            binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(trusted[0])},
        ) as service:
            time.sleep(1)
            clients = [socket.create_connection((LOOPBACK, entry), timeout=TIMEOUT) for entry in entries]
            for client in clients:
                client.sendall(b"CONNECT target.test:443 HTTP/1.1\r\n\r\n")
            time.sleep(7)
            for client in clients:
                client.close()
            text = (Path(service) / "proxy.log").read_text(errors="replace")
        text = re.sub(r"(?<=127\.0\.0\.1:)\d+", "<local>", text)
        for name, (_, records, _) in cases.items():
            results[f"jls-website-{name}"] = {
                "received": sorted(set(records)),
                "log": sorted({error for node, error in LINE.findall(text) if node == name}),
            }
    return results


def exercise_jls_wire(binary, running_service):
    return exercise_jls_hello(binary, running_service) | exercise_jls_website(binary, running_service)
