"""节点握手失败时的告警日志，与固定版对比。

各节点连接拒绝连接的端口，或在服务端读到首个数据块后按场景失败：直接断开、复位、回明文 HTTP、回 TLS 告警、
出示不受信任、名称不符、过期或自签名的证书，或一直不回应。逐条比较写给用户的拨号告警，服务端端口记为 `<port>`，
客户端临时端口记为 `<local>`，时间记为 `<time>`。自签名证书已加入信任，日志为空表示握手成功。
"""
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import re
import socket
import ssl
import struct
import tempfile
from threading import Thread
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports
from tls_fixtures import certificate_authority, issue_certificate, openssl
from vmess_cases import UUID

NAME = "node-failure.test"
PASSWORD = "node-failure-password"
LINE = re.compile(
    r'level=warning msg="\[TCP\] dial (\S+) 127\.0\.0\.1:<local> --> \S+:443 error: ((?:[^"\\]|\\.)*)"',
)
STAGES = ("refused", "eof", "reset", "plain", "alert", "untrusted", "wrong-name", "silent")
CERTIFICATE_STAGES = ("untrusted", "wrong-name", "expired", "self-signed", "address", "nameless")
TIME = re.compile(r"\d{4}-\d\d-\d\dT[\d:]+(?:Z|[+-]\d\d:\d\d)")


@contextmanager
def broken_server(stage, context=None):
    """读到首个数据块后按 `stage` 失败。"""
    server = socket.create_server((LOOPBACK, 0))
    held = []

    def handle(connection):
        try:
            if context:
                with context.wrap_socket(connection, server_side=True) as stream:
                    stream.recv(4096)
                return
            connection.recv(65535)
            if stage == "silent":
                held.append(connection)
                return
            if stage == "reset":
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif stage == "plain":
                connection.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            elif stage == "alert":
                connection.sendall(bytes((21, 3, 3, 0, 2, 2, 40)))
            connection.close()
        except OSError:
            pass

    def serve():
        while True:
            try:
                Thread(target=handle, args=(server.accept()[0],), daemon=True).start()
            except OSError:
                return

    Thread(target=serve, daemon=True).start()
    try:
        yield server.getsockname()[1]
    finally:
        server.close()
        for connection in held:
            connection.close()


def nodes():
    """每种节点的配置，服务器端口由场景决定。"""
    trojan = {"type": "trojan", "password": PASSWORD, "sni": NAME}
    vless = {"type": "vless", "uuid": UUID, "tls": True, "servername": NAME}
    vmess = {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto", "tls": True, "servername": NAME}
    ws, grpc, h2 = {"network": "ws"}, {"network": "grpc", "grpc-opts": {"grpc-service-name": "s"}}, {"network": "h2"}
    return {
        "trojan": trojan, "trojan-ws": trojan | ws, "trojan-grpc": trojan | grpc,
        "trojan-chrome": trojan | {"client-fingerprint": "chrome"},
        "trojan-chained": trojan | {"dialer-proxy": "DIRECT"},
        "vless": vless, "vless-ws": vless | ws, "vless-grpc": vless | grpc, "vless-h2": vless | h2,
        "vless-xhttp": vless | {"network": "xhttp", "alpn": ["h2"]},
        "vless-vision": vless | {"flow": "xtls-rprx-vision", "client-fingerprint": "chrome"},
        "vmess": vmess, "vmess-ws": vmess | ws, "vmess-grpc": vmess | grpc, "vmess-h2": vmess | h2,
        "http": {"type": "http", "tls": True, "sni": NAME},
        "socks5": {"type": "socks5", "tls": True},
        "anytls": {"type": "anytls", "password": PASSWORD, "sni": NAME},
        "http-plain": {"type": "http"}, "socks5-plain": {"type": "socks5"},
    }


def checked_nodes():
    """改变证书校验方式的节点，只与出示证书的场景组合。"""
    trojan = {"type": "trojan", "password": PASSWORD, "sni": NAME}
    return {
        "check": trojan, "check-chrome": trojan | {"client-fingerprint": "chrome"},
        "check-address": trojan | {"sni": LOOPBACK},
        "check-pinned": trojan | {"fingerprint": "ab" * 32},
        "check-pinned-chrome": trojan | {"fingerprint": "ab" * 32, "client-fingerprint": "chrome"},
        "check-short-pin": trojan | {"fingerprint": "abcd"},
        "check-name": trojan | {"name-cert-verify": "verified.test"},
        "check-skip": trojan | {"skip-cert-verify": True},
    }


def self_signed(directory, name, subject, *options):
    """`openssl req -x509` 直接生成的证书，默认带 `CA:TRUE`。"""
    certificate, key = directory / f"{name}.crt", directory / f"{name}.key"
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", key, "-out", certificate, "-subj", f"/CN={subject}", *options,
    )
    return certificate, key


def expired(directory, authority):
    """由受信任的 CA 签发、有效期已在前一天结束的证书。"""
    _, key = issue_certificate(directory, authority, "expired", f"subjectAltName=DNS:{NAME}\n")
    certificate = directory / "expired.pem"
    openssl(
        "x509", "-req", "-days", "-1", "-in", directory / "expired.csr", "-CA", authority[0], "-CAkey", authority[1],
        "-CAcreateserial", "-extfile", directory / "expired.cnf", "-out", certificate,
    )
    return certificate, key


def exercise_node_failures(binary, running_service):
    results = {}
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        trusted_directory = directory / "trusted"
        trusted_directory.mkdir()
        trusted = certificate_authority(trusted_directory)

        def context(folder, authority, name):
            result = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            result.load_cert_chain(*issue_certificate(
                folder, authority, "node", f"subjectAltName=DNS:{name}\nextendedKeyUsage=serverAuth\n",
            ))
            return result

        def presented(pair):
            result = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            result.load_cert_chain(*pair)
            return result

        san = ("-addext", f"subjectAltName=DNS:{NAME}")
        own = self_signed(directory, "own", NAME, *san, "-days", "30")
        contexts = {
            "untrusted": presented(self_signed(directory, "foreign", "unknown.test", *san)),
            "wrong-name": context(trusted_directory, trusted, "other.test"),
            "expired": presented(expired(trusted_directory, trusted)),
            "self-signed": presented(own),
            "address": context(trusted_directory, trusted, f"{NAME},IP:127.0.0.9,IP:::1"),
            "nameless": presented(self_signed(directory, "nameless", NAME, "-days", "30")),
        }
        roots = directory / "roots.pem"
        roots.write_text(trusted[0].read_text() + own[0].read_text())
        upstream = {stage: stack.enter_context(broken_server(stage, contexts.get(stage))) for stage in {*STAGES, *CERTIFICATE_STAGES}}
        upstream["refused"], = available_ports(1)
        cases = [
            ((name, stage), node | {"server": LOOPBACK, "port": upstream[stage]})
            for name, node in nodes().items() for stage in STAGES
            if not (name.endswith("-plain") and stage in contexts)
        ] + [
            ((name, stage), node | {"server": LOOPBACK, "port": upstream[stage]})
            for name, node in checked_nodes().items() for stage in CERTIFICATE_STAGES
        ]
        proxy, *entries = available_ports(1 + len(cases))
        config = {
            "mixed-port": proxy, "log-level": "debug",
            "listeners": [
                {"name": "/".join(name), "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": "/".join(name)}
                for (name, _), entry in zip(cases, entries)
            ],
            "proxies": [{"name": "/".join(name)} | node for name, node in cases], "rules": ["MATCH,DIRECT"],
        }
        with running_service(
            binary, json.dumps(config), proxy,
            environment={"SSL_CERT_FILE": str(roots)},
        ) as service:
            log = Path(service) / "proxy.log"
            clients = []
            # 固定版开始监听后仍在应用配置，过早到达的连接不会走指定节点。
            time.sleep(1)
            try:
                for entry in entries:
                    client = socket.create_connection((LOOPBACK, entry), timeout=5)
                    clients.append(client)
                    client.sendall(b"CONNECT target.test:443 HTTP/1.1\r\n\r\n")
                    time.sleep(0.01)
                # 固定版的整体拨号期限为 5 秒，部分传输的失败在此之后才写日志。
                time.sleep(8)
            finally:
                for client in clients:
                    client.close()
            time.sleep(0.5)
            text = log.read_text(errors="replace")
        for port in upstream.values():
            text = re.sub(rf":{port}(?!\d)", ":<port>", text)
        text = re.sub(r"(?<=127\.0\.0\.1:)\d+", "<local>", TIME.sub("<time>", text))
        for name, stage in (name for name, _ in cases):
            errors = {error for node, error in LINE.findall(text) if node == f"{name}/{stage}"}
            results.setdefault(f"node-failure-{name}", {})[stage] = sorted(errors)
    return results


def exercise_quic_failures(binary, running_service):
    """QUIC 与自行握手的节点。服务端是被测程序自己的入站，`silent` 为只收不回的 UDP 端口。"""
    results = {}
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "quic", f"subjectAltName=DNS:{NAME}\n",
        )
        files = {"certificate": certificate.read_text(), "private-key": key.read_text()}
        silent = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        silent.bind((LOOPBACK, 0))
        hysteria2, tuic, trusttunnel, closed, proxy = available_ports(5)
        servers = [
            {"name": "hysteria2-server", "type": "hysteria2", "port": hysteria2, "users": {"u": PASSWORD}},
            {"name": "tuic-server", "type": "tuic", "port": tuic, "users": {UUID: PASSWORD}},
            {"name": "trusttunnel-server", "type": "trusttunnel", "port": trusttunnel,
             "users": [{"username": "u", "password": PASSWORD}]},
        ]
        kinds = {
            "hysteria2": ({"type": "hysteria2"}, hysteria2), "tuic": ({"type": "tuic", "uuid": UUID}, tuic),
            "trusttunnel": ({"type": "trusttunnel", "username": "u"}, trusttunnel),
        }
        trusted = {"skip-cert-verify": True}
        cases = {}
        for name, (node, port) in kinds.items():
            node = {"password": PASSWORD, "sni": NAME, "server": LOOPBACK} | node
            cases[name, "untrusted"] = node | {"port": port}
            cases[name, "wrong-name"] = node | {"port": port, "sni": "other.test"}
            cases[name, "wrong-password"] = node | trusted | {"port": port, "password": "other"}
            cases[name, "closed"] = node | trusted | {"port": closed}
            if name != "trusttunnel":
                cases[name, "silent"] = node | trusted | {"port": silent.getsockname()[1]}
        entries = available_ports(len(cases))
        config = {
            "mixed-port": proxy, "log-level": "debug",
            "listeners": [{"listen": LOOPBACK} | server | files for server in servers] + [
                {"name": "/".join(name), "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": "/".join(name)}
                for name, entry in zip(cases, entries)
            ],
            "proxies": [{"name": "/".join(name)} | node for name, node in cases.items()], "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), proxy) as service:
            time.sleep(1)
            clients = [socket.create_connection((LOOPBACK, entry), timeout=5) for entry in entries]
            try:
                for client in clients:
                    client.sendall(b"CONNECT target.test:443 HTTP/1.1\r\n\r\n")
                time.sleep(8)
            finally:
                for client in clients:
                    client.close()
            time.sleep(0.5)
            text = (Path(service) / "proxy.log").read_text(errors="replace")
        text = re.sub(rf":{closed}(?!\d)", ":<port>", text)
        # 固定版的拨号期限与 QUIC 握手空闲期限同为 5 秒，先到者决定文本。
        text = text.replace("timeout: no recent network activity", "context deadline exceeded")
        text = re.sub(r"(?<=127\.0\.0\.1:)\d+", "<local>", text)
        for name, stage in cases:
            errors = {error for node, error in LINE.findall(text) if node == f"{name}/{stage}"}
            results.setdefault(f"node-failure-{name}", {})[stage] = sorted(errors)
    return results


def exercise_dial_attempts(binary, running_service):
    """认证、证书或拒绝连接导致拨号失败时，各节点对 TCP 连接和 UDP 会话的告警次数与文本。

    隧道对所有节点一样重试，每次失败记一条告警。服务端是被测程序自己的入站或立即断开的回环端口。
    """
    results = {}
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "attempts", f"subjectAltName=DNS:{NAME}\n",
        )
        files = {"certificate": certificate.read_text(), "private-key": key.read_text()}
        plain = stack.enter_context(broken_server("plain"))
        hysteria2, tuic, shadowquic, trojan, refused, proxy = available_ports(6)
        user = {"username": "user", "password": PASSWORD}
        servers = [
            {"name": "hysteria2-server", "type": "hysteria2", "port": hysteria2, "users": {"u": PASSWORD}} | files,
            {"name": "tuic-server", "type": "tuic", "port": tuic, "users": {UUID: PASSWORD}} | files,
            {"name": "shadowquic-server", "type": "shadowquic", "port": shadowquic, "users": [user],
             "jls-upstream": {"addr": f"{LOOPBACK}:{refused}"}},
            {"name": "trojan-server", "type": "trojan", "port": trojan, "users": [user]} | files,
        ]
        trusted = {"skip-cert-verify": True, "sni": NAME}
        shadowsocks = {"type": "ss", "cipher": "aes-128-gcm", "password": PASSWORD}
        anytls = {"type": "anytls", "password": PASSWORD} | trusted
        mux = {"enabled": True, "protocol": "smux", "only-tcp": False}
        nodes = {
            "hysteria-untrusted": {"type": "hysteria", "port": hysteria2, "auth-str": "x", "up": 10, "down": 10, "sni": NAME},
            "hysteria2-password": {"type": "hysteria2", "port": hysteria2, "password": "other"} | trusted,
            "hysteria2-untrusted": {"type": "hysteria2", "port": hysteria2, "password": PASSWORD, "sni": NAME},
            "hysteria2-handshake-timeout": {
                "type": "hysteria2", "port": hysteria2, "password": "other", "handshake-timeout": 2} | trusted,
            "tuic-untrusted": {"type": "tuic", "port": tuic, "uuid": UUID, "password": PASSWORD, "sni": NAME},
            "shadowquic-password": {"type": "shadowquic", "port": shadowquic, "sni": NAME} | user | {"password": "other"},
            "vless-reality": {
                "type": "vless", "port": trojan, "uuid": UUID, "tls": True, "servername": NAME,
                "client-fingerprint": "chrome", "reality-opts": {"public-key": "A" * 42 + "E", "short-id": ""}},
            "anytls-jls": anytls | {"port": trojan, "jls-opts": user},
            "anytls-plain": anytls | {"port": plain},
            "anytls-mux": anytls | {"port": plain, "smux": mux},
            "mux-refused": shadowsocks | {"port": refused, "smux": mux},
            "mux-brutal": shadowsocks | {
                "port": refused, "smux": mux | {"brutal-opts": {"enabled": True, "up": "10", "down": "10"}}},
            "gost-relay-refused": {"type": "gost-relay", "port": refused},
        }
        entries = available_ports(len(nodes))
        config = {
            "mixed-port": proxy, "log-level": "debug",
            "listeners": [{"listen": LOOPBACK} | server for server in servers] + [
                {"name": name, "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": name, "udp": True}
                for name, entry in zip(nodes, entries)
            ],
            "proxies": [{"name": name, "server": LOOPBACK, "udp": True} | node for name, node in nodes.items()],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), proxy) as service:
            time.sleep(1)
            with ExitStack() as clients:
                for entry in entries:
                    client = clients.enter_context(socket.create_connection((LOOPBACK, entry), timeout=5))
                    client.sendall(b"CONNECT target.test:443 HTTP/1.1\r\n\r\n")
                    control = clients.enter_context(socket.create_connection((LOOPBACK, entry), timeout=5))
                    control.sendall(b"\x05\x01\x00")
                    assert control.recv(2) == b"\x05\x00"
                    control.sendall(b"\x05\x03\x00\x01" + bytes(6))
                    relay = (LOOPBACK, int.from_bytes(control.recv(10)[8:], "big"))
                    datagrams = clients.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                    datagrams.sendto(b"\0\0\0\1\x7f\0\0\2\1\xbbping", relay)
                time.sleep(8)
            time.sleep(0.5)
            text = (Path(service) / "proxy.log").read_text(errors="replace")
    text = re.sub(rf":(?:{refused}|{plain}|{trojan})(?!\d)", ":<port>", text)
    text = re.sub(r"(?<=127\.0\.0\.1:)\d+", "<local>", text)
    # 与 exercise_node_failures 相同：拨号期限与 QUIC 握手空闲期限先到者决定文本。
    text = text.replace("timeout: no recent network activity", "context deadline exceeded")
    warning = re.compile(
        r'level=warning msg="\[(TCP|UDP)\] dial (\S+) \S+ --> \S+:443 error: ((?:[^"\\]|\\.)*)"',
    )
    for name in nodes:
        for network in ("TCP", "UDP"):
            errors = [error for kind, node, error in warning.findall(text) if (kind, node) == (network, name)]
            results[f"dial-attempts-{name}-{network.lower()}"] = {
                "attempts": len(errors), "errors": sorted(set(errors)),
            }
    return results
