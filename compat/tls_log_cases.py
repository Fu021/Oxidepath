"""出站 TLS 指纹、REALITY 认证与 IP4P 地址转换的日志，与固定版对比。

被测程序同时作为 Trojan 或 VLESS REALITY 的客户端和服务端。每个指纹名各用一个节点连接两次并去重，`random` 只比较格式。REALITY 覆盖默认密钥交换、`support-x25519mlkem768` 和错误公钥。
IP4P 覆盖 TCP 与 UDP 节点的服务器地址和直连 IPv6 字面量。固定版 REALITY 服务端另有含会话密钥的逐条握手日志，客户端另有服务器地址与密钥交换的日志，均不纳入比较。按集合比较，端口记为 `<port>`。
"""
from contextlib import ExitStack
import json
from pathlib import Path
import re
import socket
import struct
import tempfile
from threading import Thread
import time

from controller_cases import LOOPBACK
from reality_cases import COVER_NAME, SHORT_ID, TARGET, cover_site, keypair
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from vmess_cases import UUID

PASSWORD = "tls-log-password"
NAME = "tls-log.test"
LINE = re.compile(r'level=(\w+) msg="((?:[^"\\]|\\.)*(?:HelloID|ingerprint|REALITY Auth|IP4P)(?:[^"\\]|\\.)*)"')
FINGERPRINTS = (
    "", "none", "chrome", "chrome120", "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq",
    "chrome_pq_psk", "firefox", "firefox120", "safari", "safari16", "ios", "android", "edge", "360", "qq", "random",
    "randomized", "netscape",
)


def udp_echo():
    """每个数据报加上 `echo:` 前缀后送回。"""
    server = socket.socket(type=socket.SOCK_DGRAM)
    server.bind((LOOPBACK, 0))

    def serve():
        while True:
            try:
                payload, peer = server.recvfrom(65535)
                server.sendto(b"echo:" + payload, peer)
            except OSError:
                return

    Thread(target=serve, daemon=True).start()
    return server


class Log:
    def __init__(self, directory, ports=(), pattern=LINE):
        self.path, self.offset, self.ports, self.pattern = Path(directory) / "proxy.log", 0, ports, pattern

    def lines(self):
        """返回上次调用之后的新日志。"""
        time.sleep(0.2)
        data = self.path.read_bytes()
        text, self.offset = data[self.offset:].decode("utf-8", errors="replace"), len(data)
        for port in self.ports:
            text = text.replace(f":{port}", ":<port>")
        return sorted({f"{level} {message}" for level, message in self.pattern.findall(text)})


def attempt(proxy, target, port):
    try:
        return stream_probe(proxy, target, port, b"tls log")
    except (OSError, EOFError):
        return False


def exercise_fingerprint_logs(binary, running_service):
    results = {}
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "tls-logs", f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n",
        )
        origin, ready = stack.enter_context(stream_origin()), stack.enter_context(stream_origin())
        upstream, proxy, *entries = available_ports(2 + len(FINGERPRINTS))
        listeners = [{
            "name": "server", "type": "trojan", "listen": LOOPBACK, "port": upstream,
            "users": [{"username": "u", "password": PASSWORD}],
            "certificate": Path(certificate).read_text(), "private-key": Path(key).read_text(),
        }]
        proxies = []
        for name, entry in zip(FINGERPRINTS, entries):
            node = f"node-{name or 'empty'}"
            listeners.append({"name": node, "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": node})
            proxies.append({
                "name": node, "type": "trojan", "server": LOOPBACK, "port": upstream, "password": PASSWORD,
                "sni": NAME, "skip-cert-verify": True, "client-fingerprint": name,
            })
        config = {
            "mixed-port": proxy, "log-level": "debug", "listeners": listeners, "proxies": proxies,
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), proxy) as service:
            wait_for_stream(proxy, ready)
            log = Log(service)
            log.lines()
            for name, entry in zip(FINGERPRINTS, entries):
                forwarded = attempt(entry, LOOPBACK, origin)
                attempt(entry, LOOPBACK, origin)
                lines = log.lines()
                if name == "random":
                    lines = sorted({re.sub(r"(HelloID:).*", r"\1<random>", line) for line in lines})
                results[f"tls-log-fingerprint-{name or 'empty'}"] = {"forwarded": forwarded, "log": lines}
    return results


def exercise_reality_logs(binary, running_service):
    results = {}
    private, public = keypair()
    _, foreign = keypair()
    with ExitStack() as stack:
        cover, authority, _, _ = stack.enter_context(cover_site())
        origin, ready = stack.enter_context(stream_origin()), stack.enter_context(stream_origin())
        variants = {
            "default": {"public-key": public, "short-id": SHORT_ID},
            "hybrid": {"public-key": public, "short-id": SHORT_ID, "support-x25519mlkem768": True},
            "wrong-key": {"public-key": foreign, "short-id": SHORT_ID},
        }
        upstream, proxy, *entries = available_ports(2 + len(variants))
        config = {
            "mixed-port": proxy, "log-level": "debug",
            "listeners": [{
                "name": "server", "type": "vless", "listen": LOOPBACK, "port": upstream,
                "users": [{"uuid": UUID, "username": "u"}],
                "reality-config": {
                    "dest": f"{LOOPBACK}:{cover.server_address[1]}", "private-key": private,
                    "short-id": [SHORT_ID], "server-names": [COVER_NAME],
                },
            }] + [
                {"name": name, "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": name}
                for name, entry in zip(variants, entries)
            ],
            "proxies": [{
                "name": name, "type": "vless", "server": LOOPBACK, "port": upstream, "uuid": UUID, "tls": True,
                "servername": COVER_NAME, "client-fingerprint": "chrome", "reality-opts": options,
            } for name, options in variants.items()],
            "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
        }
        with running_service(
            binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority)},
        ) as service:
            wait_for_stream(proxy, ready)
            log = Log(service, [upstream])
            log.lines()
            for name, entry in zip(variants, entries):
                forwarded = attempt(entry, LOOPBACK, origin)
                results[f"tls-log-reality-{name}"] = {"forwarded": forwarded, "log": log.lines()}
    return results


def ip4p(port):
    raw = b"\x20\x01" + bytes(8) + struct.pack("!H", port) + socket.inet_aton(LOOPBACK)
    return socket.inet_ntop(socket.AF_INET6, raw)


def exercise_ip4p_logs(binary, running_service, socks_address):
    results = {}
    with ExitStack() as stack:
        origin, ready = stack.enter_context(stream_origin()), stack.enter_context(stream_origin())
        upstream, proxy, node, direct, shadowsocks, datagrams = available_ports(6)
        config = {
            "mixed-port": proxy, "log-level": "debug", "ipv6": True,
            "experimental": {"dialer-ip4p-convert": True},
            "listeners": [
                {"name": "server", "type": "socks", "listen": LOOPBACK, "port": upstream},
                {"name": "ss-server", "type": "shadowsocks", "listen": LOOPBACK, "port": shadowsocks,
                 "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True},
                {"name": "datagrams", "type": "mixed", "listen": LOOPBACK, "port": datagrams, "udp": True,
                 "proxy": "datagrams"},
                {"name": "node", "type": "mixed", "listen": LOOPBACK, "port": node, "proxy": "node"},
                {"name": "direct", "type": "mixed", "listen": LOOPBACK, "port": direct, "proxy": "DIRECT"},
            ],
            "proxies": [
                {"name": "node", "type": "socks5", "server": ip4p(upstream), "port": 9},
                {"name": "datagrams", "type": "ss", "server": "ip4p.test", "port": 9, "cipher": "aes-128-gcm",
                 "password": PASSWORD, "udp": True},
            ],
            "hosts": {"ip4p.test": ip4p(shadowsocks)},
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), proxy) as service:
            wait_for_stream(proxy, ready)
            port = origin
            log = Log(service, [upstream, port, shadowsocks])
            log.lines()
            labels = {socket.inet_pton(socket.AF_INET6, ip4p(value)): f"<{name}>" for value, name in (
                (upstream, "server"), (port, "origin"), (shadowsocks, "ss-server"),
            )}

            def lines():
                """固定版把 16 字节地址当作字符串输出，还原后与期望地址比较。"""
                return [re.sub(
                    r"(?<=address )(.*)(?= to )",
                    lambda match: labels.get(
                        match[1].encode().decode("unicode_escape").encode("latin-1", "replace"), match[1],
                    ), line,
                ) for line in log.lines()]

            for name, entry, target, target_port in (
                ("node", node, LOOPBACK, port), ("direct", direct, ip4p(port), 9), ("plain", direct, LOOPBACK, port),
            ):
                forwarded = attempt(entry, target, target_port)
                results[f"tls-log-ip4p-{name}"] = {"forwarded": forwarded, "log": lines()}
            with udp_echo() as echo, socket.socket(type=socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                packet = b"\0\0\0" + socks_address(LOOPBACK, echo.getsockname()[1]) + b"ip4p"
                client.sendto(packet, (LOOPBACK, datagrams))
                try:
                    forwarded = client.recvfrom(65535)[0].endswith(b"echo:ip4p")
                except TimeoutError:
                    forwarded = False
                results["tls-log-ip4p-datagram"] = {"forwarded": forwarded, "log": lines()}
    return results


def exercise_tls_logs(binary, running_service, socks_address):
    return (
        exercise_fingerprint_logs(binary, running_service)
        | exercise_reality_logs(binary, running_service)
        | exercise_ip4p_logs(binary, running_service, socks_address)
    )
