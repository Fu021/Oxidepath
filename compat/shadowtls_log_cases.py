"""ShadowTLS 客户端与服务端的握手日志，与固定版对比。

被测程序同时作为 AnyTLS over ShadowTLS 的客户端和服务端，伪装握手由本地 TLS 服务提供。覆盖 v1、v2、v3 在
TLS 1.2 与 1.3 下的成功握手，v3 外层密码错误、`strict-mode` 遇到 TLS 1.2 时的回退，以及会话 ID 长度不符、
外层密码不符的 ClientHello。v3 TLS 1.3 的服务端另设填充方案。分别收集双方 `[ShadowTLS]` 与 `[Update padding …]` 日志，服务端随机数记为 `<random>`，按集合比较。
"""
from contextlib import ExitStack
import json
from pathlib import Path
import re
import socket
import ssl
import tempfile

from anytls_cases import PADDING, PASSWORD
from anytls_shadowtls_cases import (
    DESTINATION, OUTER_PASSWORD, SERVER_NAME, ShadowTlsOrigin, handshake_origin, round_trip_stream,
)
from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate

LINE = re.compile(r'level=(\w+) msg="(\[(?:ShadowTLS|Update padding)[^"\\]*(?:\\.[^"\\]*)*)"')
RANDOM = re.compile(r"\b[0-9a-f]{64}\b")
TLS12 = ssl.TLSVersion.TLSv1_2
TLS13 = ssl.TLSVersion.TLSv1_3


def shadow_lines(directory):
    text = (Path(directory) / "proxy.log").read_text(encoding="utf-8", errors="replace")
    return sorted({f"{level} {RANDOM.sub('<random>', message)}" for level, message in LINE.findall(text)})


def probe_hello(port, version):
    """用标准 TLS 客户端直接连服务端，只发送 ClientHello，不期待握手成功。"""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    with socket.create_connection((LOOPBACK, port), timeout=3) as raw:
        try:
            with context.wrap_socket(raw, server_hostname=SERVER_NAME):
                pass
        except (OSError, ssl.SSLError):
            pass


def exercise_shadowtls_logs(binary, running_service):
    results = {}
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "shadowtls-logs",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        origin = stack.enter_context(stream_origin(handler=ShadowTlsOrigin))
        ready = stack.enter_context(stream_origin())
        for label, version, tls_version, outer, strict in (
            ("v1-tls12", 1, TLS12, OUTER_PASSWORD, False),
            ("v2-tls12", 2, TLS12, OUTER_PASSWORD, False),
            ("v2-tls13", 2, TLS13, OUTER_PASSWORD, False),
            ("v3-tls12", 3, TLS12, OUTER_PASSWORD, False),
            ("v3-tls13", 3, TLS13, OUTER_PASSWORD, False),
            ("v3-wrong-tls12", 3, TLS12, "wrong", False),
            ("v3-wrong-tls13", 3, TLS13, "wrong", False),
            ("v3-strict-tls12", 3, TLS12, OUTER_PASSWORD, True),
        ):
            with handshake_origin(certificate, key, tls_version) as camouflage:
                upstream, proxy = available_ports(2)
                shadow = {"enable": True, "version": version, "handshake": {"dest": f"{LOOPBACK}:{camouflage}"}}
                if version == 2:
                    shadow["password"] = OUTER_PASSWORD
                elif version == 3:
                    shadow["users"] = [{"name": "fixture", "password": OUTER_PASSWORD}]
                    shadow["strict-mode"] = strict
                server = {
                    "log-level": "debug",
                    "listeners": [{
                        "name": "Upstream", "type": "anytls", "listen": LOOPBACK,
                        "port": upstream, "users": {"fixture": PASSWORD}, "shadow-tls": shadow,
                    }],
                    "hosts": {DESTINATION: LOOPBACK},
                    "rules": ["MATCH,DIRECT"],
                }
                if label == "v3-tls13":
                    # 服务端的填充方案与客户端默认值不同，客户端收到更新后记录新方案的 MD5。
                    server["listeners"][0]["padding-scheme"] = PADDING.decode()
                options = {"version": version}
                if version >= 2:
                    options["password"] = outer
                client = {
                    "mixed-port": proxy, "log-level": "debug",
                    "proxies": [{
                        "type": "anytls", "name": "Relay", "server": LOOPBACK, "port": upstream,
                        "password": PASSWORD, "sni": SERVER_NAME, "shadow-tls-opts": options,
                    }],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with (
                    running_service(binary, json.dumps(server), upstream) as server_directory,
                    running_service(
                        binary, json.dumps(client), proxy, environment={"SSL_CERT_FILE": str(authority[0])},
                    ) as client_directory,
                ):
                    wait_for_stream(proxy, ready)
                    try:
                        forwarded = round_trip_stream(proxy, DESTINATION, origin, b"shadowtls log", timeout=2)
                    except (ConnectionError, TimeoutError):
                        forwarded = False
                    if version == 3 and outer == OUTER_PASSWORD and not strict:
                        # 直接连入的标准 TLS 客户端：TLS 1.2 不带会话 ID，TLS 1.3 的会话 ID 不含外层密码。
                        probe_hello(upstream, TLS12)
                        probe_hello(upstream, TLS13)
                    results[f"shadowtls-log-{label}"] = {
                        "forwarded": forwarded,
                        "client": shadow_lines(client_directory),
                        "server": shadow_lines(server_directory),
                    }
    return results
