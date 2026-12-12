"""VMess Mekya HTTP transport interoperability on loopback."""
import base64
from contextlib import ExitStack
import http.client
import http.server
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tlsmirror_cases import HOST, KEY, USERS, VMESS
from vless_vision_cases import tls_origin
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_cases import UUID


def config_cases(binary, check_config):
    results = {}
    node = VMESS | {"name": "Relay", "network": "mekya", "server": LOOPBACK,
                    "port": 12345, "uuid": UUID, "tls": True}
    for label, opts, override in (
        ("empty", {}, {}), ("plain", {}, {"tls": False}),
        ("https", {"url": "https://mirror.test/path?x=1"}, {}),
        ("http", {"url": "http://mirror.test/path"}, {}),
        ("ws", {"url": "wss://mirror.test/path"}, {}),
        ("invalid", {"url": "https://host:invalid"}, {}),
        ("relative", {"url": "/path"}, {}),
        ("authority", {"url": "//mirror.test/path"}, {}),
        ("scheme", {"url": "HTTPS://mirror.test"}, {}),
        ("invalid-escape", {"url": "https://mirror.test/%xy"}, {}),
        ("pool", {"h2-pool-size": 3}, {}), ("bad-pool", {"h2-pool-size": "bad"}, {}),
        ("kcp", {"kcp": {"header": "srtp", "seed": "session"}}, {}),
        ("bad-kcp", {"kcp": {"tti": "bad"}}, {}),
        ("jls", {}, {"jls-opts": {"username": "sample", "password": "secret"}}),
    ):
        entry = node | {"mekya-opts": opts} | override
        results["mekya-config-" + label] = check_config(binary, json.dumps({"proxies": [entry]}))
    listener = {"name": "Entry", "type": "vmess", "listen": LOOPBACK, "port": 12345, "users": USERS}
    for label, opts, extra in (
        ("normal", {}, {}), ("disabled", {"enable": False}, {}),
        ("bad-kcp", {"kcp": {"mtu": "bad"}}, {}),
        ("bad-url", {"url": "/invalid"}, {}),
        ("bad-time", {"max-write-duration-ms": []}, {}),
        ("mkcp", {}, {"mkcp-config": {"enable": True}}),
        ("grpc", {}, {"grpc-service-name": "svc"}), ("ws", {}, {"ws-path": "/path"}),
    ):
        entry = listener | {"mekya-config": {"enable": True} | opts} | extra
        results["mekya-config-in-" + label] = check_config(binary, json.dumps({"listeners": [entry]}))
    return results


def wire_cases(binary, reference, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready, stream_origin() as origin, ExitStack() as stack:
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, HOST, f"subjectAltName=DNS:{HOST}\n")
        cover = stack.enter_context(tls_origin(cert, key))
        user = {"username": "example", "password": "secret"}
        mirror = {"primary-key": KEY}
        for name, kcp, extra, tls in (
            ("default", {}, {}, True),
            ("h1", {"seed": "key"}, {"alpn": ["http/1.1"]}, True),
            ("h2", {"header": "srtp", "seed": "shared"}, {"alpn": ["h2"]}, True),
            ("clear", {}, {}, False),
            ("dialer", {}, {"dialer-proxy": "DIRECT"}, True),
            ("mirror", {}, {"tlsmirror-opts": mirror}, True),
            ("jls", {}, {"jls-opts": user}, True),
        ):
            for direction, client_binary, server_binary in (("out", binary, reference), ("in", reference, binary)):
                prefix = f"mekya-{name}-{direction}-"
                upstream, proxy, mixed = available_ports(3)
                kcp_config = {"tti": 20} | kcp
                listener = {
                    "name": "Entry", "type": "vmess", "listen": LOOPBACK, "port": upstream, "users": USERS,
                    "mekya-config": {
                        "enable": True, "kcp": kcp_config, "max-write-duration-ms": 120,
                        "max-write-size": 65536, "max-simultaneous-write-connection": 8,
                        "packet-writing-buffer": 256,
                    },
                }
                if name == "mirror":
                    listener["tlsmirror-config"] = mirror | {"dest": f"{LOOPBACK}:{cover}"}
                elif name == "jls":
                    listener["jls-config"] = {"enable": True, "sni": HOST, "dest": f"{LOOPBACK}:{cover}", "users": [user]}
                elif tls:
                    listener.update({"certificate": cert.read_text(), "private-key": key.read_text()})
                server = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
                opts = {
                    "max-request-size": 32000, "max-write-delay": 10, "h2-pool-size": 2,
                    "polling-interval-initial": 95, "kcp": kcp_config,
                }
                if name != "default":
                    opts["url"] = f"https://{HOST}:{upstream}/transport?x=one"
                node = VMESS | {
                    "name": "Relay", "server": LOOPBACK, "port": upstream, "uuid": UUID, "udp": True,
                    "network": "mekya", "tls": tls, "skip-cert-verify": True, "servername": HOST,
                    "mekya-opts": opts,
                } | extra
                client = {"mixed-port": proxy, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
                with (
                    running_service(server_binary, json.dumps(server), mixed),
                    running_service(client_binary, json.dumps(client), proxy),
                    udp_socket(timeout=3) as sender, udp_socket(timeout=3) as target,
                ):
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    results[prefix + "tcp"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
                    addr = socks_address(*target.getsockname())
                    peer = wait_for_udp(sender, proxy, target, addr)
                    results[prefix + "udp"] = round_trip(sender, proxy, target, addr, addr, b"mekya") == peer
    return results


def http_cases(binary, running_service):
    results = {}
    port, proxy = available_ports(2)
    listener = {
        "name": "Entry", "type": "vmess", "listen": LOOPBACK, "port": port, "users": USERS,
        "mekya-config": {"enable": True, "max-write-duration-ms": 25, "packet-writing-buffer": 16},
    }
    config = {"mixed-port": proxy, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
    with running_service(binary, json.dumps(config), proxy), stream_origin() as ready:
        wait_for_stream(proxy, ready)
        for label, method, sid, payload in (
            ("invalid", "POST", "!!!", b""),
            ("empty", "POST", None, b""),
            ("short", "GET", "YQ", b""),
            ("padding", "POST", "YQ==", b""),
            ("truncated", "POST", "Yg", b"\x00"),
            ("missing", "POST", "Yw", b"\x00\x01"),
            ("partial", "POST", "ZA", b"\x00\x04abc"),
            ("zero", "POST", "ZQ", b"\x00\x00"),
            ("multi", "POST", "Zg", b"\x00\x04abcd\x00\x03xyz"),
        ):
            headers = {"X-Session-ID": sid} if sid else {}
            conn = http.client.HTTPConnection(LOOPBACK, port, timeout=3)
            try:
                conn.request(method,"/test?foo=bar", body=payload,headers=headers)
                reply = conn.getresponse()
                results["mekya-http-" + label] = [reply.status, reply.read().decode()]
            finally:
                conn.close()
    return results


def request_cases(binary, running_service):
    results = {}
    events = [Event(), Event()]
    ids = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            session = self.headers.get("X-Session-ID", "")
            payload = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if payload and len(ids) < 2:
                ids.append(session)
                if len(ids) == 1:
                    results["mekya-request-line"] = self.requestline
                    results["mekya-request-authority"] = self.headers.get("Host")
                    results["mekya-request-agent"] = self.headers.get("User-Agent")
                    results["mekya-request-session"] = [len(session), len(base64.urlsafe_b64decode(session + "=="))]
                    rest = payload
                    while len(rest) >= 2:
                        size = int.from_bytes(rest[:2], "big")
                        if size == 0 or size + 2 > len(rest):
                            break
                        rest = rest[2 + size:]
                    results["mekya-request-bundle"] = not rest
                else:
                    results["mekya-request-reuses-id"] = ids[0] == session
                events[len(ids) - 1].set()
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    with TemporaryDirectory() as temp, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, HOST, f"subjectAltName=DNS:{HOST}\n")
        with tls_origin(cert, key, Handler) as port:
            proxy, = available_ports(1)
            node = VMESS | {
                "name": "Relay", "server": LOOPBACK, "port": port, "uuid": UUID,
                "network": "mekya", "tls": True, "servername": HOST, "skip-cert-verify": True,
                "alpn": ["http/1.1"],
                "mekya-opts": {
                    "url": "https://carrier.test:7443/mekya?x=1", "polling-interval-initial": 200,
                    "max-write-delay": 10, "max-request-size": 48000,
                },
            }
            client = {
                "mixed-port": proxy, "proxies": [node],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            with running_service(binary, json.dumps(client), proxy):
                wait_for_stream(proxy, ready)
                try:
                    stream_probe(proxy, LOOPBACK, origin, b"probe", timeout=0.65)
                except (ConnectionError, TimeoutError):
                    pass
                if not all(event.wait(2) for event in events):
                    raise RuntimeError("Mekya did not send two data requests")
    return results


def exercise_mekya(binary, reference, running_service, check_config, socks_address):
    return (
        config_cases(binary, check_config)
        | http_cases(binary, running_service)
        | request_cases(binary, running_service)
        | wire_cases(binary, reference, running_service, socks_address)
    )
