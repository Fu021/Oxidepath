from contextlib import ExitStack, contextmanager
import errno
import json
from pathlib import Path
import re
import socket
import socketserver
import ssl
from tempfile import TemporaryDirectory
from threading import Thread

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from vmess_cases import UUID


SNIFF_HOST = "sniff-match.invalid"
ORIGINAL_HOST = "original.invalid"
IP_OVERRIDE = "127.0.0.2"
SNIFF_LOG = re.compile(r'level=debug msg="(\[Sniffer\] (?:[^"\\]|\\.)*)"')


def sniff_log(directory, origin):
    """嗅探调试日志：源站端口记为 `<origin>`，客户端端口记为 `<port>`，按集合比较。"""
    text = (Path(directory) / "proxy.log").read_text(encoding="utf-8", errors="replace")
    lines = set()
    for line in SNIFF_LOG.findall(text):
        line = json.loads(f'"{line}"').replace(f":{origin}]", ":<origin>]")
        lines.add(re.sub(r"(\d+\.\d+\.\d+\.\d+):\d+\]", r"\1:<port>]", line))
    return sorted(lines)


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        received = self.request.makefile("rb")
        try:
            data = received.read(self.server.payload_length)
            self.request.sendall(self.server.address_marker + data)
            received.read(1)
        except OSError:
            pass
        finally:
            received.close()


@contextmanager
def server_at(host, port, marker, payload_length):
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    with Server((host, port), Origin) as server:
        server.address_marker = marker
        server.payload_length = payload_length
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def origins(payload_length):
    for _ in range(30):
        with ExitStack() as stack:
            port = stack.enter_context(server_at(LOOPBACK, 0, b"1", payload_length))
            try:
                stack.enter_context(server_at(IP_OVERRIDE, port, b"2", payload_length))
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue
            yield port
            return
    raise RuntimeError("could not bind the same unused port on both loopback addresses")


def tls_hello(hostname):
    pending = ssl.MemoryBIO()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    engine = context.wrap_bio(ssl.MemoryBIO(), pending, server_hostname=hostname)
    try:
        engine.do_handshake()
    except ssl.SSLWantReadError:
        return pending.read()
    raise AssertionError("expected a TLS ClientHello")


def exchange(proxy, controller, host, port, request_bytes, fragmented=False, *, inbound_name=None):
    target = f"{host}:{port}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        assert stream.readline().split()[1:2] == [b"200"]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        if fragmented:
            client.sendall(request_bytes[:8])
            client.sendall(request_bytes[8:])
        else:
            client.sendall(request_bytes)
        result = stream.read(1 + len(request_bytes))
        assert result[1:] == request_bytes, result[:20]
        field, value = (
            ("sourcePort", str(client.getsockname()[1])) if inbound_name is None
            else ("inboundName", inbound_name)
        )

        def matching(view):
            return next((
                entry for entry in view["connections"] or []
                if entry["metadata"][field] == value
                and entry["metadata"]["destinationPort"] == str(port)
            ), None)

        observed = matching(wait_snapshot(controller, matching))
        metadata = observed["metadata"]
        return {
            "destination": result[:1].decode("ascii"),
            "rule": observed["rule"],
            "host": metadata["host"], "sniff-host": metadata.get("sniffHost"),
            "destination-ip": metadata["destinationIP"], "dns-mode": metadata["dnsMode"],
        }


def http2_request(host):
    host = host.encode("ascii")
    settings = b"\0\0\0\x04\0\0\0\0\0"
    hpack = b"\x82\x86\x84\x01" + bytes([len(host)]) + host
    headers = len(hpack).to_bytes(3, "big") + b"\x01\x05\0\0\0\x01" + hpack
    return b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + settings + headers


def exercise_sniffer(binary, running_service, check_config):
    results = {}
    http = f"GET / HTTP/1.1\r\nHost: {SNIFF_HOST}:81\r\n\r\n".encode()
    for label, values in (
        ("disabled", {"enable": False}),
        ("unknown", {"enable": True, "sniff": {"foo": {}}}),
        ("bad-port", {"sniff": {"HTTP": {"ports": ["70000"]}}}),
        ("numeric-port", {"sniff": {"HTTP": {"ports": [443]}}}),
        ("bad-source", {"skip-src-address": ["invalid"]}),
        ("bad-destination", {"skip-dst-address": ["invalid"]}),
        ("legacy", {"sniffing": ["TLS"], "port-whitelist": [443]}),
        ("quic", {"sniff": {"QUIC": {}}}),
    ):
        results[f"sniffer-config-{label}"] = check_config(binary, json.dumps({"sniffer": values}))
    hello = tls_hello(SNIFF_HOST)
    for label, kind, host, override, filters in (
        ("disabled", "HTTP", LOOPBACK, True, {"enable": False}),
        ("http", "HTTP", LOOPBACK, True, {}),
        ("http-rule-only", "HTTP", LOOPBACK, False, {}),
        ("http-auto", "hTtP", LOOPBACK, True, {}),
        ("http-force", "HTTP", ORIGINAL_HOST, True, {"force-domain": [ORIGINAL_HOST]}),
        ("http-domain-default", "HTTP", ORIGINAL_HOST, True, {}),
        ("http-force-ruleset", "HTTP", ORIGINAL_HOST, True, {"force-domain": ["rule-set:force"]}),
        ("http-skip-ruleset", "HTTP", LOOPBACK, True, {"skip-dst-address": ["rule-set:skip-ips"]}),
        ("http-port-excluded", "HTTP", LOOPBACK, True, {"sniff": {"HTTP": {"ports": [1]}}}),
        ("http-default-port", "HTTP", LOOPBACK, True, {"sniff": {"HTTP": {}}}),
        ("http-patch", "HTTP", LOOPBACK, True, {}),
        ("http2-authority", "HTTP", LOOPBACK, True, {}),
        ("http2-rule-only", "HTTP", LOOPBACK, False, {}),
        ("http-skip-host", "HTTP", LOOPBACK, True, {"skip-domain": [SNIFF_HOST]}),
        ("http-skip-source", "HTTP", LOOPBACK, True, {"skip-src-address": [f"{LOOPBACK}/32"]}),
        ("http-skip-destination", "HTTP", LOOPBACK, True, {"skip-dst-address": [f"{LOOPBACK}/32"]}),
        ("http-pure-ip-disabled", "HTTP", LOOPBACK, True, {"parse-pure-ip": False}),
        ("http-legacy", "HTTP", LOOPBACK, True, {"sniffing": ["HTTP"]}),
        ("tls", "TLS", LOOPBACK, True, {}),
        ("tls-rule-only", "TLS", LOOPBACK, False, {}),
    ):
        payload = hello if kind == "TLS" else http2_request(f"{SNIFF_HOST}:81") if label.startswith("http2") else http
        with origins(len(payload)) as origin, stream_origin() as ready:
            proxy, controller = available_ports(2, udp=True)
            if "sniffing" in filters:
                settings = {"enable": True, "port-whitelist": [origin]}
            else:
                settings = {"enable": True, "sniff": {kind: {"ports": [origin], "override-destination": override}}}
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "hosts": {SNIFF_HOST: IP_OVERRIDE, ORIGINAL_HOST: LOOPBACK},
                "rules": [f"DOMAIN,{SNIFF_HOST},DIRECT", "MATCH,DIRECT"], "sniffer": settings | filters,
                "log-level": "debug",
                "rule-providers": {
                    "force": {"type": "inline", "behavior": "domain", "payload": [ORIGINAL_HOST]},
                    "skip-ips": {"type": "inline", "behavior": "ipcidr", "payload": [f"{LOOPBACK}/32"]},
                },
            }
            with running_service(binary, json.dumps(config), proxy) as directory:
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                try:
                    observed = exchange(proxy, controller, host, origin, payload, label == "http")
                except Exception as error:
                    error.add_note(f"sniffer case {label}")
                    raise
                observed["config-sniffing"] = request(controller, "/configs")["body"].get("sniffing")
                results[f"sniffer-{label}"] = observed
                if label == "http-patch":
                    assert request(controller, "/configs", "PATCH", value={"sniffing": False})["status"] == 204
                    results["sniffer-patch-disabled"] = exchange(proxy, controller, host, origin, payload) | {
                        "config-sniffing": request(controller, "/configs")["body"].get("sniffing"),
                    }
                    assert request(controller, "/configs", "PATCH", value={"sniffing": True})["status"] == 204
                    results["sniffer-patch-restored"] = exchange(proxy, controller, host, origin, payload) | {
                        "config-sniffing": request(controller, "/configs")["body"].get("sniffing"),
                    }
                if label == "http":
                    # 无法识别的数据，以及建立隧道后不发数据就关闭。
                    unknown_failure(proxy, host, origin)
                    closed_without_data(proxy, host, origin)
                results[f"sniffer-log-{label}"] = sniff_log(directory, origin)
    return results


def tunnel(proxy, host, port):
    client = socket.create_connection((LOOPBACK, proxy), TIMEOUT)
    target = f"{host}:{port}"
    client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    stream = client.makefile("rb")
    assert stream.readline().split()[1:2] == [b"200"]
    while stream.readline() not in (b"", b"\r\n"):
        pass
    return client, stream


def unknown_failure(proxy, host, port):
    client, stream = tunnel(proxy, host, port)
    with client, stream:
        client.settimeout(1.5)
        client.sendall(b"\x01\x02\x03 not a known protocol\r\n\r\n")
        try:
            stream.read(1)
        except OSError:
            pass


def closed_without_data(proxy, host, port):
    client, stream = tunnel(proxy, host, port)
    with client, stream:
        client.shutdown(socket.SHUT_WR)
        try:
            stream.read(1)
        except OSError:
            pass


def exercise_sniffer_named(binary, reference, running_service):
    results = {}
    http = f"GET / HTTP/1.1\r\nHost: {SNIFF_HOST}\r\n\r\n".encode()
    password = "fixture-sniff-trojan"
    with TemporaryDirectory() as temporary, stream_origin() as ready, origins(len(http)) as origin:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, "named-sniffer",
            "subjectAltName=DNS:inbound-sniffer.test\nextendedKeyUsage=serverAuth\n",
        )
        for label, node, listener in (
            ("vmess", {"uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm"}, {"users": [{"uuid": UUID}]}),
            ("vless", {"uuid": UUID}, {"users": [{"uuid": UUID}], "allow-insecure": True}),
            ("trojan", {"password": password, "sni": "inbound-sniffer.test"}, {
                "users": [{"password": password}], "certificate": cert.read_text(), "private-key": key.read_text(),
            }),
            ("shadowsocks", {"type": "ss", "cipher": "aes-128-gcm", "password": password}, {
                "cipher": "aes-128-gcm", "password": password,
            }),
        ):
            upstream, controller, proxy = available_ports(3, udp=True)
            server = {
                "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "listeners": [{
                    "name": "Sniff", "type": label, "listen": LOOPBACK, "port": upstream,
                } | listener],
                "hosts": {SNIFF_HOST: IP_OVERRIDE},
                "rules": [f"DOMAIN,{SNIFF_HOST},DIRECT", "MATCH,DIRECT"],
                "sniffer": {"enable": True, "sniff": {"HTTP": {"ports": [origin]}}},
            }
            client = {
                "mixed-port": proxy,
                "proxies": [{"name": "Relay", "type": label, "server": LOOPBACK, "port": upstream} | node],
                "rules": ["MATCH,Relay"],
            }
            with (
                running_service(binary, json.dumps(server), upstream),
                running_service(reference, json.dumps(client), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
            ):
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                results[f"sniffer-named-{label}"] = exchange(proxy, controller, LOOPBACK, origin, http, inbound_name="Sniff")
    return results
