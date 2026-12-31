"""Naive 的配置、HTTP CONNECT 线缆与双向 TCP/UoT 互通。只用本地证书和回环源站。"""

import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import socketserver
import ssl
import tempfile

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket

USER = "fixture"
PASSWORD = "local:p@ss"
HOST = "proxy.naive.test"
TARGET = "target.naive.invalid"
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()


def node(port, **fields):
    return {
        "type": "naive", "name": "Relay", "server": LOOPBACK, "port": port,
        "username": USER, "password": PASSWORD, "sni": HOST,
    } | fields


def listener(port, **fields):
    return {
        "type": "naive", "name": "NaiveIn", "listen": LOOPBACK, "port": port,
        "users": [{"username": USER, "password": PASSWORD}],
    } | fields


def exercise_naive_config(binary, check_config):
    results = {}
    for label, options in (
        ("default", {}), ("no-auth", {"username": "", "password": ""}),
        ("http", {"protocol": "http"}), ("https", {"protocol": "https"}),
        ("quic", {"protocol": "quic"}), ("upper", {"protocol": "HTTPS"}),
        ("invalid", {"protocol": "h3"}), ("port-zero", {"port": 0}), ("port-high", {"port": 65536}),
        ("server-empty", {"server": ""}), ("server-brackets", {"server": "[::1]"}),
        ("server-v6", {"server": "::1"}), ("server-scope", {"server": "fe80::1%lo"}),
        ("server-path", {"server": "example.org/path"}), ("sni-bad", {"sni": "proxy:443"}),
        ("bad-ca", {"ca": "invalid"}), ("http-bad-ca", {"protocol": "http", "ca": "invalid"}),
        ("http-ech", {"protocol": "http", "ech-opts": {"enable": True}}),
        ("header", {"extra-headers": "X-Proxy: ok\r\nX-Test: foo"}),
        ("bad-header", {"extra-headers": "missing colon"}),
        ("negative", {"insecure-concurrency": -1}), ("concurrency", {"insecure-concurrency": 3}),
        ("timeout", {"idle-timeout": 7, "tunnel-timeout": 12}),
        ("idle-low", {"idle-timeout": -1}), ("tunnel-high", {"tunnel-timeout": 2**31}),
        ("v1", {"udp-over-tcp-version": 1}), ("v2", {"udp-over-tcp-version": 2}),
        ("v3", {"udp-over-tcp-version": 3}), ("uot-only", {"udp-over-tcp": True}),
        ("udp-only", {"udp": True}),
    ):
        results["naive-config-" + label] = check_config(binary, json.dumps({"proxies": [node(443) | options]}))
    for label, options in (
        ("http", {}), ("users-empty", {"users": []}), ("user-colon", {"users": [{"username": "a:b", "password": ""}]}),
        ("duplicates", {"users": listener(1)["users"] * 2}),
        ("bad-network", {"network": ["bad"]}), ("quic-no-cert", {"network": ["udp"]}),
        ("cert-only", {"certificate": "invalid"}), ("no-password", {"users": [{"username": "u"}]}),
        ("password-empty", {"users": [{"username": "u", "password": ""}]}),
    ):
        results["naive-in-config-" + label] = check_config(binary, json.dumps({"listeners": [listener(12345, **options)]}))
    missing = listener(12345)
    del missing["users"]
    results["naive-in-config-missing"] = check_config(binary, json.dumps({"listeners": [missing]}))
    return results


def exercise_naive(binary, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as tmp,
        stream_origin() as ready, stream_origin() as echo, stream_origin("::1") as echo6,
        udp_socket(timeout=5) as first, udp_socket("::1", timeout=5) as second,
    ):
        directory = Path(tmp)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(directory, authority, HOST, f"subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n")
        tls = {"certificate": cert.read_text(), "private-key": key.read_text()}
        ca = authority[0].read_text()
        for protocol, incoming, outgoing in (
            ("http", {}, {"protocol": "http"}),
            ("https", tls | {"network": ["tcp", "udp"]}, {"ca": ca}),
            ("quic", tls | {"network": ["udp"]}, {"protocol": "quic", "ca": ca}),
        ):
            for role, client, server in (("out", binary, reference), ("in", reference, binary)):
                prefix = f"naive-{role}-{protocol}-"
                report = observe_pair(client, server, running_service, socks_address, protocol, incoming, outgoing,
                                      ready, echo, echo6, first, second)
                results.update({prefix + key: value for key, value in report.items()})
    return results


def observe_pair(client, server, running_service, socks_address, protocol, incoming, outgoing,
                 ready, echo, echo6, first, second):
    upstream, server_ready, proxy, controller, server_control = available_ports(5, udp=True)
    service = {
        "mixed-port": server_ready, "external-controller": f"{LOOPBACK}:{server_control}", "secret": SECRET,
        "listeners": [listener(upstream, **incoming)],
        "hosts": {TARGET: LOOPBACK, "bad.invalid": LOOPBACK, "wrong.invalid": LOOPBACK},
        "rules": ["AND,((IN-TYPE,NAIVE),(IN-NAME,NaiveIn),(IN-USER,fixture)),DIRECT", "MATCH,REJECT"],
    }
    base = node(upstream, **outgoing)
    config = {
        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "proxies": [
            base | {"udp": True, "udp-over-tcp": True},
            base | {"name": "V2", "udp": True, "udp-over-tcp": True, "udp-over-tcp-version": 2},
            base | {"name": "Only", "udp-over-tcp": True},
            base | {"name": "Plain", "udp": True},
            base | {"name": "Bad", "password": "wrong"},
            base | {"name": "Wrong", "sni": "wrong.invalid"},
        ],
        "rules": [
            f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "DOMAIN,bad.invalid,Bad", "DOMAIN,wrong.invalid,Wrong",
            "AND,((NETWORK,UDP),(IP-CIDR6,::1/128,no-resolve)),V2", "MATCH,Relay",
        ],
    }
    results = {}
    with (
        running_service(server, json.dumps(service), server_ready),
        running_service(client, json.dumps(config), proxy),
    ):
        wait_for_controller(controller)
        wait_for_controller(server_control)
        wait_for_stream(proxy, ready)
        for name in ("Relay", "V2", "Only", "Plain"):
            view = request(controller, f"/proxies/{name}")["body"]
            results["view-" + name.lower()] = {
                field: view.get(field) for field in ("type", "udp", "uot", "xudp", "tfo", "mptcp")
            }
        results["domain"] = stream_probe(proxy, TARGET, echo, STREAM_PAYLOAD)
        results["ipv4"] = stream_probe(proxy, LOOPBACK, echo, b"first")
        results["ipv6"] = stream_probe(proxy, "::1", echo6, b"second")
        with ThreadPoolExecutor(max_workers=3) as pool:
            results["concurrent"] = list(pool.map(
                lambda i: stream_probe(proxy, LOOPBACK, echo, bytes([i]) * (16383 + i)), range(3)
            ))
        results["bad-password"] = rejects(proxy, "bad.invalid", echo)
        if protocol != "http":
            results["bad-name"] = rejects(proxy, "wrong.invalid", echo)
        for mode, origin in (("v1", first), ("v2", second)):
            target = socks_address(*origin.getsockname()[:2])
            with udp_socket(timeout=5) as sender:
                peer = round_trip(sender, proxy, origin, target, target)
                results[mode + "-reuse"] = round_trip(sender, proxy, origin, target, target, b"again") == peer
                results[mode + "-large"] = round_trip(sender, proxy, origin, target, target, bytes(8192)) == peer
        def datagrams(state):
            return [e["metadata"] for e in state["connections"] or [] if e["metadata"]["network"] == "udp"]

        meta = datagrams(wait_snapshot(server_control, datagrams))[0]
        results["udp-metadata"] = {key: meta.get(key) for key in ("type", "inboundUser", "inboundName", "network")}
    return results


def response(reader):
    code = int(reader.readline().split()[1])
    headers = {}
    while (line := reader.readline()) not in (b"\r\n", b""):
        key, value = line.decode().strip().split(":", 1)
        if key.lower() in ("proxy-authenticate", "padding-type-reply", "content-length", "connection"):
            headers[key.lower()] = value.strip()
        if key.lower() == "padding":
            headers["padding"] = 30 <= len(value.strip()) <= 62
    return [code, headers]


def exercise_naive_wire(binary, running_service):
    results = {}
    ready, incoming = available_ports(2)
    config = {"mixed-port": ready, "listeners": [listener(incoming)], "rules": ["MATCH,DIRECT"]}
    with running_service(binary, json.dumps(config), ready), stream_origin() as origin:
        target = f"{LOOPBACK}:{origin}"
        good = f"Proxy-Authorization: {AUTH}"
        for label, method, host, auth, extra in (
            ("get", "GET", "/", "", ""),
            ("anonymous", "CONNECT", target, "", ""),
            ("origin-auth", "CONNECT", target, f"Authorization: {AUTH}", ""),
            ("duplicate", "CONNECT", target, good, good),
            ("bad-auth", "CONNECT", target, "Proxy-Authorization: Basic YmFk", ""),
            ("missing-port", "CONNECT", "127.0.0.1", good, ""),
            ("large-port", "CONNECT", "127.0.0.1:65536", good, ""),
            ("path", "CONNECT", "/foo", good, ""),
            ("body", "CONNECT", target, good, "Content-Length: 1"),
            ("preamble", "CONNECT", "preamble:0", good, "Padding: yes"),
            ("bad-mode", "CONNECT", target, good, "Padding-Type-Request: 2, 1"),
            ("no-padding", "CONNECT", target, good, "Padding: yes\r\nPadding-Type-Request: 0, 1"),
            ("legacy", "CONNECT", target, good, "Padding: yes"),
            ("explicit", "CONNECT", target, good, "Padding-Type-Request: 1, 0"),
            ("raw", "CONNECT", target, good, ""),
        ):
            with socket.create_connection((LOOPBACK, incoming), timeout=TIMEOUT) as conn, conn.makefile("rb") as reader:
                lines = [f"{method} {host} HTTP/1.1", f"Host: {target}", auth, extra]
                head = ("\r\n".join(filter(None, lines)) + "\r\n\r\n").encode()
                data = bytes(range(256)) * 5
                if label in ("explicit", "legacy"):
                    # Seven frames and a zero-length frame before the first raw byte.
                    encoded = b"\0\0\x01-" + b"".join(
                        b"\x00\x10\x04" + data[i:i+16] + b"more" for i in range(0, 112, 16)
                    ) + data[112:]
                    conn.sendall(head + encoded[:1])
                    conn.sendall(encoded[1:])
                elif label in ("no-padding", "raw"):
                    conn.sendall(head + data)
                else:
                    conn.sendall(head)
                status, headers = response(reader)
                results["naive-wire-" + label] = [status, headers]
                if label in ("legacy", "explicit") and status == 200:
                    received = bytearray()
                    for index in range(8):
                        length = int.from_bytes(reader.read(2), "big")
                        skip = reader.read(1)[0]
                        received += reader.read(length)
                        reader.read(skip)
                        if len(received) >= len(data):
                            break
                    received += reader.read(len(data) - len(received))
                    results["naive-wire-echo-" + label] = received == data
                elif label in ("no-padding", "raw") and status == 200:
                    results["naive-wire-echo-" + label] = reader.read(len(data)) == data
    return results


def exercise_naive_client(binary, running_service):
    """独立的 HTTP/1.1 回环代理，检查请求、协商与原始数据回显。"""
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, HOST, f"subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.set_alpn_protocols(["http/1.1"])
        for label, options, reply in (
            ("http", {"protocol": "http"}, "Padding-Type-Reply: 0\r\n"),
            ("tls", {"protocol": "https", "ca": authority[0].read_text()}, "Padding-Type-Reply: 0\r\n"),
            ("anonymous", {"protocol": "http", "username": "", "password": ""}, ""),
            ("invalid", {"protocol": "http"}, "Padding-Type-Reply: 2\r\n"),
            ("denied", {"protocol": "http"}, None),
        ):
            observed = []
            payload = b"naive-probe"

            class Recorder(socketserver.BaseRequestHandler):
                def handle(self):
                    self.request.settimeout(TIMEOUT)
                    try:
                        conn = self.request
                        if options["protocol"] == "https":
                            conn = context.wrap_socket(conn, server_side=True)
                        with conn, conn.makefile("rb") as reader:
                            while line := reader.readline():
                                headers = {}
                                while (field := reader.readline()) not in (b"\r\n", b""):
                                    name, value = field.decode().split(":", 1)
                                    headers[name.lower()] = value.strip()
                                if line.startswith(b"GET "):
                                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                                    continue
                                if line.startswith(b"CONNECT preamble:"):
                                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    return
                                observed.append({
                                    "target": line == f"CONNECT {TARGET}:8000 HTTP/1.1\r\n".encode(),
                                    "host": headers.get("host") == f"{TARGET}:8000",
                                    "auth": headers.get("proxy-authorization") == AUTH,
                                    "types": headers.get("padding-type-request"),
                                    "padding": bool(headers.get("padding")),
                                    "extra": [headers.get(name) for name in ("x-test", "x-other")],
                                })
                                if reply is None:
                                    conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                                    return
                                conn.sendall(f"HTTP/1.1 200 OK\r\n{reply}\r\n".encode())
                                conn.sendall(reader.read(len(payload)))
                                return
                    except OSError:
                        pass

            with stream_origin(handler=Recorder) as upstream, stream_origin() as ready:
                proxy = available_ports(1)[0]
                relay = node(upstream, **options) | {"extra-headers": "X-Test: hello\r\nX-Other: second"}
                config = {
                    "mixed-port": proxy, "proxies": [relay],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    try:
                        success = stream_probe(proxy, TARGET, 8000, payload, timeout=TIMEOUT)
                    except OSError:
                        success = False
                    results["naive-client-" + label] = {"request": observed[0] if observed else None, "echo": success}
    return results
