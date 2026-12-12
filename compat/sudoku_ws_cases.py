"""Sudoku WebSocket 的双向互通、提前握手、TLS 及回退转发。"""

import base64
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import socket
import ssl
import tempfile
from threading import Thread
import time
from urllib.parse import parse_qs, urlsplit

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from sudoku_cases import KEY, PUBLIC_KEY, SPLIT_KEY, TARGET, Tap, fallback_echo, listener, node, tap
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_sudoku_websocket(binary, reference, running_service, socks_address):
    return (
        exercise_sudoku_ws(binary, reference, running_service, socks_address)
        | exercise_sudoku_ws_upgrade(binary, running_service)
        | exercise_sudoku_wss(binary, reference, running_service)
        | exercise_sudoku_ws_fallback(binary, running_service)
    )


def upgrade_trace(record, port):
    def fields(data):
        header, _, _ = bytes(data).partition(b"\r\n\r\n")
        start, *lines = header.decode("ascii").split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines if ":" in line)}
        return start.split(), headers

    request, headers = fields(record["up"])
    response, reply = fields(record["down"])
    url = urlsplit(request[1])
    return {
        "method": request[0], "path": url.path, "early": bool(parse_qs(url.query).get("ed")),
        "host": headers.get("host", "").removesuffix(f":{port}"),
        "port": headers.get("host", "").endswith(f":{port}"),
        "tunnel": headers.get("x-sudoku-tunnel"), "version": headers.get("x-sudoku-version"),
        "bearer": headers.get("authorization", "").startswith("Bearer "),
        "upgrade": headers.get("upgrade", "").lower(), "status": response[1],
        "reply": bool(reply.get("x-sudoku-early")),
    }


def exercise_sudoku_ws(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as ready, stream_origin() as origin, udp_socket(timeout=4) as echo:
        for side, client, server in (("out", binary, reference), ("in", reference, binary)):
            for label, opts, server_opts in (
                ("default", {}, {}),
                ("host", {"http-mask-host": "edge.test", "path-root": "edge"}, {"path-root": "edge"}),
                ("auto", {"multiplex": "auto"}, {"http-mask-mode": "auto"}),
                ("packed", {"enable-pure-downlink": False, "aead-method": "aes-128-gcm"},
                 {"enable-pure-downlink": False, "aead-method": "aes-128-gcm"}),
                ("split", {"key": SPLIT_KEY, "httpmask": {"mode": "ws", "host": "ws.test", "path-root": "cdn"}},
                 {"key": PUBLIC_KEY, "httpmask": {"mode": "ws", "path-root": "cdn"}}),
                ("mux", {"multiplex": "on", "custom-tables": ["xpxvvpvv", "vxpvxvvp"]},
                 {"custom-tables": ["xpxvvpvv", "vxpvxvvp"]}),
            ):
                upstream, mixed, proxy = available_ports(3)
                prefix = f"sudoku-ws-{side}-{label}-"
                with tap(upstream) as relay:
                    port = relay.server_address[1]
                    server_config = {
                        "mixed-port": mixed, "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                        "listeners": [listener("Ingress", upstream, **({"http-mask-mode": "ws"} | server_opts))],
                    }
                    config = {
                        "mixed-port": proxy,
                        "proxies": [node("Relay", port, **({"http-mask-mode": "ws"} | opts))],
                        "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                    }
                    with (
                        running_service(server, json.dumps(server_config), mixed),
                        running_service(client, json.dumps(config), proxy),
                        udp_socket(timeout=4) as sender,
                    ):
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        results[prefix + "tcp"] = [
                            stream_probe(proxy, TARGET, origin, STREAM_PAYLOAD),
                            stream_probe(proxy, LOOPBACK, origin, b"second"),
                        ]
                        results[prefix + "wire"] = upgrade_trace(relay.connections[0], port)
                        results[prefix + "count"] = len(relay.connections)
                        # Send only the already accepted HTTP hello, without any application frames.
                        header, separator, _ = bytes(relay.connections[0]["up"]).partition(b"\r\n\r\n")
                        assert separator
                        with socket.create_connection((LOOPBACK, upstream), timeout=4) as peer:
                            peer.sendall(header + separator)
                            with peer.makefile("rb") as reply:
                                results[prefix + "repeated-hello"] = int(reply.readline().split()[1])
                        addr = socks_address(*echo.getsockname())
                        peer = round_trip(sender, proxy, echo, addr, addr)
                        results[prefix + "udp"] = round_trip(sender, proxy, echo, addr, addr, b"") == peer
    return results


def exercise_sudoku_ws_upgrade(binary, running_service):
    def token(age=0):
        key = hashlib.sha256(b"sudoku-httpmask-auth-v1:" + KEY.encode()).digest()
        stamp = (int(time.time()) - age).to_bytes(8, "big")
        tag = hmac.digest(key, b"ws\0GET\0/ws\0" + stamp, "sha256")[:16]
        return base64.urlsafe_b64encode(stamp + tag).decode()

    results = {}
    with stream_origin() as ready:
        port, mixed = available_ports(2)
        config = {
            "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
            "listeners": [listener("Ingress", port, **{"http-mask-mode": "ws", "path-root": "edge"})],
        }
        with running_service(binary, json.dumps(config), mixed):
            wait_for_stream(mixed, ready)
            for label, path, auth, method in (
                ("header", "/edge/ws", "Bearer " + token(), "GET"),
                ("query", "/edge/ws?auth=" + token(), "", "GET"),
                ("raw", "/edge/ws", token(), "GET"),
                ("missing", "/edge/ws", "", "GET"),
                ("expired", "/edge/ws", token(180), "GET"),
                ("wrong-root", "/ws", token(), "GET"),
                ("method", "/edge/ws", token(), "POST"),
                ("bad-ed", "/edge/ws?ed=*", token(), "GET"),
                ("invalid-handshake", "/edge/ws?ed=YQ", token(), "GET"),
            ):
                headers = {
                    "Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                }
                if auth:
                    headers["Authorization"] = auth
                peer = http.client.HTTPConnection(LOOPBACK, port, timeout=4)
                try:
                    peer.request(method, path, headers=headers)
                    response = peer.getresponse()
                    results["sudoku-ws-upgrade-" + label] = {
                        "status": response.status, "body": response.read().decode(),
                        "accept": response.getheader("Sec-WebSocket-Accept"),
                        "type": response.getheader("Content-Type"),
                    }
                finally:
                    peer.close()
    return results


def exercise_sudoku_wss(binary, reference, running_service):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, "sudoku-ws", "subjectAltName=DNS:edge.test\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        names = []
        context.set_servername_callback(lambda _, name, __: names.append(name))

        class TlsTap(Tap):
            def get_request(self):
                raw, peer = super().get_request()
                raw.settimeout(4)
                return context.wrap_socket(raw, server_side=True), peer

        listen, mixed, proxy = available_ports(3)
        server = {
            "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
            "listeners": [listener("Ingress", listen, **{"http-mask-mode": "ws"})],
        }
        with running_service(reference, json.dumps(server), mixed), TlsTap(listen) as relay:
            wait_for_stream(mixed, ready)
            worker = Thread(target=relay.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            port = relay.server_address[1]
            try:
                for label, options in (
                    ("flat", {"http-mask-mode": "ws", "http-mask-host": "edge.test", "http-mask-tls": True}),
                    ("nested", {"httpmask": {"mode": "ws", "host": f"edge.test:{port}", "tls": True}}),
                ):
                    config = {
                        "mixed-port": proxy, "proxies": [node("Relay", port, **options)],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    with running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(ca[0])}):
                        wait_for_stream(proxy, ready)
                        prefix = "sudoku-wss-" + label + "-"
                        results[prefix + "relay"] = stream_probe(proxy, LOOPBACK, origin, b"secure")
                        results[prefix + "sni"] = names[-1]
                        results[prefix + "wire"] = upgrade_trace(relay.connections[-1], port)
            finally:
                relay.shutdown()
                worker.join()
    return results


def exercise_sudoku_ws_fallback(binary, running_service):
    results = {}
    with stream_origin() as fallback, stream_origin() as ready:
        listen, mixed = available_ports(2)
        config = {
            "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
            "listeners": [listener("Inbound", listen, fallback=f"{LOOPBACK}:{fallback}", **{"http-mask-mode": "ws"})],
        }
        with running_service(binary, json.dumps(config), mixed):
            wait_for_stream(mixed, ready)
            for label, first in (
                ("missing-token", "GET /ws HTTP/1.1"),
                ("wrong-root", "GET /invalid/ws HTTP/1.1"),
                ("wrong-method", "POST /ws HTTP/1.1"),
            ):
                request = (
                    f"{first}\r\nHost: origin.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                ).encode()
                results["sudoku-ws-fallback-" + label] = fallback_echo(listen, request + b"extra bytes")
    return results
