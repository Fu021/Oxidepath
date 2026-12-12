"""Sudoku HTTP 分离上行、下行与会话控制。"""

import base64
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
from threading import Event, Thread
from urllib.parse import parse_qs, urlsplit

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from shadowsocks_early_cases import Greeting
from smux_cases import HalfCloseOrigin
from sudoku_cases import PUBLIC_KEY, SPLIT_KEY, TARGET, fallback_echo, listener, mux_stream, node, tap, tls_tap
from udp_cases import round_trip, udp_socket


def exercise_sudoku_http(binary, reference, running_service, socks_address):
    return (
        exercise_sudoku_http_control(binary, running_service)
        | exercise_sudoku_http_in(binary, reference, running_service, socks_address)
        | exercise_sudoku_http_out(binary, reference, running_service, socks_address)
        | exercise_sudoku_http_chain(binary, reference, running_service)
        | exercise_sudoku_http_tls(binary, reference, running_service)
        | exercise_sudoku_http_retry(binary, reference, running_service)
        | exercise_sudoku_http_fallback(binary, running_service)
        | exercise_sudoku_http_headers(binary, running_service)
    )


def exercise_sudoku_http_control(binary, running_service):
    results = {}
    for mode in ("stream", "poll"):
        prefix = f"sudoku-{mode}-control-"
        port, mixed = available_ports(2)
        config = {
            "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
            "listeners": [listener("Ingress", port, httpmask={"mode": mode, "path-root": "api"})],
        }

        def send(label, path, body=None, tunnel=mode, *, chunked=False):
            peer = http.client.HTTPConnection(LOOPBACK, port, timeout=4)
            try:
                headers = {"X-Sudoku-Tunnel": tunnel}
                peer.request("GET" if body is None else "POST", path, body, headers, encode_chunked=chunked)
                response = peer.getresponse()
                result = {
                    "status": response.status, "type": response.getheader("Content-Type"),
                    "transfer": response.getheader("Transfer-Encoding"),
                    "trailer": response.getheader("Trailer"), "connection": response.getheader("Connection"),
                }
                results[prefix + label] = result
                if response.chunked:
                    return None
                text = response.read().decode()
                if label == "session":
                    fields = dict(line.split("=", 1) for line in text.splitlines())
                    token = fields.pop("token")
                    result.update(fields)
                    result["token-bytes"] = len(base64.urlsafe_b64decode(token + "=="))
                    return token
                result["body"] = text
            finally:
                peer.close()

        with stream_origin() as ready, running_service(binary, json.dumps(config), mixed):
            wait_for_stream(mixed, ready)
            send("wrong-mode", "/api/session", tunnel="poll" if mode == "stream" else "stream")
            send("missing-root", "/session")
            send("unknown", "/api/unknown")
            send("bad-query", "/api/session?ed=*")
            send("bad-hello", "/api/session?ed=YQ")
            send("missing-token", "/api/stream")
            send("unknown-token", "/api/stream?token=x")
            send("post", "/api/api/v1/upload", b"")
            send("unknown-upload", "/api/api/v1/upload?token=x&seq=1", b"")
            token = send("session", "/api/session")
            upload = f"/api/api/v1/upload?token={token}"
            pull = f"/api/stream?token={token}"
            send("pull", pull)
            send("replace", pull)
            send("no-seq", upload, b"")
            send("zero", upload + "&seq=0", b"")
            send("gap", upload + "&seq=2", b"")
            if mode == "poll":
                send("invalid-base64", upload + "&seq=1", b"%%%")
            send("empty", upload + "&seq=1", b"")
            send("duplicate", upload + "&seq=1", b"YQ==\n")
            send("chunked", upload + "&seq=2", [b"YQ==\n", b"Yg==\n"], chunked=True)
            send("fin", upload + "&fin=1", b"")
            send("close", upload + "&close=1", b"")
            send("close-again", upload + "&close=1", b"")
            send("closed", pull)
    return results


def trace(relay, port):
    events = {}
    for record in list(relay.connections):
        header, sep, _ = bytes(record["up"]).partition(b"\r\n\r\n")
        if not sep:
            continue
        line, *lines = header.decode("ascii").split("\r\n")
        method, target, _ = line.split()
        fields = dict((k.lower(), v.strip()) for k, v in (line.split(":", 1) for line in lines))
        path = urlsplit(target)
        query = parse_qs(path.query)
        mode = fields["x-sudoku-tunnel"]
        if method == "POST" and query.get("seq") != ["1"]:
            continue
        host = fields["host"].replace(f":{port}", ":PORT")
        events[f"{method} {path.path} {mode}"] = {
            "host": host, "version": fields.get("x-sudoku-version"),
            "type": fields.get("content-type"), "query": sorted(query),
        }
    return events


def pairs(client, server, side, running_service, socks_address):
    results = {}
    with stream_origin() as ready, stream_origin() as origin, udp_socket(timeout=4) as echo:
        for label, mode, accept, opts, server_opts in (
            ("raw", "stream", "stream", {}, {}),
            ("lines", "poll", "poll", {}, {}),
            ("host", "auto", "auto", {"http-mask-host": "www.test", "path-root": "cdn"}, {"path-root": "cdn"}),
            ("fallback", "auto", "poll", {}, {}),
            ("mux", "poll", "auto", {"multiplex": "on", "aead-method": "aes-128-gcm"},
             {"aead-method": "aes-128-gcm"}),
            ("reuse", "stream", "auto", {"multiplex": "auto"}, {}),
            ("keys", "poll", "poll", {"key": SPLIT_KEY, "httpmask": {"mode": "poll", "path-root": "edge"}},
             {"key": PUBLIC_KEY, "httpmask": {"mode": "poll", "path-root": "edge"}}),
        ):
            upstream, mixed, proxy = available_ports(3)
            prefix = f"sudoku-http-{side}-{label}-"
            with tap(upstream) as relay:
                port = relay.server_address[1]
                server_config = {
                    "mixed-port": mixed, "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                    "listeners": [listener("Ingress", upstream, **({"http-mask-mode": accept} | server_opts))],
                }
                config = {
                    "mixed-port": proxy,
                    "proxies": [node("Relay", port, **({"http-mask-mode": mode} | opts))],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                with (
                    running_service(server, json.dumps(server_config), mixed),
                    running_service(client, json.dumps(config), proxy),
                    udp_socket(timeout=4) as sender,
                ):
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    results[prefix + "tcp"] = stream_probe(proxy, TARGET, origin, STREAM_PAYLOAD)
                    results[prefix + "wire"] = trace(relay, port)
                    results[prefix + "second"] = stream_probe(proxy, LOOPBACK, origin, b"second")
                    addr = socks_address(*echo.getsockname())
                    peer = round_trip(sender, proxy, echo, addr, addr)
                    results[prefix + "udp"] = round_trip(sender, proxy, echo, addr, addr, b"") == peer
    return results


def exercise_sudoku_http_in(binary, reference, running_service, socks_address):
    return pairs(reference, binary, "in", running_service, socks_address)


def exercise_sudoku_http_out(binary, reference, running_service, socks_address):
    return pairs(binary, reference, "out", running_service, socks_address)


def exercise_sudoku_http_chain(binary, reference, running_service):
    results = {}
    with (
        stream_origin() as ready, stream_origin() as origin,
        stream_origin(handler=Greeting) as greeting, stream_origin(handler=HalfCloseOrigin) as half,
    ):
        for side, client, server in (("out", binary, reference), ("in", reference, binary)):
            for mode, hop in (("stream", "socks5"), ("poll", "http")):
                upstream, mixed, proxy, first, api = available_ports(5)
                prefix = f"sudoku-http-chain-{side}-{mode}-"
                server_config = {
                    "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
                    "listeners": [listener("Ingress", upstream, **{"http-mask-mode": mode})],
                }
                config = {
                    "mixed-port": proxy,
                    "proxies": [
                        node("Relay", upstream, **{"http-mask-mode": mode, "dialer-proxy": "First"}),
                        {"name": "First", "type": hop, "server": LOOPBACK, "port": first},
                    ],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                first_config = {
                    "mixed-port": first, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                    "rules": ["MATCH,DIRECT"],
                }
                with (
                    running_service(reference, json.dumps(first_config), first),
                    running_service(server, json.dumps(server_config), mixed),
                    running_service(client, json.dumps(config), proxy),
                ):
                    wait_for_controller(api)
                    for listen in (first, mixed, proxy):
                        wait_for_stream(listen, ready)
                    with mux_stream(proxy, LOOPBACK, origin) as (a, ar), mux_stream(proxy, LOOPBACK, origin) as (b, br):
                        wait_snapshot(api, lambda state: any(
                            item["metadata"]["destinationPort"] == str(upstream) for item in state["connections"] or []
                        ))
                        a.sendall(STREAM_PAYLOAD)
                        b.sendall(b"second")
                        results[prefix + "parallel"] = [
                            br.read(6) == b"second", ar.read(len(STREAM_PAYLOAD)) == STREAM_PAYLOAD,
                        ]
                    results[prefix + "greeting"] = stream_probe(
                        proxy, LOOPBACK, greeting, b"after greeting", greeting=Greeting.greeting,
                    )
                    results[prefix + "half"] = stream_probe(proxy, LOOPBACK, half, b"shutdown", half_close=True)
    return results


def exercise_sudoku_http_tls(binary, reference, running_service):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        listen, mixed, proxy = available_ports(3)
        server = {
            "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
            "listeners": [listener("Ingress", listen, **{"http-mask-mode": "auto"})],
        }
        with running_service(reference, json.dumps(server), mixed), tls_tap(listen) as (relay, names, environment):
            wait_for_stream(mixed, ready)
            port = relay.server_address[1]
            for label, options in (
                ("stream", {"http-mask-mode": "stream", "http-mask-host": "edge.test", "http-mask-tls": True}),
                ("poll", {"httpmask": {"mode": "poll", "host": f"edge.test:{port}", "tls": True}}),
            ):
                config = {
                    "mixed-port": proxy, "proxies": [node("Relay", port, **options)],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                start = len(names)
                with running_service(binary, json.dumps(config), proxy, environment=environment):
                    wait_for_stream(proxy, ready)
                    prefix = "sudoku-https-" + label + "-"
                    results[prefix + "relay"] = stream_probe(proxy, LOOPBACK, origin, b"secure")
                    results[prefix + "sni"] = sorted(set(names[start:]))
    return results


def exercise_sudoku_http_retry(binary, reference, running_service):
    class Interrupt(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            server = self.server
            path = urlsplit(self.path)
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.close_connection = True
            if path.path == "/stream":
                server.pulls += 1
                if server.pulls == 1:
                    self.send_error(503)
                    return
            first = parse_qs(path.query).get("seq") == ["1"]
            if first:
                server.batches.append(body)
            try:
                with socket.create_connection((LOOPBACK, server.upstream), 5) as peer:
                    # Serialize HTTP fields explicitly. email.message.as_bytes()
                    # can fold long user-agent values across multiple lines.
                    fields = b"".join(
                        f"{key}: {value}\r\n".encode("latin-1") for key, value in self.headers.raw_items()
                    )
                    peer.sendall(self.raw_requestline + fields + b"\r\n" + body)
                    while data := peer.recv(65536):
                        if first and len(server.batches) == 1:
                            # Server has committed the upload. Lose just the response.
                            server.committed = data.startswith(b"HTTP/1.1 200 ")
                            return
                        self.wfile.write(data)
                        if first:
                            server.retried.set()
            except OSError:
                pass

        do_GET = do_POST = forward

    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        for side, client, server in (("out", binary, reference), ("in", reference, binary)):
            for mode in ("stream", "poll"):
                prefix = f"sudoku-http-retry-{side}-{mode}-"
                listen, mixed, proxy = available_ports(3)
                config = {
                    "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
                    "listeners": [listener("Ingress", listen, **{"http-mask-mode": mode})],
                }
                with running_service(server, json.dumps(config), mixed), ThreadingHTTPServer((LOOPBACK, 0), Interrupt) as relay:
                    wait_for_stream(mixed, ready)
                    relay.retried = Event()
                    relay.upstream, relay.pulls, relay.batches, relay.committed = listen, 0, [], False
                    worker = Thread(target=relay.serve_forever, args=(0.02,), daemon=True)
                    worker.start()
                    node_config = {
                        "mixed-port": proxy,
                        "proxies": [node("Relay", relay.server_port, **{"http-mask-mode": mode})],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    try:
                        with running_service(client, json.dumps(node_config), proxy):
                            wait_for_stream(proxy, ready)
                            with mux_stream(proxy, LOOPBACK, origin) as (peer, reader):
                                # The echoed first bytes can beat the retransmission.
                                assert relay.retried.wait(4)
                                peer.sendall(STREAM_PAYLOAD)
                                results[prefix + "echo"] = reader.read(len(STREAM_PAYLOAD)) == STREAM_PAYLOAD
                            results[prefix + "resumed"] = relay.pulls >= 2
                            results[prefix + "repeated"] = (
                                relay.committed and len(relay.batches) == 2 and relay.batches[0] == relay.batches[1]
                            )
                    finally:
                        relay.shutdown()
                        worker.join()
    return results


def exercise_sudoku_http_fallback(binary, running_service):
    results = {}
    with stream_origin() as fallback, stream_origin() as ready:
        listen, mixed = available_ports(2)
        config = {
            "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
            "listeners": [listener("Inbound", listen, fallback=f"{LOOPBACK}:{fallback}", httpmask={"mode": "auto"})],
        }
        with running_service(binary, json.dumps(config), mixed):
            wait_for_stream(mixed, ready)
            for mode in ("stream", "poll"):
                for label, line in (
                    ("invalid", "GET /session?ed=YQ"),
                    ("unknown", "GET /stream?token=absent"),
                    ("upload", "POST /api/v1/upload?token=absent&seq=1"),
                    ("wrong-root", "GET /edge/session"),
                ):
                    header = (
                        f"{line} HTTP/1.1\r\nHost: edge.test\r\nX-Sudoku-Tunnel: {mode}\r\nContent-Length: 5\r\n\r\n"
                    ).encode()
                    results[f"sudoku-http-fallback-{mode}-{label}"] = fallback_echo(listen, header + b"hello")
    return results


def exercise_sudoku_http_headers(binary, running_service):
    results = {}
    port, mixed = available_ports(2)
    config = {
        "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
        "listeners": [listener("Ingress", port, httpmask={"mode": "auto"})],
    }
    with stream_origin() as ready, running_service(binary, json.dumps(config), mixed):
        wait_for_stream(mixed, ready)
        for mode in ("stream", "poll"):
            for label, line in (
                ("folded", "User-Agent: loopback\r\n second line"),
                ("folded-version", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64;\r\n rv:121.0) Gecko/20100101 Firefox/121.0"),
                ("ignored", "line without a colon"),
                ("normal", "User-Agent: loopback"),
            ):
                request = (
                    f"GET /stream?token=absent HTTP/1.1\r\nHost: edge.test\r\n{line}\r\n"
                    f"X-Sudoku-Tunnel: {mode}\r\n\r\n"
                ).encode()
                with socket.create_connection((LOOPBACK, port), timeout=4) as peer:
                    peer.sendall(request)
                    with http.client.HTTPResponse(peer) as reply:
                        reply.begin()
                        results[f"sudoku-http-header-{mode}-{label}"] = [reply.status, reply.read().decode()]
    return results
