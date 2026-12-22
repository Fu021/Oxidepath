from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import queue
import select
import socket
import socketserver
import ssl
import tempfile
from threading import Event, Thread

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from inbound_cases import basic, credentials, wait_for_tunnel
from reload_cases import available_ports, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate


class ForwardOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(TIMEOUT)
        super().setup()
        self.server.connections += 1
        self.connection_number = self.server.connections

    def log_message(self, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = bytearray()
        while size := int(self.rfile.readline().split(b";")[0], 16):
            body.extend(self.rfile.read(size))
            assert self.rfile.read(2) == b"\r\n"
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        return bytes(body)

    def forward(self):
        payload = self.read_body()
        if self.path == "/observe":
            self.server.received.set()
            self.server.release.wait(TIMEOUT)
        response = json.dumps({
            "method": self.command,
            "target": self.path,
            "host": self.headers["Host"].replace(f":{self.server.server_port}", ":PORT"),
            "body": payload.hex(),
            "authentication-stripped": "Proxy-Authorization" not in self.headers,
            "hop-stripped": "X-Remove" not in self.headers and "Proxy-Connection" not in self.headers,
            "end-to-end": self.headers.get("X-End-To-End"),
            "connection": self.connection_number,
        }).encode()
        if self.path == "/switch":
            self.send_response_only(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "test-echo")
            self.end_headers()
            self.wfile.write(b"initial\x00")
            self.wfile.write(b"reply\x00" + self.rfile.read(4))
            self.close_connection = True
            return
        try:
            self.send_response(302 if self.path == "/redirect" else 200)
            self.write_response(response)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def write_response(self, response):
        if self.path == "/redirect":
            self.send_header("Location", "/get")
        if self.path == "/close":
            self.send_header("Connection", "close")
            self.close_connection = True
        else:
            self.send_header("Connection", "X-Response-Hop")
            self.send_header("X-Response-Hop", "remove")
        if self.path == "/stream":
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        if self.command == "HEAD":
            return
        if self.path == "/stream":
            for piece in (response[:15], response[15:]):
                self.wfile.write(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(response)

    do_GET = do_HEAD = do_POST = forward


@contextmanager
def forward_origin(context=None):
    with ThreadingHTTPServer((LOOPBACK, 0), ForwardOrigin) as origin:
        origin.connections = 0
        origin.received = Event()
        origin.release = Event()
        if context:
            origin.socket = context.wrap_socket(origin.socket, server_side=True)
        worker = Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        worker.start()
        try:
            yield origin
        finally:
            origin.shutdown()
            worker.join()


def forward(client, method, target, *, headers=None, body=None, chunked=False):
    client.request(method, target, body=body, headers=headers or {}, encode_chunked=chunked)
    reply = client.getresponse()
    payload = reply.read()
    result = {"status": reply.status, "body": json.loads(payload) if payload else None}
    for name in ("Proxy-Authenticate", "Location", "Connection", "X-Response-Hop"):
        if (value := reply.getheader(name)) is not None:
            result[name.lower()] = value
    return result


def upgrade(port, url, authorization):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall((
            f"GET {url}/switch HTTP/1.1\r\n"
            "Connection: Upgrade\r\nUpgrade: test-echo\r\n"
            f"Proxy-Authorization: {authorization}\r\n\r\n"
        ).encode())
        status = int(stream.readline().split()[1])
        headers = {}
        while (line := stream.readline()) not in (b"\r\n", b""):
            name, value = line.decode().strip().split(":", 1)
            headers[name.lower()] = value.strip()
        if status != 101:
            return {"status": status}
        initial = stream.read(len(b"initial\x00"))
        client.sendall(b"test")
        return {
            "status": status, "protocol": headers["upgrade"],
            "initial": initial.hex(), "echo": stream.read(len(b"reply\x00test")).hex(),
        }


def exercise_http_inbound(binary, running_service):
    mixed, port, controller = available_ports(3)
    config = (
        f"mixed-port: {mixed}\nport: {port}\nlog-level: silent\n"
        f"external-controller: '{LOOPBACK}:{controller}'\nsecret: '{SECRET}'\n"
        "hosts: {forward.test: 127.0.0.1}\n"
        "rules: ['DOMAIN,reject.test,REJECT', 'MATCH,DIRECT']\n"
        + credentials("forward:pass")
    )
    authorization = basic("forward:pass")
    keep = {"Proxy-Connection": "keep-alive"}
    authenticated = keep | {"Proxy-Authorization": authorization}
    with forward_origin() as origin, running_service(binary, config, mixed):
        url = f"http://forward.test:{origin.server_port}"
        wait_for_controller(controller)
        wait_for_tunnel(LOOPBACK, mixed, authorization)
        client = HTTPConnection(LOOPBACK, mixed, timeout=TIMEOUT)
        try:
            results = {"http-inbound-missing-auth": forward(client, "GET", url + "/get", headers=keep)}
            results["http-inbound-wrong-auth"] = forward(
                client, "GET", url + "/get", headers=keep | {"Proxy-Authorization": basic("wrong")},
            )
            results["http-inbound-get"] = forward(
                client, "GET", url + "/get?query=1",
                headers=authenticated | {
                    "Connection": "X-Remove", "X-Remove": "hop", "X-End-To-End": "preserve",
                },
            )
            results["http-inbound-post"] = forward(
                client, "POST", url + "/post", headers=authenticated, body=b"\x00payload\xff",
            )
            results["http-inbound-stream"] = forward(
                client, "POST", url + "/stream", headers=authenticated,
                body=iter((b"first", b"\x00second")), chunked=True,
            )
            results["http-inbound-head"] = forward(client, "HEAD", url + "/get", headers=authenticated)
            results["http-inbound-redirect"] = forward(
                client, "GET", url + "/redirect", headers=authenticated,
            )
            results["http-inbound-upstream-close"] = forward(
                client, "GET", url + "/close", headers=authenticated,
            )
            results["http-inbound-upstream-reconnect"] = forward(
                client, "GET", url + "/reconnected", headers=authenticated,
            )
            results["http-inbound-relative-target"] = forward(client, "GET", "/get", headers=authenticated)
            results["http-inbound-rejected"] = forward(
                client, "GET", f"http://reject.test:{origin.server_port}/get", headers=authenticated,
            )
            results["http-inbound-host-header-rejected"] = forward(
                client, "GET", url + "/get",
                headers=authenticated | {"Host": f"reject.test:{origin.server_port}"},
            )
            results["http-inbound-host-header-routed"] = forward(
                client, "GET", f"http://reject.test:{origin.server_port}/host",
                headers=authenticated | {"Host": f"forward.test:{origin.server_port}"},
            )
            results["http-inbound-trusted-no-credential"] = forward(
                client, "GET", url + "/trusted", headers=keep,
            )
            results["http-inbound-trusted-wrong-credential"] = forward(
                client, "GET", url + "/trusted",
                headers=keep | {"Proxy-Authorization": basic("wrong")},
            )
            client.request("CONNECT", f"127.0.0.1:{origin.server_port}", headers=authenticated)
            results["http-inbound-connect-after-requests"] = client.getresponse().status
        finally:
            client.close()
        dedicated = HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
        try:
            results["http-inbound-dedicated"] = forward(
                dedicated, "GET", url + "/dedicated", headers={"Proxy-Authorization": authorization},
            )
            results["http-inbound-dedicated"]["body"].pop("connection")
        finally:
            dedicated.close()
        results["http-inbound-upgrade"] = upgrade(mixed, url, authorization)
        observation = {}
        client = HTTPConnection(LOOPBACK, mixed, timeout=TIMEOUT)
        client.connect()

        def observe():
            try:
                observation["response"] = forward(
                    client, "GET", url + "/observe", headers=authenticated,
                )["status"]
            except (ConnectionError, TimeoutError):
                observation["response"] = None

        worker = Thread(target=observe, daemon=True)
        worker.start()
        assert origin.received.wait(TIMEOUT)
        source_port = client.sock.getsockname()[1]
        state = wait_snapshot(controller, lambda state: any(
            entry["metadata"]["sourcePort"] == str(source_port)
            for entry in state["connections"] or []
        ))
        entry = next(
            entry for entry in state["connections"]
            if entry["metadata"]["sourcePort"] == str(source_port)
        )
        metadata = entry["metadata"]
        results["http-inbound-connection"] = {
            "type": metadata["type"], "inbound-name": metadata["inboundName"],
            "user": metadata["inboundUser"], "host": metadata["host"], "chains": entry["chains"],
        }
        results["http-inbound-close"] = request(controller, f"/connections/{entry['id']}", "DELETE")
        origin.release.set()
        worker.join(TIMEOUT)
        assert not worker.is_alive()
        results["http-inbound-close"]["response"] = observation["response"]
        client.close()
        wait_snapshot(controller, lambda state: not state["connections"])
        results["http-inbound-idle-closed"] = True
    return results


class ForwardSocksRelay(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        greeting = self.rfile.read(2)
        methods = self.rfile.read(greeting[1])
        self.wfile.write(b"\x05\x00")
        header = self.rfile.read(4)
        assert header[:3] == b"\x05\x01\x00"
        if header[3] == 1:
            host = socket.inet_ntoa(self.rfile.read(4))
        elif header[3] == 3:
            host = self.rfile.read(self.rfile.read(1)[0]).decode()
        else:
            raise AssertionError(header)
        port = int.from_bytes(self.rfile.read(2), "big")
        self.server.requests.put((methods.hex(), host, port))
        with socket.create_connection((host, port), TIMEOUT) as target:
            self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01")
            relay(self.connection, target)


class ForwardHttpRelay(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        method, authority, version = self.rfile.readline().decode().split()
        headers = {}
        while (line := self.rfile.readline()) not in (b"\r\n", b""):
            name, value = line.decode().split(":", 1)
            headers[name.lower()] = value.strip()
        host, port = authority.rsplit(":", 1)
        self.server.requests.put((method, host, int(port), headers.get("proxy-authorization")))
        with socket.create_connection((host, int(port)), TIMEOUT) as target:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            relay(self.connection, target)


def exercise_http_auth_log(binary, running_service):
    """认证失败记 info 级 `Auth failed from 来源`，成功记 debug 级 `Auth success from 来源 -> 用户`。"""
    import re

    mixed, = available_ports(1)
    config = (
        f"mixed-port: {mixed}\nlog-level: debug\nhosts: {{forward.test: 127.0.0.1}}\n"
        "rules: ['MATCH,DIRECT']\n" + credentials("forward:pass")
    )
    with forward_origin() as origin, running_service(binary, config, mixed) as directory:
        url = f"http://forward.test:{origin.server_port}"
        wait_for_tunnel(LOOPBACK, mixed, basic("forward:pass"))
        statuses = []
        for authorization in (basic("wrong:pass"), basic("forward:pass"), "Basic !!"):
            client = HTTPConnection(LOOPBACK, mixed, timeout=TIMEOUT)
            try:
                statuses.append(forward(
                    client, "GET", url + "/get", headers={"Proxy-Authorization": authorization},
                )["status"])
            finally:
                client.close()
        lines = []
        for raw in (Path(directory) / "proxy.log").read_text(encoding="utf-8").splitlines():
            match = re.search(r'level=(\w+) msg="?(Auth [^"]*)', raw)
            if match:
                lines.append(f"{match[1]} {re.sub(r'127.0.0.1:[0-9]+', '<client>', match[2])}")
    return {"http-inbound-auth-log": {"statuses": statuses, "lines": sorted(set(lines))}}


def relay(client, origin):
    sockets = (client, origin)
    while ready := select.select(sockets, [], [], TIMEOUT)[0]:
        for source in ready:
            try:
                data = source.recv(65536)
                if not data:
                    return
                (origin if source is client else client).sendall(data)
            except (BrokenPipeError, ConnectionResetError):
                return


@contextmanager
def forward_relay(handler):
    with socketserver.ThreadingTCPServer((LOOPBACK, 0), handler) as server:
        server.requests = queue.Queue()
        server.daemon_threads = True
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


class FinalPayloadOrigin(socketserver.StreamRequestHandler):
    """先确认双向连通，再等到 EOF 才回写末段数据。配合 forward_relay 使用。"""

    timeout = TIMEOUT

    def handle(self):
        if self.rfile.read(4) != b"ping":
            return
        self.wfile.write(b"pong")
        final = self.rfile.read()
        release = getattr(self.server, "release", None)
        if release is None:
            self.wfile.write(b"done")
            self.server.requests.put(final)
        else:
            self.server.requests.put(final)
            release.wait(TIMEOUT)


@contextmanager
def application_stream(proxy, origin, initial=b""):
    target = f"{LOOPBACK}:{origin.server_address[1]}"
    with socket.create_connection((LOOPBACK, proxy), 3) as client, client.makefile("rb") as stream:
        request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
        client.sendall(request + initial)
        if stream.readline().split()[1:2] != [b"200"]:
            raise AssertionError("CONNECT failed")
        while stream.readline() not in (b"", b"\r\n"):
            pass
        yield client, stream


def half_close(proxy, *, setup_attempts=1):
    payload = b"last" * 32
    for attempt in range(setup_attempts):
        with forward_relay(FinalPayloadOrigin) as origin, application_stream(proxy, origin, b"ping") as (client, stream):
            greeting = stream.read(4)
            if not greeting and attempt + 1 < setup_attempts:
                continue
            if greeting != b"pong":
                raise AssertionError("half-close probe did not reach the origin")
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            response = stream.read()
            final = origin.requests.get(timeout=TIMEOUT)
            return {"delivered": final == payload, "after-eof": response.hex()}


def exercise_http_inbound_outbound(binary, running_service):
    with forward_origin() as origin, forward_relay(ForwardSocksRelay) as socks, forward_relay(ForwardHttpRelay) as http:
        mixed, = available_ports(1)
        proxies = [
            {"name": "Socks", "type": "socks5", "server": LOOPBACK, "port": socks.server_address[1]},
            {"name": "Http", "type": "http", "server": LOOPBACK, "port": http.server_address[1]},
        ]
        config = (
            f"mixed-port: {mixed}\nlog-level: silent\nproxies: {json.dumps(proxies)}\n"
            "hosts: {socks.test: 127.0.0.1, http.test: 127.0.0.1}\n"
            "rules: ['DOMAIN,socks.test,Socks', 'DOMAIN,http.test,Http', 'MATCH,DIRECT']\n"
        )
        results = {}
        with running_service(binary, config, mixed):
            wait_for_tunnel(LOOPBACK, mixed)
            for name, upstream in (("socks", socks), ("http", http)):
                client = HTTPConnection(LOOPBACK, mixed, timeout=TIMEOUT)
                try:
                    result = forward(client, "GET", f"http://{name}.test:{origin.server_port}/through")
                    result["body"].pop("connection")
                    results[f"http-inbound-via-{name}"] = result
                    observed = upstream.requests.get(timeout=TIMEOUT)
                    results[f"http-inbound-via-{name}-target"] = (
                        list(observed[:2]) + [observed[2] == origin.server_port]
                        if name == "socks"
                        else list(observed[:2]) + [observed[2] == origin.server_port, observed[3]]
                    )
                finally:
                    client.close()
        return results


def exercise_http_inbound_tls(binary, running_service):
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "forward-origin",
            "subjectAltName=DNS:forward.test\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        mixed, = available_ports(1)
        config = (
            f"mixed-port: {mixed}\nlog-level: silent\n"
            "hosts: {forward.test: 127.0.0.1, invalid.test: 127.0.0.1}\n"
            "rules: ['MATCH,DIRECT']\n"
        )
        with forward_origin(context) as origin:
            url = f":{origin.server_port}/secure"
            results = {}
            for name, environment, host in (
                ("trusted", {"SSL_CERT_FILE": str(authority[0])}, "forward.test"),
                ("wrong-name", {"SSL_CERT_FILE": str(authority[0])}, "invalid.test"),
                ("untrusted", {"SSL_CERT_FILE": str(certificate)}, "invalid.test"),
            ):
                with running_service(binary, config, mixed, environment=environment):
                    wait_for_tunnel(LOOPBACK, mixed)
                    client = HTTPConnection(LOOPBACK, mixed, timeout=TIMEOUT)
                    try:
                        outcome = forward(client, "GET", f"https://{host}" + url)
                        if outcome["body"]:
                            outcome["body"].pop("connection")
                        results[f"http-inbound-https-{name}"] = outcome
                    finally:
                        client.close()
            return results
