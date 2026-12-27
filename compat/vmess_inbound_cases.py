from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import socket
import socketserver
import tempfile
from threading import Lock, Thread

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import rejected
from udp_cases import START_TIMEOUT, round_trip, udp_socket
from vless_websocket_inbound_cases import http_status
from vmess_cases import UUID


LEGACY = "6b0f3c38-8a3c-4d5c-9f0e-3a8c0f1e2d4b"
DENIED = "1d1f5f6e-7a9b-4c3d-8e2f-0a1b2c3d4e5f"
MAPPED = "oxidepath-vmess-inbound"
SNI = "vmess-inbound.test"
SERVICE = "VmessService"
UDP_TIMEOUT = 1

# (label, listener, client options, UDP)
NODES = (
    ("aes", "plain", {"cipher": "aes-128-gcm"}, True),
    ("auto", "plain", {"cipher": "auto"}, False),
    ("chacha", "plain", {"cipher": "chacha20-poly1305"}, True),
    ("none", "plain", {"cipher": "none"}, True),
    ("zero", "plain", {"cipher": "zero"}, True),
    ("cfb", "plain", {"cipher": "aes-128-cfb"}, True),
    ("auth-length", "plain", {
        "cipher": "aes-128-gcm", "authenticated-length": True, "global-padding": True,
    }, True),
    ("chacha-padding", "plain", {"cipher": "chacha20-poly1305", "global-padding": True}, True),
    ("chacha-auth-length", "plain", {
        "cipher": "chacha20-poly1305", "authenticated-length": True,
    }, False),
    ("none-auth-length", "plain", {"cipher": "none", "authenticated-length": True}, True),
    ("legacy", "plain", {"uuid": LEGACY, "alterId": 4, "cipher": "aes-128-gcm"}, True),
    ("legacy-cfb", "plain", {"uuid": LEGACY, "alterId": 4, "cipher": "aes-128-cfb"}, True),
    ("legacy-none", "plain", {"uuid": LEGACY, "alterId": 4, "cipher": "none"}, True),
    ("legacy-padding", "plain", {
        "uuid": LEGACY, "alterId": 4, "cipher": "chacha20-poly1305", "global-padding": True,
    }, False),
    ("legacy-user-aead", "plain", {"uuid": LEGACY, "cipher": "aes-128-gcm"}, False),
    ("mapped", "plain", {"uuid": MAPPED, "cipher": "aes-128-gcm"}, False),
    ("packetaddr", "plain", {"cipher": "aes-128-gcm", "packet-encoding": "packetaddr"}, True),
    ("xudp", "plain", {"cipher": "aes-128-gcm", "packet-encoding": "xudp"}, True),
    ("legacy-xudp", "plain", {
        "uuid": LEGACY, "alterId": 4, "cipher": "aes-128-cfb", "packet-encoding": "xudp",
    }, True),
    ("tls", "tls", {"cipher": "none", "tls": True, "servername": SNI}, True),
    ("wstls", "wstls", {
        "cipher": "auto", "tls": True, "servername": SNI, "network": "ws",
        "ws-opts": {"path": "/vmess", "headers": {"Host": SNI}},
    }, True),
    ("wstls-xudp", "wstls", {
        "cipher": "auto", "tls": True, "servername": SNI, "network": "ws",
        "packet-encoding": "xudp", "ws-opts": {"path": "/vmess?ed=2048"},
    }, True),
    ("ws", "mux", {"cipher": "aes-128-gcm", "network": "ws", "ws-opts": {"path": "/vmess"}}, True),
    ("ws-early", "mux", {
        "cipher": "chacha20-poly1305", "network": "ws", "ws-opts": {"path": "/vmess?ed=2048"},
    }, True),
    ("upgrade", "mux", {
        "cipher": "aes-128-gcm", "network": "ws",
        "ws-opts": {"path": "/vmess", "v2ray-http-upgrade": True},
    }, True),
    ("upgrade-fast-open", "mux", {
        "cipher": "aes-128-gcm", "network": "ws", "ws-opts": {
            "path": "/vmess", "v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True,
        },
    }, False),
    ("grpc", "mux", {
        "cipher": "aes-128-gcm", "network": "grpc", "grpc-opts": {"grpc-service-name": SERVICE},
    }, True),
    ("grpc-tls", "grpctls", {
        "cipher": "aes-128-gcm", "tls": True, "servername": SNI, "network": "grpc",
        "grpc-opts": {"grpc-service-name": SERVICE},
    }, True),
)

# (label, listener, client options) that the server must refuse.
REJECTED = (
    ("wrong-uuid", "plain", {"uuid": "00000000-0000-4000-8000-000000000000"}),
    ("aead-user-legacy", "plain", {"alterId": 4}),
    ("legacy-wrong-uuid", "plain", {"uuid": "00000000-0000-4000-8000-000000000000", "alterId": 4}),
    ("denied-user", "plain", {"uuid": DENIED}),
    ("tls-plaintext", "tls", {}),
    ("ws-wrong-path", "mux", {"network": "ws", "ws-opts": {"path": "/wrong"}}),
    ("grpc-wrong-service", "mux", {"network": "grpc", "grpc-opts": {"grpc-service-name": "Wrong"}}),
)


class Recorder(socketserver.BaseRequestHandler):
    """Relays a TCP connection and records what the client sent."""

    def handle(self):
        captured = bytearray()
        self.server.records.append(captured)
        with socket.create_connection(self.server.target, TIMEOUT) as upstream:
            def backward():
                try:
                    while data := upstream.recv(65536):
                        self.request.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        self.request.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            worker = Thread(target=backward, daemon=True)
            worker.start()
            try:
                while data := self.request.recv(65536):
                    with self.server.lock:
                        captured.extend(data)
                    upstream.sendall(data)
                upstream.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            worker.join(TIMEOUT)


@contextmanager
def recorder(target):
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    with Server((LOOPBACK, 0), Recorder) as server:
        server.target = target
        server.records = []
        server.lock = Lock()
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def replay(port, captured):
    """Sends recorded client bytes on a new connection and reports any reply."""
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        client.settimeout(1)
        try:
            client.sendall(captured)
            reply = client.recv(65536)
        except (OSError, TimeoutError):
            reply = b""
    return bool(reply)


def udp_check(sender, proxy, receiver, address, payload):
    try:
        return round_trip(sender, proxy, receiver, address, address, payload)
    except (TimeoutError, AssertionError):
        return None


def wait_for_udp_check(sender, proxy, receiver, address, payload=b"vmess-udp", attempts=None):
    for _ in range(attempts or int(START_TIMEOUT / UDP_TIMEOUT)):
        peer = udp_check(sender, proxy, receiver, address, payload)
        if peer is not None:
            return peer
    return None


def held_metadata(proxy, controller, host, port):
    target = f"{host}:{port}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as hold, hold.makefile("rb") as stream:
        hold.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        if stream.readline().split()[1:2] != [b"200"]:
            return None
        while stream.readline() not in (b"", b"\r\n"):
            pass
        hold.sendall(b"ping")
        if stream.read(4) != b"ping":
            return None
        connections = request(controller, "/connections")["body"]["connections"] or []
        return next((
            {field: entry["metadata"][field]
             for field in ("type", "network", "inboundName", "inboundUser")}
            for entry in connections if entry["metadata"].get("host") == host
        ), None)


def exercise_vmess_inbound(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {"name": "v", "type": "vmess", "listen": LOOPBACK, "port": 18000}
    user = [{"uuid": UUID}]
    for label, options in (
        ("missing-users", {}),
        ("empty-users", {"users": []}),
        ("users-map", {"users": {"a": UUID}}),
        ("missing-uuid", {"users": [{"username": "a"}]}),
        ("password-user", {"users": [{"username": "a", "password": "secret"}]}),
        ("name-uuid", {"users": [{"username": "a", "uuid": MAPPED}]}),
        ("negative-alter-id", {"users": [{"uuid": UUID, "alterId": -1}]}),
        ("udp", {"users": user, "udp": True}),
        ("allow-insecure", {"users": user, "allow-insecure": True}),
        ("ws-and-grpc", {"users": user, "ws-path": "/vmess", "grpc-service-name": SERVICE}),
    ):
        results[f"vmess-inbound-config-{label}"] = check_config(
            binary, json.dumps({"listeners": [base | options]}),
        )

    with ExitStack() as stack:
        temporary = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        authority = certificate_authority(temporary)
        certificate, key = issue_certificate(
            temporary, authority, "vmess-inbound",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        tls_files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        tls_options = {"certificate": "server.pem", "private-key": "server-key.pem"}
        origin = stack.enter_context(stream_origin())
        origin6 = stack.enter_context(stream_origin("::1"))
        ready = stack.enter_context(stream_origin())
        ports = available_ports(7, udp=True)
        listener_ports = dict(zip(("plain", "tls", "wstls", "mux", "grpctls"), ports))
        controller, proxy = ports[5:]
        users = [
            {"username": "primary", "uuid": UUID},
            {"username": "legacy", "uuid": LEGACY, "alterId": 4},
            {"username": "mapped", "uuid": MAPPED},
            {"username": "denied", "uuid": DENIED},
        ]
        listeners = {
            "plain": {},
            "tls": tls_options,
            "wstls": tls_options | {"ws-path": "/vmess"},
            "mux": {"ws-path": "/vmess", "grpc-service-name": SERVICE},
            "grpctls": tls_options | {"grpc-service-name": SERVICE},
        }
        server = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "listeners": [
                {
                    "name": f"vm-{name}", "type": "vmess", "listen": LOOPBACK,
                    "port": listener_ports[name], "users": users,
                } | options
                for name, options in listeners.items()
            ],
            "hosts": {"+.invalid": LOOPBACK, "ipv6.invalid": "::1"},
            "rules": [
                "IN-USER,denied,REJECT",
                "DOMAIN,blocked.invalid,REJECT",
                "AND,((IN-TYPE,VMESS),(DOMAIN,in-type.invalid)),REJECT",
                "MATCH,DIRECT",
            ],
        }

        def node(label, listener, options):
            return {
                "name": label, "type": "vmess", "server": LOOPBACK,
                "port": listener_ports[listener], "uuid": UUID, "alterId": 0,
                "cipher": "aes-128-gcm", "udp": True,
            } | options

        nodes = [node(label, listener, options) for label, listener, options, _ in NODES]
        nodes += [node(label, listener, options) for label, listener, options in REJECTED]
        receivers = {}
        for label, _, options, udp in NODES:
            if udp:
                receivers[label] = stack.enter_context(udp_socket(timeout=UDP_TIMEOUT))
        extra = {
            label: stack.enter_context(udp_socket(timeout=UDP_TIMEOUT))
            for label in ("packetaddr", "xudp")
        }
        extra6 = {
            label: stack.enter_context(udp_socket("::1", timeout=UDP_TIMEOUT))
            for label in ("packetaddr", "xudp")
        }
        client = {
            "mixed-port": proxy,
            "proxies": nodes,
            "rules": [
                f"DST-PORT,{ready},DIRECT",
                *(f"DOMAIN-SUFFIX,{entry['name']}.invalid,{entry['name']}" for entry in nodes),
                *(f"DST-PORT,{socket_.getsockname()[1]},{label}"
                  for label, socket_ in receivers.items()),
                *(f"DST-PORT,{socket_.getsockname()[1]},{label}" for label, socket_ in extra.items()),
                *(f"DST-PORT,{socket_.getsockname()[1]},{label}" for label, socket_ in extra6.items()),
                "DOMAIN,ipv6.invalid,aes",
                "DOMAIN,blocked.invalid,aes",
                "DOMAIN,in-type.invalid,aes",
                "MATCH,aes",
            ],
        }
        environment = {"SSL_CERT_FILE": str(authority[0])}
        stack.enter_context(running_service(
            binary, json.dumps(server), listener_ports["plain"], files=tls_files,
        ))
        wait_for_controller(controller)
        stack.enter_context(running_service(
            reference, json.dumps(client), proxy, environment=environment,
        ))
        wait_for_stream(proxy, ready)
        wait_for_stream(proxy, origin)

        for label, *_ in NODES:
            results[f"vmess-inbound-{label}-tcp"] = stream_probe(
                proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
            )
        for label, *_ in REJECTED:
            results[f"vmess-inbound-{label}-rejected"] = rejected(
                proxy, f"{label}.invalid", origin,
            )
        results["vmess-inbound-ipv6-tcp"] = stream_probe(proxy, "ipv6.invalid", origin6, b"ipv6")
        results["vmess-inbound-rule-rejected"] = rejected(proxy, "blocked.invalid", origin)
        results["vmess-inbound-in-type-rejected"] = rejected(proxy, "in-type.invalid", origin)
        for label in ("aes", "none", "cfb", "legacy-cfb", "wstls", "grpc"):
            results[f"vmess-inbound-{label}-half-close"] = stream_probe(
                proxy, f"half.{label}.invalid", origin, b"half-close", half_close=True,
            )
        for label in ("aes", "legacy", "mapped", "grpc"):
            results[f"vmess-inbound-{label}-metadata"] = held_metadata(
                proxy, controller, f"meta.{label}.invalid", origin,
            )

        # 固定版按发送端地址复用 UDP 会话。保留每个用例的端口，避免后一个
        # 用例复用旧端口时，数据仍被送往先前的 VMess 节点和固定目标。
        for label, receiver in receivers.items():
            sender = stack.enter_context(udp_socket(timeout=UDP_TIMEOUT))
            address = socks_address(*receiver.getsockname())
            peer = wait_for_udp_check(sender, proxy, receiver, address)
            result = {"forwarded": peer is not None}
            if peer is not None:
                result["large"] = wait_for_udp_check(
                    sender, proxy, receiver, address, bytes(range(256)) * 5, 3,
                ) == peer
                if label in extra:
                    second = extra[label]
                    second_address = socks_address(*second.getsockname())
                    result["multitarget"] = wait_for_udp_check(
                        sender, proxy, second, second_address, b"second", 3,
                    ) == peer
                    ipv6 = extra6[label]
                    ipv6_address = socks_address(*ipv6.getsockname()[:2])
                    reply = wait_for_udp_check(
                        sender, proxy, ipv6, ipv6_address, b"ipv6", 3,
                    )
                    result["ipv6"] = reply is not None and reply[0] == "::1"
                result["empty"] = udp_check(sender, proxy, receiver, address, b"") == peer
                result["after-empty"] = (
                    wait_for_udp_check(sender, proxy, receiver, address) is not None
                )
            results[f"vmess-inbound-{label}-udp"] = result

        results["vmess-inbound-ws-wrong-path-status"] = http_status(listener_ports["mux"], "/wrong")
        results["vmess-inbound-ws-query-status"] = http_status(listener_ports["mux"], "/vmess?a=b")

        for label, options in (
            ("aead", {"cipher": "aes-128-gcm"}),
            ("legacy", {"uuid": LEGACY, "alterId": 4, "cipher": "aes-128-gcm"}),
        ):
            with recorder((LOOPBACK, listener_ports["plain"])) as relay:
                proxy_port, = available_ports(1, udp=True)
                replay_client = {
                    "mixed-port": proxy_port,
                    "proxies": [node("Relay", "plain", options) | {"port": relay.server_address[1]}],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with running_service(reference, json.dumps(replay_client), proxy_port):
                    wait_for_stream(proxy_port, ready)
                    forwarded = stream_probe(proxy_port, LOOPBACK, origin, b"replay-check")
                    with relay.lock:
                        captured = bytes(relay.records[-1]) if relay.records else b""
                results[f"vmess-inbound-{label}-replay"] = {
                    "forwarded": forwarded,
                    "replayed": bool(captured) and replay(listener_ports["plain"], captured),
                }
        results["vmess-inbound-garbage"] = replay(listener_ports["plain"], bytes(range(200)))
    return results
