import base64
import json
from pathlib import Path
import socket
import socketserver
import ssl
import tempfile

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trusttunnel_cases import PASSWORD, SERVER_NAME, USERNAME, node
from udp_cases import round_trip, udp_socket


TARGET = "inbound.trusttunnel.invalid"
BLOCKED = "blocked.trusttunnel.invalid"
GREETING = b"trusttunnel-greeting"


class GreetingOrigin(socketserver.BaseRequestHandler):
    """Greets first, then echoes until the client finishes sending."""

    def handle(self):
        self.request.sendall(GREETING)
        self.request.settimeout(TIMEOUT)
        try:
            while data := self.request.recv(4096):
                self.request.sendall(data)
        except OSError:
            pass


def listener(port, pair, **options):
    return {
        "name": "TrustTunnelIn", "type": "trusttunnel", "listen": LOOPBACK, "port": port,
        "users": [{"username": USERNAME, "password": PASSWORD}],
        "certificate": pair[0].read_text(), "private-key": pair[1].read_text(),
    } | options


def basic(username, password):
    return "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()


def tls_client(port, authority, alpn=None):
    context = ssl.create_default_context(cafile=str(authority))
    if alpn:
        context.set_alpn_protocols(alpn)
    connection = socket.create_connection((LOOPBACK, port), TIMEOUT)
    return context.wrap_socket(connection, server_hostname=SERVER_NAME)


def read_response(reader):
    """Reads one HTTP/1.1 response, keeping header names but not the volatile Date value."""
    status = reader.readline().decode().rstrip("\r\n")
    headers, length, chunked = [], 0, False
    while (line := reader.readline()) not in (b"\r\n", b""):
        name, _, value = line.decode().partition(":")
        value = value.strip()
        headers.append(name if name.lower() == "date" else f"{name}: {value}")
        length = int(value) if name.lower() == "content-length" else length
        chunked = chunked or (name.lower() == "transfer-encoding" and value == "chunked")
    body = b""
    if chunked:
        while size := int(reader.readline().strip(), 16):
            body += reader.read(size)
            reader.readline()
        reader.readline()
    else:
        body = reader.read(length)
    return {"status": status, "headers": headers, "body": body.decode(errors="replace")}


def http1_exchange(port, authority, *requests):
    with tls_client(port, authority) as connection, connection.makefile("rb") as reader:
        responses = []
        for text in requests:
            connection.sendall(text.encode())
            responses.append(read_response(reader))
        return responses


def raw_request(method, target, authorization=None, host=None):
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host or target}"]
    if authorization:
        lines.append(f"Proxy-Authorization: {authorization}")
    return "\r\n".join(lines) + "\r\n\r\n"


def observe_http1(port, other, authority, origin, greeting):
    good = basic(USERNAME, PASSWORD)
    target = f"{LOOPBACK}:{origin}"
    with tls_client(port, authority, ["h2", "http/1.1"]) as connection:
        alpn = connection.selected_alpn_protocol()
    exchanges = {
        "anonymous": [raw_request("CONNECT", target)],
        "wrong-password": [raw_request("CONNECT", target, basic(USERNAME, "wrong"))],
        "unknown-user": [raw_request("CONNECT", target, basic("nobody", PASSWORD))],
        "lowercase-scheme": [raw_request("CONNECT", f"{LOOPBACK}:{greeting}", good.replace("Basic", "basic"))],
        "get": [raw_request("GET", "/", good, target)],
        "anonymous-get": [raw_request("GET", "/", None, target)],
        "check": [raw_request("CONNECT", "_check", good)],
        "icmp": [raw_request("CONNECT", "_icmp", good)],
        "udp": [raw_request("CONNECT", "_udp2", good)],
        "greeting": [raw_request("CONNECT", f"{LOOPBACK}:{greeting}", good)],
        "keep-alive": [raw_request("CONNECT", "_check", good), raw_request("GET", "/", good, target)],
    }
    results = {"alpn": alpn}
    for label, requests in exchanges.items():
        results[label] = http1_exchange(port, authority, *requests)
    results["no-users"] = http1_exchange(other, authority, raw_request("CONNECT", "_check", good))
    return results


def tcp_closed(port):
    try:
        socket.create_connection((LOOPBACK, port), 1).close()
    except ConnectionRefusedError:
        return True
    return False


def observe_metadata(proxy, controller, origin):
    endpoint = f"{TARGET}:{origin}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as connection, connection.makefile("rb") as reader:
        connection.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode())
        assert reader.readline().split()[1:2] == [b"200"]
        while reader.readline() not in (b"\r\n", b""):
            pass
        connection.sendall(b"metadata")
        assert reader.read(8) == b"metadata"
        entries = request(controller, "/connections")["body"]["connections"] or []
        return [
            {key: entry["metadata"][key] for key in ("type", "network", "host", "inboundName", "inboundUser")}
            for entry in entries if entry["metadata"]["host"] == TARGET
        ]


def exercise_trusttunnel_inbound(binary, reference, running_service, check_config, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin("::1") as origin6,
        stream_origin(handler=GreetingOrigin) as greeting, stream_origin() as ready,
        udp_socket(timeout=3) as first, udp_socket("::1", timeout=3) as second,
        udp_socket(timeout=3) as sender, udp_socket(timeout=3) as other,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        pair = issue_certificate(
            directory, authority, "trusttunnel-inbound",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        for label, options in (
            ("default", {}), ("network-udp", {"network": ["udp"]}), ("network-mixed-case", {"network": ["TCP", "Udp"]}),
            ("no-users", {"users": []}), ("no-certificate", {"certificate": "", "private-key": ""}),
        ):
            config = {"listeners": [listener(443, pair, **options)]}
            results[f"trusttunnel-inbound-config-{label}"] = check_config(binary, json.dumps(config))
        for prefix, carrier, listen in (
            ("trusttunnel-inbound-", {}, {}),
            ("trusttunnel-inbound-quic-", {"quic": True}, {"network": ["tcp", "udp"]}),
            ("trusttunnel-inbound-quic-only-", {"quic": True}, {"network": ["udp"]}),
        ):
            upstream, anonymous, server_ready, server_controller, proxy = available_ports(5, udp=True)
            server = {
                "mixed-port": server_ready, "external-controller": f"{LOOPBACK}:{server_controller}", "secret": SECRET,
                "listeners": [
                    listener(upstream, pair, **listen),
                    listener(anonymous, pair, name="NoUsers", users=[]),
                ],
                "hosts": {TARGET: LOOPBACK, BLOCKED: LOOPBACK},
                "rules": [
                    f"AND,((IN-TYPE,TRUSTTUNNEL),(DOMAIN,{BLOCKED})),REJECT",
                    "IN-NAME,TrustTunnelIn,DIRECT", "IN-NAME,NoUsers,DIRECT", "MATCH,REJECT",
                ],
            }
            client = {
                "mixed-port": proxy,
                "proxies": [
                    node(upstream, **carrier), node(upstream, name="BadPassword", password="wrong", **carrier),
                    node(anonymous, name="NoUsers"),
                ],
                "rules": [
                    f"DST-PORT,{ready},DIRECT", "DOMAIN,bad-password.invalid,BadPassword",
                    "DOMAIN,no-users.invalid,NoUsers", "MATCH,Relay",
                ],
            }
            with (
                running_service(binary, json.dumps(server), server_ready),
                running_service(reference, json.dumps(client), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
            ):
                wait_for_controller(server_controller)
                wait_for_stream(proxy, ready)
                results[prefix + "tcp-listening"] = not tcp_closed(upstream)
                results[prefix + "tcp-domain"] = stream_probe(proxy, TARGET, origin, STREAM_PAYLOAD)
                results[prefix + "tcp-ipv4"] = stream_probe(proxy, LOOPBACK, origin, b"trusttunnel-inbound-ipv4")
                results[prefix + "tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"trusttunnel-inbound-ipv6")
                results[prefix + "tcp-greeting"] = stream_probe(
                    proxy, LOOPBACK, greeting, b"after-greeting", greeting=GREETING,
                )
                results[prefix + "tcp-half-close"] = stream_probe(
                    proxy, LOOPBACK, origin, b"trusttunnel-inbound-half-close", half_close=True,
                )
                results[prefix + "reject-password"] = rejects(proxy, "bad-password.invalid", origin)
                results[prefix + "reject-type-rule"] = rejects(proxy, BLOCKED, origin)
                results[prefix + "metadata"] = observe_metadata(proxy, server_controller, origin)
                to_first = socks_address(*first.getsockname())
                to_second = socks_address(*second.getsockname()[:2])
                peer = round_trip(sender, proxy, first, to_first, to_first)
                results[prefix + "udp-ipv6-source-port"] = (
                    round_trip(sender, proxy, second, to_second, to_second, b"ipv6")[1] == peer[1]
                )
                results[prefix + "udp-same-session"] = round_trip(sender, proxy, first, to_first, to_first, b"again") == peer
                results[prefix + "udp-client-isolation"] = round_trip(other, proxy, first, to_first, to_first) != peer
                results[prefix + "udp-empty"] = round_trip(sender, proxy, first, to_first, to_first, b"") == peer
                if not carrier:
                    results[prefix + "reject-no-users"] = rejects(proxy, "no-users.invalid", origin)
                    results[prefix + "http1"] = observe_http1(upstream, anonymous, authority[0], origin, greeting)
    return results
