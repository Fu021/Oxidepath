from contextlib import contextmanager
import json
import socket
import socketserver
import ssl
from threading import Thread

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller


SNIFF_HOST = "sniff-match.invalid"
ORIGINAL_HOST = "original.invalid"
IP_OVERRIDE = "127.0.0.2"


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
    with socketserver.ThreadingTCPServer((host, port), Origin) as server:
        server.daemon_threads = True
        server.address_marker = marker
        server.payload_length = payload_length
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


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


def exchange(proxy, controller, host, port, request_bytes, fragmented=False):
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
        source_port = str(client.getsockname()[1])

        def matching(view):
            return next((
                entry for entry in view["connections"] or []
                if entry["metadata"]["sourcePort"] == source_port
            ), None)

        observed = matching(wait_snapshot(controller, matching))
        metadata = observed["metadata"]
        return {
            "destination": result[:1].decode("ascii"),
            "rule": observed["rule"],
            "host": metadata["host"], "sniff-host": metadata.get("sniffHost"),
            "destination-ip": metadata["destinationIP"], "dns-mode": metadata["dnsMode"],
        }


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
        ("http-skip-host", "HTTP", LOOPBACK, True, {"skip-domain": [SNIFF_HOST]}),
        ("http-skip-source", "HTTP", LOOPBACK, True, {"skip-src-address": [f"{LOOPBACK}/32"]}),
        ("http-skip-destination", "HTTP", LOOPBACK, True, {"skip-dst-address": [f"{LOOPBACK}/32"]}),
        ("http-pure-ip-disabled", "HTTP", LOOPBACK, True, {"parse-pure-ip": False}),
        ("http-legacy", "HTTP", LOOPBACK, True, {"sniffing": ["HTTP"]}),
        ("tls", "TLS", LOOPBACK, True, {}),
        ("tls-rule-only", "TLS", LOOPBACK, False, {}),
    ):
        payload = hello if kind == "TLS" else http
        with server_at(LOOPBACK, 0, b"1", len(payload)) as origin, server_at(IP_OVERRIDE, origin, b"2", len(payload)):
            proxy, controller = available_ports(2, udp=True)
            if "sniffing" in filters:
                settings = {"enable": True, "port-whitelist": [origin]}
            else:
                settings = {"enable": True, "sniff": {kind: {"ports": [origin], "override-destination": override}}}
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "hosts": {SNIFF_HOST: IP_OVERRIDE, ORIGINAL_HOST: LOOPBACK},
                "rules": [f"DOMAIN,{SNIFF_HOST},DIRECT", "MATCH,DIRECT"], "sniffer": settings | filters,
                "rule-providers": {
                    "force": {"type": "inline", "behavior": "domain", "payload": [ORIGINAL_HOST]},
                    "skip-ips": {"type": "inline", "behavior": "ipcidr", "payload": [f"{LOOPBACK}/32"]},
                },
            }
            with running_service(binary, json.dumps(config), proxy):
                wait_for_controller(controller)
                observed = exchange(proxy, controller, host, origin, payload, label == "http")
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
    return results
