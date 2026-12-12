"""HTTP traffic on a local TLSMirror carrier and connection enrolment."""
from contextlib import contextmanager
import http.server
import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from threading import Event

from controller_cases import LOOPBACK
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tlsmirror_cases import HOST, KEY, USERS, VMESS
from v2ray_h2_cases import H2TransportRelay, PREFACE, HEADERS, SETTINGS, END_HEADERS, END_STREAM
from vless_cases import UUID
from vless_vision_cases import tls_origin


def traffic(early):
    return {"steps": [
        {
            "method": "POST", "host": "traffic.test:443", "path": "/one?test",
            "headers": [{"name": "X-Test", "value": "v", "values": ["a", "b"]}],
            "connection-ready": True, "h2-do-not-wait-for-download-finish": early,
            "next-step": [{"weight": 1, "goto-location": 2}],
        },
        {"method": "GET", "host": "skip.test", "path": "/skip"},
        {
            "host": "loop.test", "path": "/two", "connection-recall-exit": True,
            "wait-time": {"base-nanoseconds": 150_000_000},
            "next-step": [{"weight": 1, "goto-location": 2}],
        },
    ]}


@contextmanager
def carrier(cert, key, mode, calls, done):
    def record(item):
        if len(calls) < 2:
            calls.append(item)
            if len(calls) == 2 or mode == "no-ready":
                done.set()

    first_connection = []

    class HTTP1(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            # Enrolment opens a secondary connection. Observe the first one
            # separately so simultaneous traffic cannot reorder its steps.
            if not first_connection:
                first_connection.append(self)
            if self is first_connection[0]:
                record([self.command, self.path, self.headers.get("Host"),
                        self.headers.get_all("X-Test"), self.headers.get("User-Agent")])
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        do_POST = do_GET

    class HTTP2(H2TransportRelay):
        def handle(self):
            try:
                if self.read_exact(len(PREFACE)) != PREFACE:
                    return
                self.send_frame(SETTINGS)
                while True:
                    kind, flags, stream, payload = self.receive_frame()
                    if kind != HEADERS:
                        self.control_frame(kind, flags, payload)
                        continue
                    record(stream)
                    # When the early flag is set the next request can start
                    # even if the first response body is still outstanding.
                    end = 0 if mode == "h2-early" and stream == 1 else END_STREAM
                    self.send_frame(HEADERS, END_HEADERS | end, stream, b"\x88")
            except (EOFError, ConnectionError, TimeoutError):
                return

    if mode.startswith("h2"):
        with forward_relay(HTTP2) as srv:
            srv.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv.tls.set_alpn_protocols(["h2"])
            srv.tls.load_cert_chain(cert, key)
            yield srv.server_address[1]
    else:
        with tls_origin(cert, key, HTTP1) as port:
            yield port


def options(mode, tls):
    server = {"primary-key": KEY, "dest": f"{LOOPBACK}:{tls}"}
    client = {"primary-key": KEY}
    if mode.startswith("enrol"):
        if mode != "enrol-client":
            server["connection-enrolment"] = {}
        if mode != "enrol-server":
            client["connection-enrolment"] = {
                "enrol-egress": {"primary-egress-outbound": "DIRECT"},
                "enrol-ingress": {"primary-ingress-outbound": "DIRECT"},
            }.get(mode, {})
    if not mode.startswith("enrol") or mode == "enrol-http":
        if mode == "combined":
            both = {"sequence-watermarking-enabled": True, "transport-layer-padding": {"enabled": True}}
            server.update(both)
            client.update(both)
        client["embedded-traffic-generator"] = traffic(mode == "h2-early")
        if mode == "no-ready":
            steps = client["embedded-traffic-generator"]["steps"]
            steps[0]["next-step"][0]["goto-location"] = 9
            steps[0]["connection-ready"] = False
            steps[1]["connection-ready"] = True
    return server, client


def config_extra(binary, check_config):
    node = VMESS | {
        "name": "Relay", "server": LOOPBACK, "port": 4321, "uuid": UUID,
        "tls": True, "servername": HOST,
    }
    listener = {"type": "vmess", "name": "Entry", "listen": LOOPBACK, "port": 4322, "users": USERS}
    results = {}
    for name, change in (
        ("enrol-bool", {"connection-enrolment": True}),
        ("enrol-egress", {"connection-enrolment": {"primary-egress-outbound": []}}),
        ("enrol-ingress", {"connection-enrolment": {"primary-ingress-outbound": []}}),
        ("steps-map", {"embedded-traffic-generator": {"steps": {}}}),
        ("bad-header", {"embedded-traffic-generator": {"steps": [{"headers": [1]}]}}),
        ("bad-target", {"embedded-traffic-generator": {"steps": [{"next-step": [{"goto-location": "bad"}]}]}}),
        ("bad-weight", {"embedded-traffic-generator": {"steps": [{"next-step": [{"weight": "bad"}]}]}}),
        ("step-ready", {"embedded-traffic-generator": {"steps": [{"connection-ready": 1}]}}),
        ("wait-time", {"embedded-traffic-generator": {"steps": [{"wait-time": {"base-nanoseconds": "5"}}]}}),
        ("bad-time", {"embedded-traffic-generator": {"steps": [{"wait-time": {"base-nanoseconds": "bad"}}]}}),
        ("bad-host", {"embedded-traffic-generator": {"steps": [{"host": []}]}}),
    ):
        opts = {"primary-key": KEY} | change
        entry = {"dest": f"{LOOPBACK}:4323"} | opts
        for direction, config in (
            ("out", {"proxies": [node | {"tlsmirror-opts": opts}]}),
            ("in", {"listeners": [listener | {"tlsmirror-config": entry}]}),
        ):
            results["tlsmirror-extra-config-" + direction + "-" + name] = check_config(binary, json.dumps(config))
    return results


def exercise_tlsmirror_extra(binary, reference, running_service, check_config):
    results = config_extra(binary, check_config)
    with TemporaryDirectory() as temp, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, HOST, f"subjectAltName=DNS:{HOST}\n")
        for mode in ("ready", "combined", "h2", "h2-early", "enrol", "enrol-egress",
                     "enrol-server", "enrol-ingress", "enrol-client", "enrol-ws", "enrol-grpc", "no-ready",
                     "enrol-mkcp", "enrol-mekya", "enrol-http"):
            for direction, client_binary, server_binary in (("out", binary, reference), ("in", reference, binary)):
                prefix = f"tlsmirror-extra-{mode}-{direction}-"
                calls, done = [], Event()
                with carrier(cert, key, mode, calls, done) as tls:
                    upstream, proxy, mixed = available_ports(3)
                    server_opts, opts = options(mode, tls)
                    listener = {
                        "name": "Entry", "type": "vmess", "port": upstream, "listen": LOOPBACK,
                        "users": USERS, "tlsmirror-config": server_opts,
                    }
                    server = {"mixed-port": mixed, "listeners": [listener], "rules": [
                        "DOMAIN-SUFFIX,tlsmirror-controlconnection.v2fly.arpa,REJECT", "MATCH,DIRECT",
                    ]}
                    node = VMESS | {
                        "name": "Relay", "server": LOOPBACK, "port": upstream, "uuid": UUID,
                        "tls": True, "servername": HOST, "skip-cert-verify": True,
                        "alpn": ["h2" if mode.startswith("h2") else "http/1.1"], "tlsmirror-opts": opts,
                    }
                    if mode == "enrol-ws":
                        listener["ws-path"] = "/ws"
                        node.update({"network": "ws", "ws-opts": {"path": "/ws"}})
                    if mode == "enrol-grpc":
                        listener["grpc-service-name"] = "svc"
                        node.update({"network": "grpc", "grpc-opts": {"grpc-service-name": "svc"}})
                    if mode == "enrol-mkcp":
                        listener["mkcp-config"] = {"enable": True}
                        node.update({"network": "mkcp", "mkcp-opts": {}})
                    if mode == "enrol-mekya":
                        listener["mekya-config"] = {
                            "enable": True, "max-write-duration-ms": 120, "max-write-size": 65536,
                            "max-simultaneous-write-connection": 8, "packet-writing-buffer": 256,
                        }
                        node.update({"network": "mekya", "mekya-opts": {
                            "url": f"https://{HOST}:{upstream}/transport", "h2-pool-size": 2,
                            "polling-interval-initial": 95, "max-request-size": 32000,
                        }})
                    client = {"mixed-port": proxy, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
                    with (
                        running_service(server_binary, json.dumps(server), mixed),
                        running_service(client_binary, json.dumps(client), proxy),
                    ):
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        try:
                            result = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD, timeout=3)
                        except (ConnectionError, TimeoutError):
                            result = False
                        results[prefix + "tcp"] = result
                        if "embedded-traffic-generator" in opts:
                            done.wait(0.5)
                            results[prefix + "requests"] = calls[:]
    return results
