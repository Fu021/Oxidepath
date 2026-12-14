"""Observe proxied DNS default-nameserver (UDP/TCP/DoT/DoH/DoQ/H3, select group, REJECT) and system bootstrap."""

from base64 import urlsafe_b64decode
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socketserver
import ssl
import struct
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

from controller_cases import LOOPBACK
from dns_cases import dns_query, dns_upstream, upstream_response
from dns_reuse_h3_cases import CountingSocks
from doh_cases import http_upstream
from doq_cases import doq_upstream
from dot_cases import tls_upstream
from reload_cases import available_ports
from tls_fixtures import certificate_authority, issue_certificate
from vless_xhttp_h3_cases import forwarder


def exercise_dns_bootstrap_proxy(binary, doq_fixture, h3_fixture, running_service, check_config):
    results = {}

    for label, entry in (
        ("system", "system"),
        ("system-scheme", "system://"),
        ("udp-proxy", "udp://127.0.0.1:5353#Relay"),
        ("tcp-proxy", "tcp://127.0.0.1:5353#Relay"),
        ("tls-proxy", "tls://127.0.0.1:853#Relay"),
        ("https-proxy", "https://127.0.0.1:443/dns-query#Relay"),
        ("quic-proxy", "quic://127.0.0.1:853#Relay"),
        ("h3-proxy", "https://127.0.0.1:443/dns-query#h3=true&Relay"),
        ("rcode-invalid", "rcode://success"),
        ("domain-invalid", "tls://dns.example:853"),
    ):
        cfg = {
            "proxies": [{
                "name": "Relay",
                "type": "socks5",
                "server": LOOPBACK,
                "port": 1080,
                "udp": True,
            }],
            "dns": {
                "enable": True,
                "default-nameserver": [entry],
                "nameserver": ["127.0.0.1:5353"],
            },
            "rules": ["MATCH,DIRECT"],
        }
        results[f"bootstrap-cfg-{label}"] = check_config(binary, json.dumps(cfg))

    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory,
            authority,
            "bootstrap-proxy",
            "subjectAltName=DNS:doh.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        env = {"SSL_CERT_FILE": str(authority[0])}
        records = {("doh.test.", 1): (LOOPBACK, 60)}

        class BootTcpHandler(socketserver.StreamRequestHandler):
            def handle(self):
                self.request.settimeout(3)
                while True:
                    hdr = self.rfile.read(2)
                    if len(hdr) < 2:
                        return
                    length, = struct.unpack("!H", hdr)
                    pkt = self.rfile.read(length)
                    if len(pkt) < length:
                        return
                    resp = upstream_response(pkt, self.server.queries, "tcp", records)
                    self.wfile.write(struct.pack("!H", len(resp)) + resp)
                    self.wfile.flush()

        class BootDohHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                encoded = parse_qs(url.query)["dns"][0]
                req = urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                body = upstream_response(req, self.server.queries, "http", records)
                self.send_response(200)
                self.send_header("Content-Type", "application/dns-message")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        tcp_boot = socketserver.ThreadingTCPServer((LOOPBACK, 0), BootTcpHandler)
        tcp_boot.daemon_threads = True
        tcp_boot.queries = Counter()
        t_tcp = threading.Thread(target=tcp_boot.serve_forever, args=(0.02,), daemon=True)
        t_tcp.start()

        boot_h1 = ThreadingHTTPServer((LOOPBACK, 0), BootDohHandler)
        boot_h1.queries = Counter()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        boot_h1.socket = ctx.wrap_socket(boot_h1.socket, server_side=True)
        t_h1 = threading.Thread(target=boot_h1.serve_forever, args=(0.02,), daemon=True)
        t_h1.start()

        boot_plain = ThreadingHTTPServer((LOOPBACK, 0), BootDohHandler)
        boot_plain.queries = Counter()
        t_plain = threading.Thread(target=boot_plain.serve_forever, args=(0.02,), daemon=True)
        t_plain.start()

        try:
            with (
                http_upstream(cert, key) as target_doh,
                dns_upstream(lambda p, q, t: upstream_response(p, q, t, records)) as udp_boot,
                tls_upstream(cert, key, handler=BootTcpHandler) as dot_boot,
                doq_upstream(doq_fixture, udp_boot.server_address[1], cert, key) as doq_boot,
                forwarder(h3_fixture, boot_plain.server_address[1], cert, key) as h3_boot_port,
            ):
                socks = CountingSocks()
                try:
                    cases = [
                        ("udp-socks5", f"udp://{LOOPBACK}:{udp_boot.server_address[1]}#Relay"),
                        ("tcp-socks5", f"tcp://{LOOPBACK}:{tcp_boot.server_address[1]}#Relay"),
                        ("dot-socks5", f"tls://{LOOPBACK}:{dot_boot.server_address[1]}#Relay"),
                        ("doh-socks5", f"https://{LOOPBACK}:{boot_h1.server_address[1]}/dns-query#Relay"),
                        ("doq-socks5", f"quic://{LOOPBACK}:{doq_boot.server_address[1]}#Relay"),
                        ("h3-socks5", f"https://{LOOPBACK}:{h3_boot_port}/dns-query#h3=true&Relay"),
                        ("group-select", f"udp://{LOOPBACK}:{udp_boot.server_address[1]}#Pick"),
                        ("reject", f"udp://{LOOPBACK}:{udp_boot.server_address[1]}#REJECT"),
                    ]
                    for label, boot_url in cases:
                        dns_port, = available_ports(1, udp=True)
                        before_tcp = socks.tcp_connects
                        before_udp = socks.udp_assocs
                        before_q = sum(udp_boot.queries.values())
                        cfg = {
                            "proxies": [{
                                "name": "Relay",
                                "type": "socks5",
                                "server": LOOPBACK,
                                "port": socks.port,
                                "udp": True,
                            }],
                            "proxy-groups": [{"name": "Pick", "type": "select", "proxies": ["Relay"]}],
                            "dns": {
                                "enable": True,
                                "listen": f"{LOOPBACK}:{dns_port}",
                                "default-nameserver": [boot_url],
                                "nameserver": [f"https://doh.test:{target_doh.server_address[1]}/dns-query"],
                            },
                            "rules": ["MATCH,DIRECT"],
                        }
                        with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                            if "h3" in label or "doq" in label:
                                time.sleep(0.15)
                            res = dns_query(dns_port, "forward.test.", "A", "tcp")
                        results[f"bootstrap-proxy-{label}"] = {
                            "flags": res["flags"],
                            "answers": res["answers"],
                            "via-tcp": socks.tcp_connects > before_tcp,
                            "via-udp": socks.udp_assocs > before_udp,
                            "udp-boot-queried": (sum(udp_boot.queries.values()) > before_q) if label == "reject" else None,
                        }
                finally:
                    socks.close()
        finally:
            tcp_boot.shutdown()
            tcp_boot.server_close()
            t_tcp.join(2)
            boot_h1.shutdown()
            boot_h1.server_close()
            t_h1.join(2)
            boot_plain.shutdown()
            boot_plain.server_close()
            t_plain.join(2)

    return results
