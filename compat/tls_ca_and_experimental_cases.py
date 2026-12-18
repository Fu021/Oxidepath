"""Observe tls.custom-certifactes trust store (including reload revocation) and experimental.dialer-ip4p-convert."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time

from controller_cases import LOOPBACK, SECRET, request as controller_request
from dns_cases import dns_query, dns_upstream, upstream_response
from doh_cases import http_upstream
from dot_cases import tls_upstream
from reload_cases import available_ports, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate

PAYLOAD = b"oxidepath\x00\xff\r\n"
REPLY = b"origin\x00" + PAYLOAD


def _encode_ip4p(ipv4_str, port):
    a, b, c, d = [int(x) for x in ipv4_str.split(".")]
    return f"2001:0000:0000:0000:0000:{port:04x}:{a:02x}{b:02x}:{c:02x}{d:02x}"


class _SimpleHttpRelay:
    def __init__(self):
        self._stop = threading.Event()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((LOOPBACK, 0))
        self.port = sock.getsockname()[1]
        sock.listen(32)
        sock.settimeout(0.05)
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(2)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(3)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, rest = data.split(b"\r\n\r\n", 1)
            first = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = first.split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                return
            host, port_s = parts[1].rsplit(":", 1)
            host = host.strip("[]")
            upstream = socket.create_connection((host, int(port_s)), timeout=3)
            try:
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)

                def pipe(src, dst):
                    try:
                        while True:
                            buf = src.recv(4096)
                            if not buf:
                                break
                            dst.sendall(buf)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t1 = threading.Thread(target=pipe, args=(conn, upstream), daemon=True)
                t2 = threading.Thread(target=pipe, args=(upstream, conn), daemon=True)
                t1.start()
                t2.start()
                t1.join(3)
                t2.join(3)
            finally:
                upstream.close()
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _try_connect(proxy_port, host, target_port):
    target_host = f"[{host}]" if ":" in host else host
    try:
        with socket.create_connection((LOOPBACK, proxy_port), timeout=3) as sock:
            sock.settimeout(3)
            req = (
                f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
                f"Host: {target_host}:{target_port}\r\n\r\n"
            ).encode()
            sock.sendall(req)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(1024)
                if not chunk:
                    return False
                head += chunk
            if not head.startswith(b"HTTP/1.1 200"):
                return False
            sock.sendall(PAYLOAD)
            sock.shutdown(socket.SHUT_WR)
            buf = b""
            while len(buf) < len(REPLY):
                chunk = sock.recv(1024)
                if not chunk:
                    return False
                buf += chunk
            return buf == REPLY
    except Exception:
        return False


def _wait_running(proxy_port, ready_port):
    # 固定版先开监听，tunnel 进入 Running 前到达的连接会被直接丢弃。
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if _try_connect(proxy_port, LOOPBACK, ready_port):
            return
        time.sleep(0.05)
    raise RuntimeError("proxy did not start forwarding")


def exercise_tls_ca_and_experimental(binary, running_service, check_config, echo_origin):
    results = {}

    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        authority = certificate_authority(directory)
        ca_pem = authority[0].read_text(encoding="utf-8")
        cert, key = issue_certificate(
            directory,
            authority,
            "custom-ca",
            "subjectAltName=DNS:ca-test.local,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )

        # 1. Config validation
        results["tls-custom-ca-cfg-valid"] = check_config(
            binary,
            json.dumps({"tls": {"custom-certifactes": [ca_pem]}, "rules": ["MATCH,DIRECT"]}),
        )
        results["tls-custom-ca-cfg-invalid-pem"] = check_config(
            binary,
            json.dumps({"tls": {"custom-certifactes": ["not-a-cert"]}, "rules": ["MATCH,DIRECT"]}),
        )
        results["experimental-cfg-fields"] = check_config(
            binary,
            json.dumps({
                "experimental": {
                    "dialer-ip4p-convert": True,
                    "quic-go-disable-gso": True,
                    "quic-go-disable-ecn": True,
                    "fingerprints": [],
                },
                "rules": ["MATCH,DIRECT"],
            }),
        )

        # 2. tls.custom-certifactes on DoH, DoT, and hot-reload revocation (no SSL_CERT_FILE)
        with (
            http_upstream(cert, key) as doh_srv,
            tls_upstream(cert, key) as dot_srv,
        ):
            ctrl, dns_port = available_ports(2, udp=True)
            base_cfg = {
                "external-controller": f"{LOOPBACK}:{ctrl}",
                "secret": SECRET,
                "dns": {
                    "enable": True,
                    "listen": f"{LOOPBACK}:{dns_port}",
                    "nameserver": [f"https://{LOOPBACK}:{doh_srv.server_address[1]}/dns-query"],
                    "nameserver-policy": {
                        "dot.forward.test": f"tls://{LOOPBACK}:{dot_srv.server_address[1]}",
                    },
                },
                "rules": ["MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(base_cfg), dns_port):
                without_doh = dns_query(dns_port, "forward.test.", "A", "tcp")["flags"]
                without_dot = dns_query(dns_port, "dot.forward.test.", "A", "tcp")["flags"]

            with_ca_cfg = dict(base_cfg, tls={"custom-certifactes": [ca_pem]})
            with running_service(binary, json.dumps(with_ca_cfg), dns_port):
                wait_for_controller(ctrl)
                with_doh = dns_query(dns_port, "forward.test.", "A", "tcp")
                with_dot = dns_query(dns_port, "dot.forward.test.", "A", "tcp")
                reload_res = controller_request(
                    ctrl, "/configs", method="PUT", value={"payload": json.dumps(base_cfg)}
                )
                after_reload_doh = dns_query(dns_port, "forward.test.", "A", "tcp")["flags"]
                after_reload_dot = dns_query(dns_port, "dot.forward.test.", "A", "tcp")["flags"]

            results["tls-custom-ca-doh-dot"] = {
                "without-doh-flags": without_doh,
                "without-dot-flags": without_dot,
                "with-doh": {"flags": with_doh["flags"], "answers": with_doh["answers"]},
                "with-dot": {"flags": with_dot["flags"], "answers": with_dot["answers"]},
                "reload-status": reload_res["status"],
                "after-reload-doh-flags": after_reload_doh,
                "after-reload-dot-flags": after_reload_dot,
            }

        # 3. tls.custom-certifactes for HTTPS rule-provider download
        class RuleHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b"payload:\n  - 'custom-ca-rule.test'\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/yaml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        rule_srv = ThreadingHTTPServer((LOOPBACK, 0), RuleHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        rule_srv.socket = ctx.wrap_socket(rule_srv.socket, server_side=True)
        rule_thread = threading.Thread(target=rule_srv.serve_forever, args=(0.02,), daemon=True)
        rule_thread.start()
        try:
            ctrl, mixed = available_ports(2)
            cfg = {
                "mixed-port": mixed,
                "external-controller": f"{LOOPBACK}:{ctrl}",
                "secret": SECRET,
                "tls": {"custom-certifactes": [ca_pem]},
                "rule-providers": {
                    "ca-rules": {
                        "type": "http",
                        "behavior": "domain",
                        "url": f"https://{LOOPBACK}:{rule_srv.server_address[1]}/rules.yaml",
                        "path": "./ca-rules.yaml",
                    }
                },
                "rules": ["RULE-SET,ca-rules,REJECT", "MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(cfg), mixed):
                wait_for_controller(ctrl)
                refresh = controller_request(ctrl, "/providers/rules/ca-rules", method="PUT")
                providers = controller_request(ctrl, "/providers/rules")["body"]["providers"]
                results["tls-custom-ca-rule-provider"] = {
                    "refresh-status": refresh["status"],
                    "rule-count": providers["ca-rules"]["ruleCount"],
                }
        finally:
            rule_srv.shutdown()
            rule_srv.server_close()
            rule_thread.join(2)

        # 4. experimental.dialer-ip4p-convert (direct literal, DNS AAAA, and proxy server)
        with echo_origin() as origin, echo_origin() as ready:
            ready_port = ready.server_address[1]
            relay = _SimpleHttpRelay()
            try:
                origin_ip4p = _encode_ip4p(LOOPBACK, origin.server_address[1])
                relay_ip4p = _encode_ip4p(LOOPBACK, relay.port)
                records = {("ip4p.test.", 28): (origin_ip4p, 60)}
                with dns_upstream(lambda p, q, t: upstream_response(p, q, t, records)) as dns_srv:
                    for enabled in (False, True):
                        mixed, = available_ports(1)
                        cfg = {
                            "mixed-port": mixed,
                            "ipv6": True,
                            "experimental": {"dialer-ip4p-convert": enabled},
                            "dns": {
                                "enable": True,
                                "ipv6": True,
                                "nameserver": [f"{LOOPBACK}:{dns_srv.server_address[1]}"],
                            },
                            "rules": ["MATCH,DIRECT"],
                        }
                        with running_service(binary, json.dumps(cfg), mixed):
                            _wait_running(mixed, ready_port)
                            lit_ok = _try_connect(mixed, origin_ip4p, 9)
                            dns_ok = _try_connect(mixed, "ip4p.test", 9)

                        cfg2 = {
                            "mixed-port": mixed,
                            "ipv6": True,
                            "experimental": {"dialer-ip4p-convert": enabled},
                            "proxies": [{
                                "name": "Ip4pRelay",
                                "type": "http",
                                "server": relay_ip4p,
                                "port": 9,
                            }],
                            "rules": [f"DST-PORT,{ready_port},DIRECT", "MATCH,Ip4pRelay"],
                        }
                        with running_service(binary, json.dumps(cfg2), mixed):
                            _wait_running(mixed, ready_port)
                            proxy_ok = _try_connect(mixed, LOOPBACK, origin.server_address[1])

                        results[f"experimental-ip4p-{str(enabled).lower()}"] = {
                            "direct-literal": lit_ok,
                            "direct-dns-aaaa": dns_ok,
                            "proxy-server": proxy_ok,
                        }
            finally:
                relay.close()

    return results
