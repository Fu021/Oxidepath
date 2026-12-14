"""Observe proxied DoT/DoH connection reuse and dns.prefer-h3 probe/fallback behavior."""

from collections import Counter
import json
from pathlib import Path
import select
import socket
import socketserver
import ssl
import tempfile
import threading
import time

from controller_cases import LOOPBACK, SECRET, request as controller_request
from dns_cases import dns_query
from doh_cases import DnsHttpUpstream, h2_upstream, http_upstream
from dot_cases import CloseAfterFirst, tls_upstream
from reload_cases import available_ports, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate
from vless_xhttp_h3_cases import forwarder


class CountingSocks:
    """Minimal SOCKS5 server supporting TCP CONNECT and UDP ASSOCIATE with connection counting."""

    def __init__(self):
        self.tcp_connects = 0
        self.udp_assocs = 0
        self.lock = threading.Lock()
        self.active_sockets = []
        self.stop = threading.Event()
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((LOOPBACK, 0))
        self.server.listen(32)
        self.server.settimeout(0.05)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _recv_exact(self, conn, size):
        buf = bytearray()
        while len(buf) < size:
            chunk = conn.recv(size - len(buf))
            if not chunk:
                raise EOFError()
            buf.extend(chunk)
        return bytes(buf)

    def _handle(self, conn):
        conn.settimeout(5)
        try:
            header = self._recv_exact(conn, 2)
            if header[0] != 5:
                return
            self._recv_exact(conn, header[1])
            conn.sendall(b"\x05\x00")
            request = self._recv_exact(conn, 4)
            cmd, atyp = request[1], request[3]
            if atyp == 1:
                host = socket.inet_ntoa(self._recv_exact(conn, 4))
            elif atyp == 3:
                length = self._recv_exact(conn, 1)[0]
                host = self._recv_exact(conn, length).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(conn, 16))
            else:
                return
            port = int.from_bytes(self._recv_exact(conn, 2), "big")
            if cmd == 1:
                with self.lock:
                    self.tcp_connects += 1
                try:
                    upstream = socket.create_connection((host, port), timeout=3)
                except OSError:
                    conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                    return
                with self.lock:
                    self.active_sockets.extend((upstream, conn))
                bind_port = upstream.getsockname()[1]
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(LOOPBACK) + bind_port.to_bytes(2, "big"))
                self._pipe(conn, upstream)
            elif cmd == 3:
                with self.lock:
                    self.udp_assocs += 1
                relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                relay.bind((LOOPBACK, 0))
                relay.settimeout(0.05)
                relay_port = relay.getsockname()[1]
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(LOOPBACK) + relay_port.to_bytes(2, "big"))
                done = threading.Event()
                worker = threading.Thread(target=self._udp_loop, args=(relay, done), daemon=True)
                worker.start()
                conn.settimeout(None)
                try:
                    while conn.recv(1):
                        pass
                except OSError:
                    pass
                finally:
                    done.set()
                    worker.join(1)
                    relay.close()
        except (OSError, EOFError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _udp_loop(self, relay, done):
        client = None
        peers = {}
        while not done.is_set() and not self.stop.is_set():
            socks = [relay] + [sock for sock, _ in peers.values()]
            for sock in select.select(socks, [], [], 0.05)[0]:
                try:
                    packet, source = sock.recvfrom(65535)
                except OSError:
                    continue
                if sock is relay:
                    if len(packet) < 10 or packet[:3] != b"\x00\x00\x00":
                        continue
                    client = source
                    atyp = packet[3]
                    if atyp == 1:
                        host = socket.inet_ntoa(packet[4:8])
                        port = int.from_bytes(packet[8:10], "big")
                        header, payload = packet[:10], packet[10:]
                    elif atyp == 4:
                        host = socket.inet_ntop(socket.AF_INET6, packet[4:20])
                        port = int.from_bytes(packet[20:22], "big")
                        header, payload = packet[:22], packet[22:]
                    else:
                        continue
                    key = (host, port)
                    if key not in peers:
                        upstream = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
                        upstream.connect((host, port))
                        peers[key] = (upstream, header)
                    try:
                        peers[key][0].send(payload)
                    except OSError:
                        pass
                else:
                    for upstream, header in list(peers.values()):
                        if upstream is sock and client is not None:
                            try:
                                relay.sendto(header + packet, client)
                            except OSError:
                                pass
                            break
        for upstream, _ in peers.values():
            try:
                upstream.close()
            except OSError:
                pass

    def _pipe(self, left, right):
        left.settimeout(None)
        right.settimeout(None)

        def copy(src, dst):
            try:
                while data := src.recv(16384):
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        worker = threading.Thread(target=copy, args=(left, right), daemon=True)
        worker.start()
        copy(right, left)
        worker.join(1)
        try:
            right.close()
        except OSError:
            pass

    def drop_all_tcp(self):
        with self.lock:
            socks = list(self.active_sockets)
            self.active_sockets.clear()
        for sock in socks:
            for op in (lambda s=sock: s.shutdown(socket.SHUT_RDWR), sock.close):
                try:
                    op()
                except OSError:
                    pass

    def close(self):
        self.stop.set()
        self.drop_all_tcp()
        try:
            self.server.close()
        except OSError:
            pass
        self.thread.join(2)


def query_a(port, name):
    result = dns_query(port, name, "A", "tcp")
    return {"flags": result["flags"], "answers": result["answers"]}


def exercise_dns_reuse_h3(binary, h2_fixture, h3_fixture, running_service, check_config):
    results = {}
    for label, value in (("true", True), ("false", False), ("invalid", "not-bool")):
        cfg = {
            "dns": {
                "enable": True,
                "prefer-h3": value,
                "nameserver": [f"https://{LOOPBACK}:8443/dns-query"],
            },
            "rules": ["MATCH,DIRECT"],
        }
        results[f"doh-prefer-h3-config-{label}"] = check_config(binary, json.dumps(cfg))

    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, "dns-reuse-h3",
            "subjectAltName=IP:127.0.0.1,DNS:dial.test\nextendedKeyUsage=serverAuth\n",
        )
        env = {"SSL_CERT_FILE": str(authority[0])}

        with (
            tls_upstream(cert, key) as dot_normal,
            tls_upstream(cert, key, handler=CloseAfterFirst) as dot_close,
            http_upstream() as backend_http,
            h2_upstream(h2_fixture, backend_http, cert, key) as h2_port,
            tempfile.NamedTemporaryFile() as h3_cap,
            forwarder(h3_fixture, backend_http.server_address[1], cert, key, capture=h3_cap) as h3_port,
        ):
            h1_tls = socketserver.ThreadingTCPServer((LOOPBACK, 0), DnsHttpUpstream)
            h1_tls.requests = []
            h1_tls.queries = Counter()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            ctx.set_alpn_protocols(["http/1.1"])
            h1_tls.socket = ctx.wrap_socket(h1_tls.socket, server_side=True)
            h1_thread = threading.Thread(target=h1_tls.serve_forever, daemon=True)
            h1_thread.start()

            try:
                # 1. Proxied DoT reuse / disable-reuse / reconnect
                for label, upstream, fragment in (
                    ("reuse", dot_normal, "#Relay"),
                    ("disable-reuse", dot_normal, "#Relay&disable-reuse=true"),
                    ("reconnect", dot_close, "#Relay"),
                ):
                    socks = CountingSocks()
                    try:
                        dns_port, = available_ports(1, udp=True)
                        before_conns = upstream.connections
                        cfg = {
                            "proxies": [{"name": "Relay", "type": "socks5", "server": LOOPBACK, "port": socks.port, "udp": True}],
                            "dns": {
                                "enable": True, "listen": f"{LOOPBACK}:{dns_port}",
                                "nameserver": [f"tls://{LOOPBACK}:{upstream.server_address[1]}{fragment}"],
                            },
                            "rules": ["MATCH,DIRECT"],
                        }
                        with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                            r1 = query_a(dns_port, "forward.test.")
                            r2 = query_a(dns_port, "canonical.test.")
                        results[f"dot-proxy-{label}"] = {
                            "r1": r1, "r2": r2,
                            "up_conns": upstream.connections - before_conns,
                            "socks_conns": socks.tcp_connects,
                        }
                    finally:
                        socks.close()

                # 2. Proxied DoT select group switch
                socks_a, socks_b = CountingSocks(), CountingSocks()
                try:
                    dns_port, ctrl_port = available_ports(2, udp=True)
                    cfg = {
                        "external-controller": f"{LOOPBACK}:{ctrl_port}",
                        "secret": SECRET,
                        "proxies": [
                            {"name": "RelayA", "type": "socks5", "server": LOOPBACK, "port": socks_a.port, "udp": True},
                            {"name": "RelayB", "type": "socks5", "server": LOOPBACK, "port": socks_b.port, "udp": True},
                        ],
                        "proxy-groups": [{"name": "Gate", "type": "select", "proxies": ["RelayA", "RelayB"]}],
                        "dns": {
                            "enable": True, "listen": f"{LOOPBACK}:{dns_port}",
                            "nameserver": [f"tls://{LOOPBACK}:{dot_normal.server_address[1]}#Gate"],
                        },
                        "rules": ["MATCH,DIRECT"],
                    }
                    with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                        wait_for_controller(ctrl_port)
                        r1 = query_a(dns_port, "forward.test.")
                        resp = controller_request(ctrl_port, "/proxies/Gate", "PUT", value={"name": "RelayB"})
                        assert resp["status"] == 204
                        r2 = query_a(dns_port, "canonical.test.")
                        socks_a.drop_all_tcp()
                        time.sleep(0.1)
                        r3 = query_a(dns_port, "other.test.")
                    results["dot-proxy-select-switch"] = {
                        "r1": r1, "r2": r2, "r3": r3,
                        "a_conns": socks_a.tcp_connects,
                        "b_conns": socks_b.tcp_connects,
                    }
                finally:
                    socks_a.close()
                    socks_b.close()

                # 3. Proxied DoH HTTP/1.1 & HTTP/2 connection reuse and reconnect
                for label, url in (
                    ("h1-reuse", f"https://{LOOPBACK}:{h1_tls.server_address[1]}/dns-query#Relay"),
                    ("h2-reuse", f"https://{LOOPBACK}:{h2_port}/dns-query#Relay"),
                ):
                    socks = CountingSocks()
                    try:
                        dns_port, = available_ports(1, udp=True)
                        cfg = {
                            "proxies": [{"name": "Relay", "type": "socks5", "server": LOOPBACK, "port": socks.port, "udp": True}],
                            "dns": {
                                "enable": True, "listen": f"{LOOPBACK}:{dns_port}",
                                "nameserver": [url],
                            },
                            "rules": ["MATCH,DIRECT"],
                        }
                        with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                            r1 = query_a(dns_port, "forward.test.")
                            time.sleep(0.08)
                            # Establish a post-startup connection before measuring reuse.
                            r2 = query_a(dns_port, "canonical.test.")
                            before_reuse = socks.tcp_connects
                            r3 = query_a(dns_port, "reuse1.test.")
                            r4 = query_a(dns_port, "reuse2.test.")
                            reuse_new_conns = socks.tcp_connects - before_reuse
                            before_drop = socks.tcp_connects
                            socks.drop_all_tcp()
                            time.sleep(0.1)
                            r5 = query_a(dns_port, "recover.test.")
                            drop_new_conns = socks.tcp_connects - before_drop
                        results[f"doh-proxy-{label}"] = {
                            "r1": r1, "r2": r2, "r3": r3, "r4": r4, "r5": r5,
                            "reuse_new_conns": reuse_new_conns,
                            "drop_new_conns": drop_new_conns,
                        }
                    finally:
                        socks.close()

                # 4. dns.prefer-h3 probe & fallback
                for label, prefer_h3, url, use_proxy in (
                    ("only-h3", True, f"https://{LOOPBACK}:{h3_port}/dns-query", False),
                    ("fallback-h2", True, f"https://{LOOPBACK}:{h2_port}/dns-query#skip-cert-verify=true", False),
                    ("fallback-h1", True, f"https://{LOOPBACK}:{h1_tls.server_address[1]}/dns-query#skip-cert-verify=true", False),
                    ("cleartext-http", True, f"http://{LOOPBACK}:{backend_http.server_address[1]}/dns-query", False),
                    ("false-only-h3", False, f"https://{LOOPBACK}:{h3_port}/dns-query", False),
                    ("proxy-fallback-h2", True, f"https://{LOOPBACK}:{h2_port}/dns-query#Relay&skip-cert-verify=true", True),
                ):
                    socks = CountingSocks() if use_proxy else None
                    try:
                        dns_port, = available_ports(1, udp=True)
                        before_h3 = Path(h3_cap.name).read_text().count("xhttp-h3-accept")
                        cfg = {
                            "dns": {
                                "enable": True, "listen": f"{LOOPBACK}:{dns_port}",
                                "prefer-h3": prefer_h3,
                                "nameserver": [url],
                            },
                            "rules": ["MATCH,DIRECT"],
                        }
                        if socks is not None:
                            cfg["proxies"] = [{"name": "Relay", "type": "socks5", "server": LOOPBACK, "port": socks.port, "udp": True}]
                        with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                            r1 = query_a(dns_port, "forward.test.")
                            r2 = query_a(dns_port, "canonical.test.") if r1["flags"] == "8580" else {"skipped": True}
                        after_h3 = Path(h3_cap.name).read_text().count("xhttp-h3-accept")
                        results[f"doh-prefer-h3-{label}"] = {
                            "r1": r1, "r2": r2,
                            "h3_used": after_h3 > before_h3,
                        }
                    finally:
                        if socks is not None:
                            socks.close()
            finally:
                h1_tls.shutdown()
                h1_tls.server_close()
    return results
