"""Observe DoH HTTP redirects (direct, proxied, HTTP/3) and proxy-provider dialing overrides."""

from collections import Counter
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import tempfile
import threading
import time

from controller_cases import LOOPBACK, SECRET, request as controller_request
from dns_cases import dns_query, dns_upstream, upstream_response
from dns_ipv6_timeout_cases import dual_stack_tagged_origins, single_connect
from dns_reuse_h3_cases import CountingSocks
from doh_cases import DnsHttpUpstream
from reload_cases import available_ports, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate
from vless_xhttp_h3_cases import forwarder


class RedirectDnsHandler(DnsHttpUpstream):
    def do_GET(self):
        if self.path.startswith("/loop"):
            self.send_response(302)
            self.send_header("Location", self.path)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/old"):
            target = self.path.replace("/old", "/dns-query", 1)
            self.send_response(self.server.status_code)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        super().do_GET()


@contextmanager
def redirect_http_upstream(status_code, certificate=None, key=None):
    server = ThreadingHTTPServer((LOOPBACK, 0), RedirectDnsHandler)
    server.requests = []
    server.queries = Counter()
    server.status_code = status_code
    if certificate is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def exercise_doh_redirect_and_overrides(binary, h3_fixture, running_service):
    results = {}
    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, "doh-redir",
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        env = {"SSL_CERT_FILE": str(authority[0])}

        # 1. Direct HTTPS DoH 301/302/307/308 redirects
        for code in (301, 302, 307, 308):
            with redirect_http_upstream(code, cert, key) as upstream:
                dns_port, = available_ports(1, udp=True)
                cfg = {
                    "dns": {
                        "enable": True, "listen": f"{LOOPBACK}:{dns_port}",
                        "nameserver": [f"https://{LOOPBACK}:{upstream.server_address[1]}/old"],
                    },
                    "rules": ["MATCH,DIRECT"],
                }
                with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                    res = dns_query(dns_port, "forward.test.", "A", "tcp")
                results[f"doh-redirect-{code}"] = {"flags": res["flags"], "answers": res["answers"]}

        # 2. Redirect loop (>10 hops) rejected + Proxied 302 redirect
        with redirect_http_upstream(302, cert, key) as upstream:
            dns_port, = available_ports(1, udp=True)
            cfg = {
                "dns": {
                    "enable": True, "listen": f"{LOOPBACK}:{dns_port}",
                    "nameserver": [f"https://{LOOPBACK}:{upstream.server_address[1]}/loop"],
                },
                "rules": ["MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                res = dns_query(dns_port, "forward.test.", "A", "tcp")
            results["doh-redirect-loop"] = {"flags": res["flags"], "answers": res["answers"]}

            socks = CountingSocks()
            try:
                dns_port, = available_ports(1, udp=True)
                cfg = {
                    "proxies": [{"name": "Relay", "type": "socks5", "server": LOOPBACK, "port": socks.port, "udp": True}],
                    "dns": {
                        "enable": True, "listen": f"{LOOPBACK}:{dns_port}",
                        "nameserver": [f"https://{LOOPBACK}:{upstream.server_address[1]}/old#Relay"],
                    },
                    "rules": ["MATCH,DIRECT"],
                }
                with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                    res = dns_query(dns_port, "forward.test.", "A", "tcp")
                results["doh-redirect-proxy-302"] = {"flags": res["flags"], "answers": res["answers"]}
            finally:
                socks.close()

        # 3. HTTP/3 DoH 307 redirect
        with (
            redirect_http_upstream(307) as backend,
            forwarder(h3_fixture, backend.server_address[1], cert, key) as h3_port,
        ):
            dns_port, = available_ports(1, udp=True)
            cfg = {
                "dns": {
                    "enable": True, "listen": f"{LOOPBACK}:{dns_port}",
                    "nameserver": [f"https://{LOOPBACK}:{h3_port}/old#h3=true"],
                },
                "rules": ["MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(cfg), dns_port, environment=env):
                time.sleep(0.15)
                res = dns_query(dns_port, "forward.test.", "A", "tcp")
            results["doh-redirect-h3-307"] = {"flags": res["flags"], "answers": res["answers"]}

        # 4. Proxy-provider dialing overrides (tfo, mptcp, interface-name, routing-mark, ip-version)
        dual_records = {
            ("v4.dual.test.", 1): (LOOPBACK, 60),
            ("v4.dual.test.", 28): ("::1", 60),
            ("v6.dual.test.", 1): (LOOPBACK, 60),
            ("v6.dual.test.", 28): ("::1", 60),
        }
        with (
            dual_stack_tagged_origins() as target_port,
            dns_upstream(lambda p, q, t: upstream_response(p, q, t, dual_records)) as dns_server,
        ):
            mixed, controller = available_ports(2, udp=True)
            cfg = {
                "mixed-port": mixed,
                "ipv6": True,
                "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "dns": {
                    "enable": True,
                    "ipv6": True,
                    "nameserver": [f"{LOOPBACK}:{dns_server.server_address[1]}"],
                },
                "proxy-providers": {
                    "direct-v4": {
                        "type": "inline",
                        "payload": [{"name": "DirV4", "type": "direct"}],
                        "override": {
                            "tfo": True, "mptcp": True, "interface-name": "lo",
                            "routing-mark": 666, "ip-version": "ipv4",
                        },
                    },
                    "direct-v6": {
                        "type": "inline",
                        "payload": [{"name": "DirV6", "type": "direct", "tfo": True, "mptcp": True}],
                        "override": {
                            "tfo": False, "mptcp": False, "ip-version": "ipv6",
                        },
                    },
                    "socks-dial": {
                        "type": "inline",
                        "payload": [{"name": "SocksSub", "type": "socks5", "server": LOOPBACK, "port": 1080}],
                        "override": {
                            "tfo": True, "mptcp": True, "routing-mark": 777, "ip-version": "ipv6",
                        },
                    },
                },
                "proxy-groups": [
                    {"name": "UseV4", "type": "select", "use": ["direct-v4"]},
                    {"name": "UseV6", "type": "select", "use": ["direct-v6"]},
                ],
                "rules": [
                    "DOMAIN,v4.dual.test,UseV4",
                    "DOMAIN,v6.dual.test,UseV6",
                    "MATCH,DIRECT",
                ],
            }
            with running_service(binary, json.dumps(cfg), mixed):
                wait_for_controller(controller)
                providers = controller_request(controller, "/providers/proxies")["body"]["providers"]

                def fields(provider_name):
                    node = providers[provider_name]["proxies"][0]
                    return {k: node.get(k) for k in ("tfo", "mptcp", "interface", "routing-mark")}

                results["provider-override-dialing-direct"] = fields("direct-v4")
                results["provider-override-dialing-reset"] = fields("direct-v6")
                results["provider-override-dialing-socks5"] = fields("socks-dial")
                results["provider-override-ip-version-ipv4"] = single_connect(mixed, "v4.dual.test", target_port)
                results["provider-override-ip-version-ipv6"] = single_connect(mixed, "v6.dual.test", target_port)

    return results
