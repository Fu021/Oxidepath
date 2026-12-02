from base64 import urlsafe_b64decode
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import tempfile
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from dns_cases import LOOPBACK, TIMEOUT, dns_config, dns_query, dns_upstream, upstream_response
from tls_fixtures import certificate_authority, issue_certificate


class DnsHttpUpstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(TIMEOUT)
        super().setup()

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        encoded = parse_qs(url.query)["dns"][0]
        request = urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        self.server.requests.append({
            "path": url.path,
            "id": int.from_bytes(request[:2], "big"),
            "accept": self.headers.get("Accept"),
            "only-dns-query-parameter": url.query == f"dns={encoded}",
        })
        if url.path == "/status-error":
            status, body = 503, b"unavailable"
        elif url.path == "/invalid-body":
            status, body = 200, b"invalid DNS message"
        else:
            status = 200
            body = upstream_response(request, self.server.queries, "http")
        self.send_response(status)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def http_upstream(certificate=None, key=None):
    with ThreadingHTTPServer((LOOPBACK, 0), DnsHttpUpstream) as upstream:
        if certificate is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate, key)
            upstream.socket = context.wrap_socket(upstream.socket, server_side=True)
        upstream.requests = []
        upstream.queries = Counter()
        worker = Thread(target=upstream.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield upstream
        finally:
            upstream.shutdown()
            worker.join()


def exercise_doh(binary, running_service, check_config):
    results = {}
    for name, upstream, bootstrap in (
        ("https-default-port", "https://127.0.0.1/dns-query", ["127.0.0.1"]),
        ("http-default-port", "http://127.0.0.1/dns-query", ["127.0.0.1"]),
        ("named-upstream", "https://dial.test/dns-query", ["127.0.0.1"]),
        ("numeric-https-bootstrap", "tls://dial.test", ["https://127.0.0.1/dns-query"]),
        ("named-https-bootstrap", "tls://dial.test", ["https://bootstrap.test/dns-query"]),
    ):
        config = {"dns": {"enable": True, "nameserver": [upstream], "default-nameserver": bootstrap}}
        results[f"doh-config-{name}"] = check_config(binary, json.dumps(config))

    with tempfile.TemporaryDirectory() as temporary, dns_upstream() as bootstrap:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        other = directory / "other-ca"
        other.mkdir()
        untrusted = certificate_authority(other)
        certificate, key = issue_certificate(
            directory, authority, "doh",
            "subjectAltName=DNS:dial.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        with http_upstream() as plain, http_upstream(certificate, key) as secure:
            plain_bootstrap = f"udp://{LOOPBACK}:{bootstrap.server_address[1]}"
            secure_bootstrap = f"https://{LOOPBACK}:{secure.server_address[1]}/bootstrap"
            for name, upstream, scheme, host, path, nameserver, protocol in (
                ("plain-ip", plain, "http", LOOPBACK, "/dns-query", plain_bootstrap, "udp"),
                ("trusted-ip", secure, "https", LOOPBACK, "/dns-query", plain_bootstrap, "udp"),
                ("trusted-host", secure, "https", "dial.test", "/custom?old=query", plain_bootstrap, "tcp"),
                ("https-bootstrap", secure, "https", "dial.test", "/dns-query", secure_bootstrap, "udp"),
                ("wrong-host", secure, "https", "resolve-rule.test", "/dns-query", plain_bootstrap, "udp"),
                ("untrusted", secure, "https", LOOPBACK, "/dns-query", plain_bootstrap, "udp"),
                ("status-error", secure, "https", LOOPBACK, "/status-error", plain_bootstrap, "udp"),
                ("invalid-body", secure, "https", LOOPBACK, "/invalid-body", plain_bootstrap, "udp"),
            ):
                start = len(upstream.requests)
                query_key = ("udp", f"{host}.", 1)
                before_bootstrap = bootstrap.queries[query_key]
                with dns_config(upstream, True, transport=scheme) as (config, port):
                    suffix = upstream.server_address[1]
                    config = config.replace(f"{scheme}://{LOOPBACK}:{suffix}", f"{scheme}://{host}:{suffix}{path}")
                    config += f"  default-nameserver: ['{nameserver}']\n"
                    trust = untrusted if name == "untrusted" else authority
                    environment = {"SSL_CERT_FILE": str(trust[0])}
                    with running_service(binary, config, port, environment=environment):
                        response = dns_query(port, "forward.test.", "A", protocol)
                requests = upstream.requests[start:]
                if name in ("https-bootstrap", "status-error", "invalid-body"):
                    requests = [request for index, request in enumerate(requests)
                                if request not in requests[:index]]
                results[f"doh-{name}"] = {
                    "response": response,
                    "requests": requests,
                    "udp-bootstrap-used": bootstrap.queries[query_key] > before_bootstrap,
                }
    return results
