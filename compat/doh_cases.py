from base64 import urlsafe_b64decode
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import select
import ssl
import subprocess
import tempfile
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from dns_cases import LOOPBACK, TIMEOUT, dns_config, dns_query, dns_upstream, upstream_response
from reload_cases import available_ports
from tls_fixtures import certificate_authority, issue_certificate
from vless_xhttp_h3_cases import forwarder


class DnsHttpUpstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(TIMEOUT)
        super().setup()

    def log_message(self, format, *args):
        pass

    def handle_one_request(self):
        # 转发器退出会中断空闲连接，已经开始处理请求的异常仍需报告。
        self.raw_requestline = None
        try:
            super().handle_one_request()
        except ConnectionResetError:
            if self.raw_requestline is not None:
                raise
            self.close_connection = True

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


@contextmanager
def h2_upstream(fixture, backend, certificate, key, *, bind=None):
    host, port = backend.server_address
    with (
        tempfile.NamedTemporaryFile() as log,
        subprocess.Popen(
            [fixture, f"{host}:{port}", certificate, key, *([bind] if bind else [])],
            stdout=subprocess.PIPE, stderr=log, text=True,
        ) as process,
    ):
        try:
            if not select.select([process.stdout], [], [], TIMEOUT)[0]:
                raise TimeoutError("DoH HTTP/2 fixture did not open its listening port")
            address = process.stdout.readline().strip()
            if not address:
                raise RuntimeError(f"DoH HTTP/2 fixture exited with {process.wait(timeout=TIMEOUT)}")
            yield int(address.rsplit(":", 1)[1])
        except Exception as error:
            error.add_note(Path(log.name).read_text(encoding="utf-8"))
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=TIMEOUT)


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


@contextmanager
def tls_upstream(protocol, fixture, certificate, key):
    """每个用例独占后端。旧进程退出后，转发器仍可能送达上一条请求的重试。"""
    if protocol == "h1":
        with http_upstream(certificate, key) as server:
            yield server, server.server_address[1]
    else:
        with http_upstream() as server, h2_upstream(fixture, server, certificate, key) as port:
            yield server, port


def exercise_doh_tls(binary, fixture, running_service, echo_origin, wait_for_forwarding):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, dns_upstream() as bootstrap:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        other = directory / "other-ca"
        other.mkdir()
        untrusted = certificate_authority(other)
        certificate, key = issue_certificate(
            directory, authority, "doh-tls",
            "subjectAltName=DNS:dial.test\nextendedKeyUsage=serverAuth\n",
        )
        with echo_origin() as ready:
            for label, protocol, host, path, fragment, trust in (
                ("h2", "h2", "dial.test", "/dns-query", "", authority),
                ("h2-status", "h2", "dial.test", "/status-error", "", authority),
                ("h2-body", "h2", "dial.test", "/invalid-body", "", authority),
                ("h2-name-cert-verify", "h2", LOOPBACK, "/dns-query", "#name-cert-verify=dial.test", authority),
                ("h2-skip-cert-verify", "h2", LOOPBACK, "/dns-query", "#DIRECT&skip-cert-verify=%74rue", untrusted),
                ("h2-name-precedence", "h2", LOOPBACK, "/dns-query", "#skip-cert-verify=true&name-cert-verify=other.test", authority),
                ("h1-name-cert-verify", "h1", LOOPBACK, "/dns-query", "#name-cert-verify=dial.test", authority),
                ("h1-skip-cert-verify", "h1", LOOPBACK, "/dns-query", "#skip-cert-verify=true", untrusted),
                ("h1-skip-cert-verify-false", "h1", LOOPBACK, "/dns-query", "#skip-cert-verify=false", untrusted),
            ):
                with tls_upstream(protocol, fixture, certificate, key) as (server, port):
                    bootstrap_key = ("udp", f"{host}.", 1)
                    before = bootstrap.queries[bootstrap_key]
                    with dns_config(server, True, transport="https") as (config, listen):
                        (proxy_port,) = available_ports(1)
                        numeric = f"https://{LOOPBACK}:{server.server_address[1]}"
                        config = config.replace(numeric, f"https://{host}:{port}{path}?discard=1{fragment}")
                        config += f"  default-nameserver: ['udp://{LOOPBACK}:{bootstrap.server_address[1]}']\n"
                        config = f"mixed-port: {proxy_port}\n{config}rules: ['MATCH,DIRECT']\n"
                        with running_service(
                            binary, config, proxy_port, environment={"SSL_CERT_FILE": str(trust[0])},
                        ):
                            wait_for_forwarding(proxy_port, "1.1", LOOPBACK, ready.server_address[1])
                            response = dns_query(listen, "forward.test.", "A", "tcp")
                    requests = server.requests[:]
                    results[f"doh-tls-{label}"] = {
                        "response": response,
                        "requests": [request for index, request in enumerate(requests)
                                     if request not in requests[:index]],
                        "bootstrap-used": bootstrap.queries[bootstrap_key] > before,
                    }
    return results


def exercise_doh_h3(binary, fixture, running_service, echo_origin, wait_for_forwarding):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        dns_upstream() as bootstrap,
        echo_origin() as ready,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        other = directory / "other-ca"
        other.mkdir()
        untrusted = certificate_authority(other)
        certificate, key = issue_certificate(
            directory, authority, "doh-h3",
            "subjectAltName=DNS:dial.test\nextendedKeyUsage=serverAuth\n",
        )
        for label, host, path, options, trust in (
            ("named-reuse", "dial.test", "/dns-query", "", authority),
            ("name-cert-verify", LOOPBACK, "/dns-query", "&name-cert-verify=dial.test", authority),
            ("skip-cert-verify", LOOPBACK, "/dns-query", "&DIRECT&skip-cert-verify=true", untrusted),
            ("name-precedence", LOOPBACK, "/dns-query", "&skip-cert-verify=true&name-cert-verify=other.test", authority),
            ("untrusted", "dial.test", "/dns-query", "", untrusted),
            ("status", "dial.test", "/status-error", "", authority),
            ("invalid-body", "dial.test", "/invalid-body", "", authority),
            ("numeric-bootstrap", "dial.test", "/dns-query", "", authority),
        ):
            with (
                tempfile.NamedTemporaryFile() as capture,
                http_upstream() as backend,
                forwarder(fixture, backend.server_address[1], certificate, key, capture=capture) as port,
            ):
                bootstrap_url = f"udp://{LOOPBACK}:{bootstrap.server_address[1]}"
                upstream_url = f"https://{host}:{port}{path}?discard=1#h3=true{options}"
                if label == "numeric-bootstrap":
                    bootstrap_url = f"https://{LOOPBACK}:{port}/bootstrap#h3=true&name-cert-verify=dial.test"
                kinds = ("A", "AAAA") if label == "named-reuse" else ("A",)
                with dns_config(backend, True, transport="https") as (config, listen):
                    (proxy_port,) = available_ports(1)
                    config = config.replace(f"https://{LOOPBACK}:{backend.server_address[1]}", upstream_url)
                    config += f"  default-nameserver: ['{bootstrap_url}']\n"
                    config = f"mixed-port: {proxy_port}\n{config}rules: ['MATCH,DIRECT']\n"
                    with running_service(
                        binary, config, proxy_port, environment={"SSL_CERT_FILE": str(trust[0])},
                    ):
                        wait_for_forwarding(proxy_port, "1.1", LOOPBACK, ready.server_address[1])
                        responses = [
                            dns_query(listen, "forward.test.", kind, "tcp", identifier=0x1357 + index)
                            for index, kind in enumerate(kinds)
                        ]
                requests = backend.requests[:]
                unique_requests = [request for index, request in enumerate(requests)
                                   if request not in requests[:index]]
                result = {
                    "responses": responses,
                    "requests": sorted(unique_requests, key=lambda request: request["path"]),
                }
                if label == "named-reuse":
                    result["connections"] = Path(capture.name).read_text(encoding="utf-8").count("xhttp-h3-accept")
                    result["queries"] = len(requests)
                results[f"doh-h3-{label}"] = result
    return results
