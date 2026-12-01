from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import socketserver
import ssl
import tempfile
from threading import Thread

from dns_cases import LOOPBACK, TcpUpstream, dns_config, dns_query, dns_upstream
from tls_fixtures import certificate_authority, issue_certificate


class IPv6TcpServer(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


@contextmanager
def tls_upstream(certificate, key, host=LOOPBACK):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server_type = IPv6TcpServer if ":" in host else socketserver.ThreadingTCPServer
    with server_type((host, 0), TcpUpstream) as upstream:
        upstream.daemon_threads = True
        upstream.socket = context.wrap_socket(upstream.socket, server_side=True)
        upstream.queries = Counter()
        worker = Thread(target=upstream.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield upstream
        finally:
            upstream.shutdown()
            worker.join()


def exercise_dot(binary, running_service, check_config):
    results = {}
    for name, server, bootstrap in (
        ("ipv4-default-port", "tls://127.0.0.1", ["127.0.0.1"]),
        ("ipv6-default-port", "tls://[::1]", ["127.0.0.1"]),
        ("omitted-bootstrap", "tls://dial.test:8853", None),
        ("named-upstream", "tls://dial.test:8853", ["udp://127.0.0.1:5300"]),
        ("named-bootstrap", "tls://dial.test:8853", ["tls://bootstrap.test:8853"]),
        ("empty-bootstrap", "tls://dial.test:8853", []),
        ("empty-bootstrap-with-ip", "tls://127.0.0.1", []),
    ):
        config = {"dns": {"enable": True, "nameserver": [server]}}
        if bootstrap is not None:
            config["dns"]["default-nameserver"] = bootstrap
        results[f"dot-config-{name}"] = check_config(binary, json.dumps(config))

    with tempfile.TemporaryDirectory() as temporary, dns_upstream() as bootstrap:
        directory = Path(temporary)
        other = directory / "other-ca"
        other.mkdir()
        authority = certificate_authority(directory)
        other_authority = certificate_authority(other)
        certificate, key = issue_certificate(
            directory, authority, "dot",
            "subjectAltName=DNS:dial.test,DNS:dial-v6.test,IP:127.0.0.1,IP:::1\n"
            "extendedKeyUsage=serverAuth\n",
        )
        with tls_upstream(certificate, key) as ipv4, tls_upstream(certificate, key, "::1") as ipv6:
            bootstrap_port = bootstrap.server_address[1]
            upstream_port = ipv4.server_address[1]
            plain_bootstrap = f"udp://{LOOPBACK}:{bootstrap_port}"
            secure_bootstrap = f"tls://{LOOPBACK}:{upstream_port}"
            for name, upstream, host, trust, nameserver, protocol in (
                ("trusted-ip", ipv4, LOOPBACK, authority, plain_bootstrap, "udp"),
                ("trusted-ipv6", ipv6, "[::1]", authority, plain_bootstrap, "udp"),
                ("trusted-host", ipv4, "dial.test", authority, plain_bootstrap, "tcp"),
                ("trusted-ipv6-host", ipv6, "dial-v6.test", authority, plain_bootstrap, "udp"),
                ("tls-bootstrap", ipv4, "dial.test", authority, secure_bootstrap, "udp"),
                ("missing-host", ipv4, "missing.test", authority, plain_bootstrap, "udp"),
                ("wrong-host", ipv4, "resolve-rule.test", authority, plain_bootstrap, "udp"),
                ("untrusted", ipv4, LOOPBACK, other_authority, plain_bootstrap, "udp"),
            ):
                query_key = ("tcp", "forward.test.", 1)
                before_query = upstream.queries[query_key]
                bootstrap_counter = upstream.queries if nameserver == secure_bootstrap else bootstrap.queries
                transport = "tcp" if nameserver == secure_bootstrap else "udp"
                bootstrap_key = (transport, f"{host}.", 28 if name == "trusted-ipv6-host" else 1)
                before_bootstrap = bootstrap_counter[bootstrap_key]
                with dns_config(upstream, True, transport="tls") as (config, port):
                    config = config.replace(f"tls://{LOOPBACK}:", f"tls://{host}:")
                    config += f"  default-nameserver: ['{nameserver}']\n"
                    environment = {"SSL_CERT_FILE": str(trust[0])}
                    with running_service(binary, config, port, environment=environment):
                        result = dns_query(port, "forward.test.", "A", protocol)
                        if name == "trusted-host":
                            previous = bootstrap_counter[bootstrap_key]
                            results["dot-bootstrap-cache"] = {
                                "response": dns_query(port, "forward.test.", "AAAA", protocol),
                                "reused-address": bootstrap_counter[bootstrap_key] == previous,
                            }
                results[f"dot-{name}"] = {
                    "response": result,
                    "received-by-tls-upstream": upstream.queries[query_key] > before_query,
                    "bootstrap-used": bootstrap_counter[bootstrap_key] > before_bootstrap,
                }
    return results
