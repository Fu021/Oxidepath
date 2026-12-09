import base64
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import queue
import socketserver
import ssl
import tempfile
import threading

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import dropped, udp_socket, wait_for_udp


PAYLOAD = b"oxidepath\x00\xff\r\n"
PREFACE = b"\xffupstream\x00"


class HttpUpstream(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        line = self.rfile.readline()
        if not line:
            return
        method, target, version = line.decode().strip().split(" ")
        headers = {}
        while (line := self.rfile.readline()) != b"\r\n":
            name, value = line.decode().rstrip("\r\n").split(":", 1)
            headers[name] = value.strip()
        self.server.requests.put({
            "method": method, "target": target, "version": version, "headers": headers,
            "sni": getattr(self.connection, "observed_server_name", None),
        })
        response = self.server.responses.get(target, self.server.response)
        self.wfile.write(response)
        if response.endswith(PREFACE):
            try:
                while data := self.rfile.read1(65536):
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass


@contextmanager
def http_upstream(tls_context=None, *, host=LOOPBACK):
    with socketserver.ThreadingTCPServer((host, 0), HttpUpstream) as server:
        server.daemon_threads = True
        server.requests = queue.Queue()
        server.response = b"HTTP/1.1 200 OK\r\nX-Upstream: ready\r\n\r\n" + PREFACE
        server.responses = {}
        if tls_context is not None:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def definition(upstream, name="Web Relay", **options):
    return {
        "name": name, "type": "http", "server": LOOPBACK, "port": upstream.server_address[1],
    } | options


def exercise_http_outbound(
    binary, running_service, echo_origin, wait_for_forwarding, probe, open_local,
    socks_request, socks_address, check_config,
):
    proxy, controller = available_ports(2)
    with (
        http_upstream() as upstream, echo_origin() as ready,
        udp_socket() as udp_origin, udp_socket() as global_ipv4, udp_socket("::1") as global_ipv6,
    ):
        ready_port = ready.server_address[1]
        udp_port = udp_origin.getsockname()[1]
        proxy_definitions = [
            definition(upstream),
            definition(upstream, "Override", username="üser", password="p:a", headers={
                "User-Agent": "contact-test", "Host": "proxy-host.test",
                "Proxy-Connection": "close", "X-Test": "custom",
                "Proxy-Authorization": "Basic wrong",
            }),
            definition(upstream, "Custom Auth", username="without-password", headers={
                "Proxy-Authorization": "Bearer other",
            }),
        ]
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nproxies: {json.dumps(proxy_definitions, ensure_ascii=False)}\n"
            "proxy-groups: [{name: Out, type: select, proxies: [Web Relay, DIRECT]}]\n"
            "hosts: {static.http.test: 127.0.0.1}\n"
            f"rules: ['DST-PORT,{ready_port},DIRECT', 'DST-PORT,{udp_port},Web Relay',"
            " 'DOMAIN,override.test,Override', 'DOMAIN,custom-auth.test,Custom Auth',"
            " 'MATCH,Out', 'MATCH,DIRECT']\n"
        )
        results = {
            "http-outbound-config": check_config(binary, config),
            "http-outbound-duplicate-type-name": check_config(
                binary, f"proxies: {json.dumps([proxy_definitions[0], proxy_definitions[0] | {'type': 'socks5'}])}\n"
            ),
        }
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            for label, host, protocol, authority in (
                ("ipv4", LOOPBACK, "socks5", "127.0.0.1:10055"),
                ("ipv6", "::1", "socks5", "[::1]:10055"),
                ("domain", "through.http.test", "1.1", "through.http.test:10055"),
                ("hosts", "static.http.test", "socks5", "127.0.0.1:10055"),
                ("override", "override.test", "socks5", "override.test:10055"),
                ("custom-auth", "custom-auth.test", "1.1", "custom-auth.test:10055"),
            ):
                response = probe(proxy, host, 10055, protocol, "DIRECT")
                observed = upstream.requests.get(timeout=TIMEOUT)
                headers = observed.pop("headers")
                authorization = headers.pop("Proxy-Authorization", None)
                expected_auth = "Basic " + base64.b64encode("üser:p:a".encode()).decode()
                results[f"http-outbound-{label}"] = {
                    "authority": observed.pop("target") == authority, **observed,
                    "headers": headers, "basic-auth": authorization == expected_auth,
                    "custom-auth": authorization == "Bearer other", "no-auth": authorization is None,
                    "early-payload-and-echo": response["payload"] == (PREFACE + PAYLOAD).hex(),
                }
            listing = request(controller, "/proxies")["body"]["proxies"]
            view = request(controller, "/proxies/Web%20Relay")["body"]
            results["http-outbound-inventory"] = {
                "name": view["name"], "type": view["type"], "udp": view["udp"], "alive": view["alive"],
                "id-matches-list": bool(view["id"]) and view["id"] == listing["Web Relay"]["id"],
                "group-udp": listing["Out"]["udp"],
            }
            with open_local(proxy) as client, client.makefile("rb") as stream:
                socks_request(client, stream, 1, "tracked.http.test", 10055, b"active")
                assert stream.read(len(PREFACE) + 6) == PREFACE + b"active"
                state = wait_snapshot(controller, lambda snapshot: any(
                    entry["metadata"]["host"] == "tracked.http.test" for entry in snapshot["connections"] or []
                ))
                entry = next(
                    entry for entry in state["connections"] if entry["metadata"]["host"] == "tracked.http.test"
                )
                results["http-outbound-connection"] = {
                    "chains": entry["chains"], "providerChains": entry["providerChains"],
                    "destination": entry["metadata"]["destinationIP"],
                    "remote": entry["metadata"]["remoteDestination"], "rule": entry["rule"],
                }
                upstream.requests.get(timeout=TIMEOUT)

            for label, raw_response in (
                ("http10", b"HTTP/1.0 200 OK\r\n\r\n" + PREFACE),
                ("201", b"HTTP/1.1 201 Created\r\n\r\n" + PREFACE),
                ("407", b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n" + PREFACE),
                ("405", b"HTTP/1.1 405 Method Not Allowed\r\n\r\n" + PREFACE),
                ("502", b"HTTP/1.1 502 Bad Gateway\r\n\r\n" + PREFACE),
                ("malformed", b"not a response\r\n\r\n" + PREFACE),
                ("incomplete", b"HTTP/1.1 200 OK\r\nX-Missing:"),
            ):
                host = f"response-{label}.http.test"
                upstream.responses[f"{host}:10055"] = raw_response
                response = probe(proxy, host, 10055, "socks5", "REJECT")
                results[f"http-outbound-response-{label}"] = response["payload"]
                upstream.requests.get(timeout=TIMEOUT)

            while not upstream.requests.empty():
                upstream.requests.get_nowait()
            with udp_socket() as udp_client:
                direct = socks_address(LOOPBACK, udp_port)
                wait_for_udp(udp_client, proxy, udp_origin, direct)
            results["http-outbound-udp-rule-fallback"] = upstream.requests.empty()
            results["http-outbound-global-selection"] = request(
                controller, "/proxies/GLOBAL", "PUT", value={"name": "Web Relay"}
            )
            results["http-outbound-global-mode"] = request(
                controller, "/configs", "PATCH", value={"mode": "global"}
            )
            for label, destination in (
                ("ipv4", global_ipv4),
                ("ipv6", global_ipv6),
            ):
                with udp_socket() as udp_client:
                    host, port = destination.getsockname()[:2]
                    address = socks_address(host, port)
                    results[f"http-outbound-global-udp-{label}"] = dropped(
                        udp_client, proxy, destination, address
                    ) and upstream.requests.empty()
    return results


def exercise_http_outbound_tls(
    binary, running_service, echo_origin, wait_for_forwarding, probe, check_config,
):
    with tempfile.TemporaryDirectory() as temporary, echo_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "web-proxy",
            "subjectAltName=DNS:proxy.test\nextendedKeyUsage=serverAuth\n",
        )
        client_certificate, client_key = issue_certificate(
            directory, authority, "web-client", "extendedKeyUsage=clientAuth\n",
        )
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest()
        trusted = {"SSL_CERT_FILE": str(authority[0])}

        def record_sni(connection, name, _):
            connection.observed_server_name = name

        def server_context(mutual=False):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate, key)
            context.set_servername_callback(record_sni)
            if mutual:
                context.load_verify_locations(cafile=authority[0])
                context.verify_mode = ssl.CERT_REQUIRED
            return context

        def configuration(upstream, **options):
            proxy, = available_ports(1)
            options = {"tls": True} | options
            selected = definition(upstream, "Secure Web", **options)
            return (
                f"mixed-port: {proxy}\nproxies: {json.dumps([selected])}\n"
                f"rules: ['DST-PORT,{ready.server_address[1]},DIRECT', 'MATCH,Secure Web']\n",
                proxy,
            )

        def connect(upstream, options, environment, files=None):
            contents, proxy = configuration(upstream, **options)
            with running_service(binary, contents, proxy, files=files, environment=environment):
                wait_for_forwarding(proxy, "1.1", LOOPBACK, ready.server_address[1])
                response = probe(proxy, "tunneled.http.test", 10055, "1.1", "REJECT")
            observed = upstream.requests.get_nowait() if not upstream.requests.empty() else None
            return {
                "echoed": response["payload"] == (PREFACE + PAYLOAD).hex(),
                "request": observed is not None, "sni": observed["sni"] if observed else None,
            }

        results = {}
        with http_upstream(tls_context=server_context()) as upstream:
            results["http-outbound-tls-invalid-fingerprint"] = check_config(
                binary, configuration(upstream, fingerprint="not-a-fingerprint")[0]
            )
            results["http-outbound-tls-missing-key"] = check_config(
                binary, configuration(upstream, certificate="client.pem")[0]
            )
            for label, options, environment in (
                ("untrusted", {"sni": "proxy.test"}, {}),
                ("wrong-name", {}, trusted),
                ("sni", {"sni": "proxy.test"}, trusted),
                ("name-verify", {"sni": "sni.test", "name-cert-verify": "proxy.test"}, trusted),
                ("skip", {"skip-cert-verify": True}, {}),
                ("pin", {"fingerprint": fingerprint, "sni": "proxy.test"}, {}),
                ("wrong-pin", {"fingerprint": "00" * 32, "skip-cert-verify": True}, trusted),
            ):
                results[f"http-outbound-tls-{label}"] = connect(upstream, options, environment)

        with http_upstream(tls_context=server_context(mutual=True)) as upstream:
            options = {"sni": "proxy.test"}
            results["http-outbound-tls-mutual-missing-client"] = connect(upstream, options, trusted)
            files = {"client.pem": client_certificate.read_bytes(), "client.key": client_key.read_bytes()}
            results["http-outbound-tls-mutual-files"] = connect(
                upstream, options | {"certificate": "client.pem", "private-key": "client.key"}, trusted, files,
            )
            results["http-outbound-tls-mutual-inline"] = connect(
                upstream, options | {
                    "certificate": client_certificate.read_text(), "private-key": client_key.read_text(),
                }, trusted,
            )
        return results
