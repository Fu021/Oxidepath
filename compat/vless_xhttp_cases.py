import json
import re
from queue import Empty
import select
import socket
import ssl
from socketserver import BaseRequestHandler
from urllib.parse import parse_qs, urlsplit

from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import forward_relay
from reality_cases import COVER_NAME, SHORT_ID, cover_site, keypair
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from trojan_transport_cases import rejected
from udp_cases import round_trip, udp_socket
from vmess_cases import UUID


TARGET = "xhttp-origin.invalid"
PATH = "/compat/xhttp"
PAYLOAD = b"xhttp interoperability" * 4096
SERVER_ENV = {"DISABLE_LOOPBACK_DETECTOR": "true"}


def exercise_vless_xhttp(binary, reference, running_service, check_config, socks_address):
    results = {}
    private, public = keypair()
    with (
        cover_site() as (cover, authority, certificate, key), stream_origin() as target,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as first,
        udp_socket(timeout=TIMEOUT) as second,
    ):
        trust = {"SSL_CERT_FILE": str(authority)}
        for security in ("plain", "tls", "reality"):
            upstream, proxy, upstream_ready = available_ports(3, udp=True)
            listener = {
                "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
                "users": [{"uuid": UUID}],
                "xhttp-config": {"mode": "auto", "path": PATH, "host": COVER_NAME},
            }
            node = {
                "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
                "uuid": UUID, "network": "xhttp", "udp": True,
                "tls": security != "plain", "servername": COVER_NAME,
            }
            if security == "reality":
                listener["reality-config"] = {
                    "dest": f"{LOOPBACK}:{cover.server_address[1]}", "private-key": private,
                    "short-id": [SHORT_ID], "server-names": [COVER_NAME],
                }
                node |= {
                    "client-fingerprint": "chrome",
                    "reality-opts": {"public-key": public, "short-id": SHORT_ID},
                }
            elif security == "tls":
                listener |= {"certificate": certificate.read_text(), "private-key": key.read_text()}
            else:
                listener["allow-insecure"] = True
            server = {
                "listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                "mixed-port": upstream_ready,
            }
            client = {"mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
            with running_service(
                reference, json.dumps(server), upstream, environment=SERVER_ENV,
            ):
                # The reference opens named listeners before its tunnel starts forwarding.
                wait_for_stream(upstream_ready, ready)
                for http in ("h2", "http/1.1"):
                    for mode in ("auto", "stream-one", "stream-up", "packet-up"):
                        options = {
                            "mode": mode, "path": PATH, "host": COVER_NAME,
                            "sc-max-each-post-bytes": 16384, "sc-min-posts-interval-ms": "1",
                        }
                        selected = node | {"alpn": [http], "xhttp-opts": options}
                        config = client | {"proxies": [selected]}
                        prefix = f"vless-xhttp-{security}-{http}-{mode}"
                        with running_service(binary, json.dumps(config), proxy, environment=trust):
                            wait_for_stream(proxy, ready)
                            results[f"{prefix}-tcp"] = stream_probe(proxy, TARGET, target, PAYLOAD)
                            with udp_socket() as sender:
                                for origin in (first, second):
                                    address = socks_address(*origin.getsockname())
                                    round_trip(sender, proxy, origin, address, address)
                            results[f"{prefix}-udp"] = True
                if security == "tls":
                    for label, options in (
                        ("wrong-path", {"path": "/other"}),
                        ("wrong-host", {"host": "wrong.invalid"}),
                    ):
                        settings = {"mode": "stream-one", "path": PATH, "host": COVER_NAME} | options
                        config = client | {"proxies": [node | {"alpn": ["h2"], "xhttp-opts": settings}]}
                        with running_service(binary, json.dumps(config), proxy, environment=trust):
                            wait_for_stream(proxy, ready)
                            results[f"vless-xhttp-{label}-rejected"] = rejected(proxy, TARGET, target)
    for name, options in (
        ("unknown-mode", {"mode": "invalid"}),
        ("invalid-padding-range", {"x-padding-bytes": "not-a-range"}),
        ("invalid-uplink-data-placement", {"uplink-data-placement": "invalid"}),
        ("invalid-session-length", {"session-length": "not-a-range"}),
        ("invalid-post-bytes", {"sc-max-each-post-bytes": "not-a-range"}),
        ("zero-post-interval", {"sc-min-posts-interval-ms": "0"}),
        ("empty-options", {}),
    ):
        node = {
            "name": "Relay", "type": "vless", "server": LOOPBACK, "port": 443,
            "uuid": UUID, "network": "xhttp", "xhttp-opts": options,
        }
        results[f"vless-xhttp-config-{name}"] = check_config(binary, json.dumps({"proxies": [node]}))
    results.update(exercise_http1_requests(binary, reference, running_service))
    results.update(exercise_browser_headers(binary, reference, running_service))
    results.update(exercise_custom_layout(binary, reference, running_service, check_config, socks_address))
    results.update(exercise_download_settings(binary, reference, running_service, check_config, socks_address))
    return results


def exercise_download_settings(binary, reference, running_service, check_config, socks_address):
    results = {}
    with (
        cover_site() as (_, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as echo,
        forward_relay(HttpTap) as upload, forward_relay(HttpTap) as download,
    ):
        upstream, proxy, upstream_ready = available_ports(3, udp=True)
        upload.upstream = download.upstream = upstream
        download.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        download.tls_context.load_cert_chain(certificate, key)
        download.tls_context.set_alpn_protocols(["http/1.1"])
        upload.inspect = download.inspect = "x-split-test"
        listener = {
            "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID}], "allow-insecure": True,
            "xhttp-config": {"mode": "auto", "path": PATH, "x-padding-bytes": "32"},
        }
        server = {
            "listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
            "mixed-port": upstream_ready,
        }
        node = {
            "name": "Relay", "type": "vless", "server": LOOPBACK,
            "port": upload.server_address[1], "uuid": UUID, "network": "xhttp",
            "udp": True, "alpn": ["http/1.1"],
        }
        client = {"mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
        options = {
            "path": PATH, "host": "upload.test", "x-padding-bytes": "32",
            "headers": {"X-Split-Test": "up"}, "sc-min-posts-interval-ms": "1",
            "download-settings": {
                "port": download.server_address[1], "tls": True, "servername": COVER_NAME,
                "host": "download.test", "headers": {"X-Split-Test": "down"},
            },
        }
        trust = {"SSL_CERT_FILE": str(authority)}
        with running_service(reference, json.dumps(server), upstream, environment=SERVER_ENV):
            wait_for_stream(upstream_ready, ready)
            for mode in ("auto", "stream-up", "packet-up"):
                config = client | {"proxies": [node | {"xhttp-opts": options | {"mode": mode}}]}
                prefix = f"vless-xhttp-download-{mode}"
                with running_service(binary, json.dumps(config), proxy, environment=trust):
                    wait_for_stream(proxy, ready)
                    results[f"{prefix}-tcp"] = stream_probe(proxy, TARGET, origin, b"split XHTTP")
                    up = upload.requests.get(timeout=TIMEOUT)
                    down = download.requests.get(timeout=TIMEOUT)
                    results[f"{prefix}-wires"] = [
                        [record[name] for name in ("method", "host", "header", "tls")]
                        for record in (up, down)
                    ]
                    with udp_socket() as sender:
                        target = socks_address(*echo.getsockname())
                        round_trip(sender, proxy, echo, target, target)
                    results[f"{prefix}-udp"] = True
                for relay in (upload, download):
                    try:
                        while True:
                            relay.requests.get_nowait()
                    except Empty:
                        pass
            for label, upload_options, download_options in (
                ("h2-up", {"port": upstream, "alpn": ["h2"]}, {"alpn": ["http/1.1"]}),
                ("h2-down", {}, {"port": upstream, "alpn": ["h2"], "tls": False}),
            ):
                override = options["download-settings"] | download_options
                settings = options | {"mode": "stream-up", "download-settings": override}
                selected = node | upload_options | {"xhttp-opts": settings}
                config = client | {"proxies": [selected]}
                prefix = f"vless-xhttp-download-{label}"
                with running_service(binary, json.dumps(config), proxy, environment=trust):
                    wait_for_stream(proxy, ready)
                    results[f"{prefix}-tcp"] = stream_probe(proxy, TARGET, origin, b"mixed HTTP XHTTP")
                    with udp_socket() as sender:
                        target = socks_address(*echo.getsockname())
                        round_trip(sender, proxy, echo, target, target)
                    results[f"{prefix}-udp"] = True
            for label, settings in (
                ("wrong-sni", {"servername": "wrong.invalid"}),
                ("wrong-path", {"path": "/wrong-xhttp-path"}),
            ):
                override = options["download-settings"] | settings
                config = client | {"proxies": [
                    node | {"xhttp-opts": options | {"mode": "stream-up", "download-settings": override}},
                ]}
                with running_service(binary, json.dumps(config), proxy, environment=trust):
                    wait_for_stream(proxy, ready)
                    results[f"vless-xhttp-download-{label}"] = rejected(proxy, TARGET, origin)
        config = client | {"proxies": [node | {"xhttp-opts": options | {"mode": "stream-one"}}]}
        results["vless-xhttp-download-stream-one-config"] = check_config(binary, json.dumps(config))
    return results


def exercise_custom_layout(binary, reference, running_service, check_config, socks_address):
    results = {}
    layouts = (
        ("headers", {
            "session-placement": "header", "session-key": "X-Flow-ID",
            "seq-placement": "header", "seq-key": "X-Order",
            "uplink-data-placement": "header", "uplink-data-key": "X-Blob",
            "uplink-chunk-size": "256", "x-padding-placement": "header",
            "x-padding-header": "X-Pad", "x-padding-method": "repeat-x",
            "session-table": "Base62", "session-length": "20",
        }),
        ("cookies", {
            "session-placement": "cookie", "session-key": "flow_id",
            "seq-placement": "cookie", "seq-key": "order",
            "uplink-data-placement": "cookie", "uplink-data-key": "blob",
            "uplink-chunk-size": "256", "x-padding-placement": "cookie",
            "x-padding-key": "padding", "session-table": "uuid",
        }),
        ("query", {
            "session-placement": "query", "session-key": "flow",
            "seq-placement": "query", "seq-key": "order",
            "x-padding-placement": "query", "x-padding-key": "padding",
            "x-padding-method": "tokenish", "session-table": "hex",
            "session-length": "20",
        }),
        ("query-in-header", {
            "session-placement": "header", "seq-placement": "query",
            "x-padding-placement": "queryInHeader", "x-padding-header": "X-Pad",
            "x-padding-key": "padding",
        }),
    )
    with (
        cover_site() as (_, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as echo,
    ):
        server_port, proxy_port, server_ready = available_ports(3, udp=True)
        node = {
            "type": "vless", "server": LOOPBACK, "port": server_port, "uuid": UUID,
            "network": "xhttp", "udp": True, "name": "Relay", "servername": COVER_NAME, "tls": True,
        }
        client = {"mixed-port": proxy_port, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
        for label, layout in layouts:
            options = {
                "mode": "packet-up", "path": PATH, "host": COVER_NAME,
                "x-padding-bytes": "64", "x-padding-obfs-mode": True,
                "sc-max-each-post-bytes": "1024", "sc-min-posts-interval-ms": "1",
                "uplink-http-method": "PUT",
            } | layout
            listener = {
                "name": "Server", "type": "vless", "listen": LOOPBACK, "port": server_port,
                "users": [{"uuid": UUID}], "certificate": certificate.read_text(),
                "private-key": key.read_text(), "xhttp-config": options,
            }
            server = {
                "listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                "mixed-port": server_ready,
            }
            with running_service(reference, json.dumps(server), server_port, environment=SERVER_ENV):
                wait_for_stream(server_ready, ready)
                for http in ("h2", "http/1.1"):
                    config = client | {"proxies": [node | {"alpn": [http], "xhttp-opts": options}]}
                    prefix = f"vless-xhttp-layout-{label}-{http}"
                    configuration = json.dumps(config)
                    trust = {"SSL_CERT_FILE": str(authority)}
                    with running_service(binary, configuration, proxy_port, environment=trust):
                        wait_for_stream(proxy_port, ready)
                        if not stream_probe(proxy_port, TARGET, origin, b"xhttp custom layout" * 256):
                            raise AssertionError(f"{prefix}-tcp did not echo the complete payload")
                        results[f"{prefix}-tcp"] = True
                    with running_service(binary, configuration, proxy_port, environment=trust):
                        wait_for_stream(proxy_port, ready)
                        with udp_socket() as sender:
                            target = socks_address(*echo.getsockname())
                            try:
                                round_trip(sender, proxy_port, echo, target, target)
                            except (AssertionError, OSError) as error:
                                raise AssertionError(f"{prefix}-udp failed") from error
                        results[f"{prefix}-udp"] = True
    node = {"type": "vless", "name": "Relay", "server": LOOPBACK, "port": 443,
            "uuid": UUID, "network": "xhttp"}
    for label, options in (
        ("small-table", {"session-table": "ab", "session-length": "5"}),
        ("invalid-length", {"session-table": "hex", "session-length": "bad"}),
        ("invalid-utf8-table", {"session-table": "中文", "session-length": "20"}),
        ("valid-table", {"session-table": "hex", "session-length": "20"}),
        ("ignored-length", {"session-table": "uuid", "session-length": "bad"}),
    ):
        results[f"vless-xhttp-layout-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [node | {"xhttp-opts": options}]}),
        )
    return results


class HttpTap(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            if context := getattr(self.server, "tls_context", None):
                self.request = context.wrap_socket(self.request, server_side=True)
            with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
                data = bytearray()
                while b"\r\n\r\n" not in data:
                    more = self.request.recv(4096)
                    if not more:
                        return
                    data.extend(more)
                start, *rest = bytes(data).split(b"\r\n\r\n", 1)[0].decode("ascii").split("\r\n")
                method, resource, version = start.split(" ")
                headers = {key.lower(): value.strip() for key, value in (
                    line.split(":", 1) for line in rest
                )}
                path = urlsplit(resource).path
                suffix = path.removeprefix(PATH + "/")
                fields = suffix.strip("/").split("/") if suffix else []
                padding = parse_qs(urlsplit(headers.get("referer", "")).query).get("x_padding", [""])[0]
                record = {
                    "method": method, "version": version, "host": headers["host"],
                    "path-template": ["session", *fields[1:]] if fields else [],
                    "content-type": headers.get("content-type"),
                    "framing": headers.get("transfer-encoding") or (
                        "length" if "content-length" in headers else None
                    ),
                    "padding-length": len(padding),
                }
                if name := getattr(self.server, "inspect", None):
                    record.update(header=headers.get(name), tls=bool(context))
                if getattr(self.server, "browser", False):
                    record["browser"] = browser_headers(headers)
                self.server.requests.put(record)
                upstream.sendall(data)
                peers = {self.request: upstream, upstream: self.request}
                while peers:
                    readable, _, _ = select.select(peers, [], [], TIMEOUT)
                    if not readable:
                        return
                    for source in readable:
                        payload = source.recv(65536)
                        if payload:
                            peers[source].sendall(payload)
                        else:
                            peers.pop(source).shutdown(socket.SHUT_WR)
        except OSError:
            return
        finally:
            if isinstance(self.request, ssl.SSLSocket):
                self.request.close()


def exercise_http1_requests(binary, reference, running_service):
    results = {}
    with stream_origin() as origin, stream_origin() as ready:
        host = "xhttp-wire.test"
        upstream, proxy, upstream_ready = available_ports(3, udp=True)
        listener = {
            "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID}], "allow-insecure": True,
            "xhttp-config": {"mode": "auto", "host": host, "path": PATH, "x-padding-bytes": "32"},
        }
        server = {
            "listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
            "mixed-port": upstream_ready,
        }
        with running_service(reference, json.dumps(server), upstream, environment=SERVER_ENV):
            wait_for_stream(upstream_ready, ready)
            for mode in ("stream-one", "stream-up", "packet-up"):
                for no_grpc in (False, True):
                    with forward_relay(HttpTap) as wire:
                        wire.upstream = upstream
                        node = {
                            "name": "Relay", "type": "vless", "server": LOOPBACK,
                            "port": wire.server_address[1], "uuid": UUID, "network": "xhttp",
                            "alpn": ["http/1.1"],
                            "xhttp-opts": {
                                "mode": mode, "path": PATH, "host": host, "x-padding-bytes": "32",
                                "no-grpc-header": no_grpc,
                            },
                        }
                        config = {
                            "mixed-port": proxy, "proxies": [node],
                            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                        }
                        with running_service(binary, json.dumps(config), proxy):
                            wait_for_stream(proxy, ready)
                            assert stream_probe(proxy, TARGET, origin, b"xhttp request")
                            requests = {}
                            while len(requests) < (1 if mode == "stream-one" else 2):
                                request = wire.requests.get(timeout=TIMEOUT)
                                requests.setdefault(request["method"], request)
                            label = f"{mode}-{'no-grpc' if no_grpc else 'default'}"
                            results[f"vless-xhttp-wire-{label}"] = requests
    return results


BROWSER_HEADERS = (
    "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "dnt",
    "accept-language", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-site", "priority",
    "cache-control", "pragma", "accept",
)


def browser_headers(headers):
    """Browser headers with version numbers masked: mihomo draws them per process."""
    record = {name: headers.get(name) for name in BROWSER_HEADERS}
    if agent := record["user-agent"]:
        record["user-agent"] = re.sub(r"\d+", "N", agent)
        versions = set(re.findall(r"(?:Chrome|Edg|Firefox|rv:)/?(\d+)", agent))
        if hints := record["sec-ch-ua"]:
            brands = re.findall(r'"([^"]+)";v="(\d+)"', hints)
            # The GREASE brand and the brand order derive from the major version.
            record["sec-ch-ua"] = sorted(
                "Not-A-Brand" if name.startswith("Not") else f"{name}/N" for name, _ in brands
            )
            versions |= {version for name, version in brands if not name.startswith("Not")}
        record["one-version"] = len(versions) <= 1
    return record


def exercise_browser_headers(binary, reference, running_service):
    """Requests mihomo's XHTTP client dresses as a browser `fetch()` unless given a custom agent."""
    results = {}
    with stream_origin() as origin, stream_origin() as ready:
        host = "xhttp-browser.test"
        upstream, proxy, upstream_ready = available_ports(3, udp=True)
        listener = {
            "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID}], "allow-insecure": True,
            "xhttp-config": {"mode": "auto", "host": host, "path": PATH},
        }
        server = {
            "listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
            "mixed-port": upstream_ready,
        }
        with running_service(reference, json.dumps(server), upstream, environment=SERVER_ENV):
            wait_for_stream(upstream_ready, ready)
            for label, headers in (
                ("default", {}), ("chrome", {"User-Agent": "chrome"}),
                ("edge", {"user-agent": "edge"}), ("firefox", {"User-Agent": "firefox"}),
                ("safari", {"User-Agent": "safari"}), ("curl", {"User-Agent": "curl"}),
                ("golang", {"User-Agent": "golang"}), ("custom", {"User-Agent": "custom/1"}),
                ("empty", {"User-Agent": ""}),
                ("overrides", {"Accept": "text/plain", "Cache-Control": "max-age=5", "Priority": "u=2"}),
            ):
                with forward_relay(HttpTap) as wire:
                    wire.upstream, wire.browser = upstream, True
                    node = {
                        "name": "Relay", "type": "vless", "server": LOOPBACK,
                        "port": wire.server_address[1], "uuid": UUID, "network": "xhttp",
                        "alpn": ["http/1.1"],
                        "xhttp-opts": {"mode": "stream-up", "path": PATH, "host": host, "headers": headers},
                    }
                    config = {
                        "mixed-port": proxy, "proxies": [node],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    with running_service(binary, json.dumps(config), proxy):
                        wait_for_stream(proxy, ready)
                        assert stream_probe(proxy, TARGET, origin, b"xhttp browser")
                        requests = {}
                        while len(requests) < 2:
                            request = wire.requests.get(timeout=TIMEOUT)
                            requests.setdefault(request["method"], request["browser"])
                        results[f"vless-xhttp-browser-{label}"] = requests
    return results
