import json
import socket
import socketserver
import tempfile
from pathlib import Path

from anytls_cases import PASSWORD
from dns_cases import LOOPBACK, TIMEOUT, dns_query, dns_upstream
from doh_cases import h2_upstream, http_upstream
from dot_cases import tls_upstream
from http_inbound_cases import forward_relay, relay
from reload_cases import available_ports
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket, wait_for_udp


class DnsConnectRelay(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        line = self.rfile.readline()
        if not line:
            return
        method, authority, _ = line.decode().split()
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        host, port = authority.rsplit(":", 1)
        self.server.requests.put((method, host))
        with socket.create_connection((LOOPBACK, int(port)), TIMEOUT) as target:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            relay(self.connection, target)


def exercise_dns_upstream_routes(binary, reference, h2_fixture, running_service, check_config, socks_address):
    results = {}
    for label, extra in (
        ("missing-proxy-dns", {}),
        ("proxy-dns", {"proxy-server-nameserver": [LOOPBACK]}),
    ):
        config = {"dns": {"enable": True, "respect-rules": True, "nameserver": [LOOPBACK], **extra}}
        results[f"dns-upstream-route-config-{label}"] = check_config(binary, json.dumps(config))

    with (
        tempfile.TemporaryDirectory() as temporary,
        dns_upstream() as bootstrap,
        dns_upstream() as node_dns,
        dns_upstream() as plain,
        http_upstream() as http,
        forward_relay(DnsConnectRelay) as proxy,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, "route-dns",
            "subjectAltName=DNS:only-relay.test\nextendedKeyUsage=serverAuth\n",
        )
        with h2_upstream(h2_fixture, http, cert, key) as h2_port, tls_upstream(cert, key) as dot:
            http_port = http.server_address[1]
            plain_port = plain.server_address[1]
            dot_port = dot.server_address[1]
            requests = (
                ("named-proxy", f"http://only-relay.test:{http_port}/dns-query#Relay", {}),
                ("encoded-group", f"http://only-relay.test:{http_port}/dns-query#Route%20DNS", {}),
                ("dot", f"tls://only-relay.test:{dot_port}#Relay", {}),
                ("doh-h2", f"https://only-relay.test:{h2_port}/dns-query#Relay", {}),
                ("tcp", f"tcp://{LOOPBACK}:{plain_port}#Relay", {}),
                ("explicit-rules", f"http://dial.test:{http_port}/dns-query#RULES", {}),
                ("respect-rules", f"http://dial.test:{http_port}/dns-query", {"respect-rules": True}),
                ("respect-rules-parameters", f"http://dial.test:{http_port}/dns-query#unused=true", {"respect-rules": True}),
                ("resolve-ip-rule", f"http://dial.test:{http_port}/dns-query#RULES", {
                    "rules": ["IP-CIDR,127.0.0.1/32,Relay,no-resolve", "MATCH,REJECT"],
                }),
                ("direct-override", f"http://dial.test:{http_port}/dns-query#DIRECT", {"respect-rules": True}),
                ("group-direct", f"http://dial.test:{http_port}/dns-query#Local", {}),
                ("tcp-loopback-interface", f"tcp://{LOOPBACK}:{plain_port}#missing-test-if", {}),
                ("udp-direct", f"{LOOPBACK}:{plain_port}#DIRECT", {"respect-rules": True}),
                ("udp-rules-direct", f"{LOOPBACK}:{plain_port}#RULES", {"rules": ["MATCH,DIRECT"]}),
                ("udp-loopback-interface", f"{LOOPBACK}:{plain_port}#missing-test-if", {}),
                ("udp-reject", f"{LOOPBACK}:{plain_port}#REJECT", {}),
                ("rule-reject", f"tcp://{LOOPBACK}:{plain_port}#RULES", {"rules": ["MATCH,REJECT"]}),
                ("explicit-reject", f"tcp://{LOOPBACK}:{plain_port}#REJECT", {}),
                ("proxy-node-dns", f"http://only-relay.test:{http_port}/dns-query#Named", {}),
                ("primary-policy", f"http://dial.test:{http_port}/dns-query",
                 {"respect-rules": True}),
                ("fallback", f"http://dial.test:{http_port}/dns-query",
                 {"respect-rules": True}),
            )
            for label, server, options in requests:
                mixed, listen = available_ports(2, udp=True)
                proxy_port = proxy.server_address[1]
                bootstrap.queries.clear()
                node_dns.queries.clear()
                dns = {
                    "enable": True,
                    "listen": f"{LOOPBACK}:{listen}",
                    "nameserver": [server],
                    "default-nameserver": [f"{LOOPBACK}:{bootstrap.server_address[1]}"],
                    "proxy-server-nameserver": [f"{LOOPBACK}:{node_dns.server_address[1]}"],
                    "respect-rules": options.get("respect-rules", False),
                }
                if label == "primary-policy":
                    dns["nameserver"] = ["rcode://refused"]
                    dns["nameserver-policy"] = {"forward.test": server}
                if label == "fallback":
                    dns["nameserver"] = ["rcode://name_error"]
                    dns["fallback"] = [server]
                    dns["fallback-filter"] = {"geoip": False, "domain": ["forward.test"]}
                config = {
                    "mixed-port": mixed,
                    "dns": dns,
                    "proxies": [
                        {"name": "Relay", "type": "http", "server": LOOPBACK, "port": proxy_port},
                        {"name": "Named", "type": "http", "server": "resolve-rule.test", "port": proxy_port},
                    ],
                    "proxy-groups": [
                        {"name": "Route DNS", "type": "select", "proxies": ["Relay"]},
                        {"name": "Local", "type": "select", "proxies": ["DIRECT"]},
                    ],
                    "rules": options.get("rules", ["DOMAIN,dial.test,Relay", "IP-CIDR,127.0.0.1/32,Relay,no-resolve",
                                                    "MATCH,REJECT"]),
                }
                if label == "doh-h2":
                    config["log-level"] = "debug"
                http_start = len(http.requests)
                with running_service(
                    binary, json.dumps(config), mixed, environment={"SSL_CERT_FILE": str(authority[0])},
                ):
                    # The fixed release can close its first CONNECT tunnel during
                    # HTTP/2 setup. Submit a new query ID for a transient SERVFAIL.
                    attempts = 3 if label == "doh-h2" and binary == reference else 1
                    for attempt in range(attempts):
                        answer = dns_query(
                            listen, "forward.test.", "A", identifier=0x1357 + attempt, timeout=TIMEOUT + 3,
                        )
                        if answer["answers"] or (int(answer["flags"], 16) & 15) != 2:
                            break
                    if label == "doh-h2" and not answer["answers"]:
                        raise AssertionError(
                            f"DoH HTTP/2 through CONNECT returned {answer}; "
                            f"upstream requests: {http.requests[http_start:]}"
                        )
                relayed = set()
                while not proxy.requests.empty():
                    relayed.add(proxy.requests.get_nowait())
                results[f"dns-upstream-route-{label}"] = {
                    "answer": answer,
                    "relay": [list(request) for request in sorted(relayed)],
                    "bootstrap": sorted({name for _, name, _ in bootstrap.queries}),
                    "proxy-dns": sorted({name for _, name, _ in node_dns.queries}),
                }
        results.update(exercise_udp_routes(
            binary, reference, running_service, plain, cert, key, authority, socks_address,
        ))
    return results


def exercise_udp_routes(binary, reference, running_service, upstream, cert, key, authority, socks_address):
    anytls, socks = available_ports(2, udp=True)
    relay_config = {
        "socks-port": socks,
        "listeners": [{
            "name": "anytls", "type": "anytls", "listen": LOOPBACK, "port": anytls,
            "users": {"test": PASSWORD}, "certificate": cert.read_text(), "private-key": key.read_text(),
        }],
        "rules": ["MATCH,DIRECT"],
    }
    nodes = [
        {"name": "Socks", "type": "socks5", "server": LOOPBACK, "port": socks, "udp": True},
        {"name": "AnyTLS", "type": "anytls", "server": LOOPBACK, "port": anytls,
         "password": PASSWORD, "udp": True, "sni": "only-relay.test"},
    ]
    results = {}
    with (
        running_service(reference, json.dumps(relay_config), socks),
        udp_socket() as ready_origin, udp_socket() as relay_probe,
    ):
        ready = socks_address(*ready_origin.getsockname())
        wait_for_udp(relay_probe, socks, ready_origin, ready)
        for label, route, node, name in (
            ("socks5", "Socks", None, "forward.test."),
            ("socks5-truncated", "Socks", None, "truncated.test."),
            ("anytls", "RULES", None, "forward.test."),
            ("anytls-bad-password", "AnyTLS", nodes[1] | {"password": "wrong"}, "forward.test."),
        ):
            mixed, listen = available_ports(2, udp=True)
            config = {
                "mixed-port": mixed,
                "proxies": nodes if node is None else [nodes[0], node],
                "rules": [f"DST-PORT,{ready_origin.getsockname()[1]},DIRECT", "MATCH,AnyTLS"],
                "dns": {
                    "enable": True,
                    "listen": f"{LOOPBACK}:{listen}",
                    "nameserver": [f"{LOOPBACK}:{upstream.server_address[1]}#{route}"],
                },
            }
            upstream.queries.clear()
            with (
                running_service(
                    binary, json.dumps(config), listen, environment={"SSL_CERT_FILE": str(authority[0])},
                ),
                udp_socket() as client_probe,
            ):
                wait_for_udp(client_probe, mixed, ready_origin, ready)
                response = dns_query(listen, name, "A", timeout=TIMEOUT + 3)
            results[f"dns-upstream-route-udp-{label}"] = {
                "answer": response,
                "upstream-transports": sorted({transport for transport, _, _ in upstream.queries}),
            }
    return results
