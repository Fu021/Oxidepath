from contextlib import contextmanager
import json
from pathlib import Path
from queue import Queue
import socketserver
import ssl
import tempfile
from threading import Thread
import uuid

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp


UUID = "20c69ac0-c42a-405d-b78e-4733c4341950"
USER = "oxidepath-vless-fixture"
TLS_PAYLOAD = b"vless-tls"
TLS_TARGET = 12345


class VlessTlsUpstream(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            with self.server.context.wrap_socket(self.request, server_side=True) as connection:
                with connection.makefile("rb") as stream:
                    header = stream.read(26)
                    self.server.requests.put({
                        "header": header == (
                            b"\x00" + uuid.UUID(UUID).bytes + b"\x00\x01"
                            + TLS_TARGET.to_bytes(2, "big") + b"\x01\x7f\x00\x00\x01"
                        ),
                        "sni": connection.observed_server_name,
                        "alpn": connection.selected_alpn_protocol(),
                    })
                    payload = stream.read(len(TLS_PAYLOAD))
                    for part in (b"\x00", b"\x03a", b"bc" + payload):
                        connection.sendall(part)
        except (ConnectionError, TimeoutError, ssl.SSLError):
            pass


@contextmanager
def tls_upstream(context):
    with socketserver.ThreadingTCPServer((LOOPBACK, 0), VlessTlsUpstream) as server:
        server.context = context
        server.requests = Queue()
        server.daemon_threads = True
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def exercise_tls(binary, reference, base, running_service, socks_address):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-proxy",
            "subjectAltName=DNS:vless.test\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        context.set_alpn_protocols(["h2", "http/1.1"])
        context.set_servername_callback(
            lambda connection, name, _: setattr(connection, "observed_server_name", name)
        )
        trusted = {"SSL_CERT_FILE": str(authority[0])}
        with tls_upstream(context) as upstream:
            outbound = base | {
                "port": upstream.server_address[1], "tls": True, "servername": "vless.test",
            }
            for label, options, environment in (
                ("trusted", {}, trusted),
                ("alpn", {"alpn": ["http/1.1"]}, trusted),
                ("untrusted", {}, {}),
                ("wrong-name", {"servername": "wrong.test"}, trusted),
                ("skip-verification", {"skip-cert-verify": True}, {}),
            ):
                proxy, = available_ports(1)
                config = {
                    "mixed-port": proxy, "proxies": [outbound | options],
                    "rules": [f"DST-PORT,{origin},DIRECT", "MATCH,VLESS"],
                }
                with running_service(binary, json.dumps(config), proxy, environment=environment):
                    wait_for_stream(proxy, origin)
                    try:
                        echoed = stream_probe(proxy, LOOPBACK, TLS_TARGET, TLS_PAYLOAD)
                    except ConnectionError:
                        echoed = False
                results[f"vless-tls-{label}"] = {
                    "echoed": echoed,
                    "request": None if upstream.requests.empty() else upstream.requests.get_nowait(),
                }
        upstream, proxy = available_ports(2)
        server_config = {
            "listeners": [{
                "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "vless", "uuid": UUID}],
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            }],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(reference, json.dumps(server_config), upstream):
            for encoding in ("xudp", "packetaddr"):
                outbound = base | {
                    "port": upstream, "tls": True, "servername": "vless.test", "udp": True,
                    "packet-encoding": encoding,
                }
                config = {"mixed-port": proxy, "proxies": [outbound], "rules": ["MATCH,VLESS"]}
                with (
                    running_service(binary, json.dumps(config), proxy, environment=trusted),
                    udp_socket() as client, udp_socket() as target,
                ):
                    address = socks_address(*target.getsockname())
                    first = wait_for_udp(client, proxy, target, address)
                    second = round_trip(client, proxy, target, address, address, b"tls-udp")
                    results[f"vless-tls-udp-{encoding}"] = first == second
    return results


def exercise_vless(
    binary, reference, running_service, check_config, socks_address, echo_origin, probe, reply,
):
    results = {}
    base = {"type": "vless", "name": "VLESS", "server": LOOPBACK, "port": TLS_TARGET, "uuid": UUID}
    encodings = (
        ("default", {}),
        ("legacy-packet-addr", {"packet-addr": True}),
        ("legacy-xudp-overrides", {"packet-addr": True, "xudp": True}),
        ("xudp-false", {"xudp": False}),
        ("explicit-xudp", {"packet-encoding": "xudp"}),
        ("packet-alias", {"packet-encoding": "packet"}),
        ("packetaddr-overrides", {"packet-encoding": "packetaddr", "xudp": True}),
        ("unknown", {"packet-encoding": "other"}),
    )
    for label, overrides in (
        ("uuid", {}),
        ("name-as-uuid", {"uuid": USER}),
        ("empty-uuid", {"uuid": ""}),
        ("network-defaults-to-tcp", {"network": "other"}),
        ("short-flow", {"flow": "other"}),
        ("invalid-flow", {"flow": "unsupported-flow-option"}),
        ("encryption-none", {"encryption": "none"}),
        ("invalid-encryption", {"encryption": "unknown"}),
    ):
        results[f"vless-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | overrides]})
        )
    with stream_origin() as origin, stream_origin("::1") as origin6, echo_origin() as half_closed:
        upstream, proxy, controller = available_ports(3)
        inbound = {
            "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "allow-insecure": True,
            "users": [{"username": "vless", "uuid": UUID}, {"username": "mapped", "uuid": USER}],
        }
        server_config = {
            "listeners": [inbound], "hosts": {"only-upstream.invalid": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(reference, json.dumps(server_config), upstream):
            for label, options in (
                ("xudp", {}),
                ("packetaddr", {"packet-encoding": "packetaddr", "uuid": USER}),
            ):
                outbound = base | {"port": upstream, "udp": True} | options
                config = {
                    "mixed-port": proxy,
                    "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET,
                    "hosts": {"vless-udp.test": LOOPBACK},
                    "proxy-providers": {"Nodes": {"type": "inline", "payload": [outbound]}},
                    "proxy-groups": [{"name": "Out", "type": "select", "use": ["Nodes"]}],
                    "rules": ["MATCH,Out"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, origin)
                    view = request(controller, "/providers/proxies/Nodes")["body"]["proxies"][0]
                    results[f"vless-{label}-inventory"] = {
                        field: view[field] for field in ("type", "udp", "uot", "xudp", "provider-name")
                    }
                    for kind, host, port, payload in (
                        ("ipv4", LOOPBACK, origin, STREAM_PAYLOAD),
                        ("ipv6", "::1", origin6, b"ipv6"),
                        ("domain", "only-upstream.invalid", origin, b"domain"),
                    ):
                        results[f"vless-{label}-tcp-{kind}"] = stream_probe(proxy, host, port, payload)
                    with (
                        udp_socket() as client, udp_socket() as first,
                        udp_socket() as second, udp_socket("::1") as ipv6,
                    ):
                        first_addr = socks_address(*first.getsockname())
                        first_peer = wait_for_udp(client, proxy, first, first_addr)
                        second_addr = socks_address(*second.getsockname())
                        round_trip(client, proxy, second, second_addr, second_addr)
                        ipv6_addr = socks_address(*ipv6.getsockname()[:2])
                        peer6 = round_trip(client, proxy, ipv6, ipv6_addr, ipv6_addr, b"x" * 1200)
                        domain = socks_address("vless-udp.test", first.getsockname()[1])
                        named = round_trip(client, proxy, first, domain, first_addr)
                        results[f"vless-{label}-udp-multiple-targets"] = {
                            "ipv6-peer": peer6[0] == "::1",
                            "same-peer-after-domain": named == first_peer,
                        }
                    tcp = probe(proxy, LOOPBACK, half_closed.server_address[1], "1.1", "DIRECT")
                    results[f"vless-{label}-tcp-half-close"] = tcp["payload"] == reply.hex()

            outbound = base | {"port": upstream}
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "proxies": [outbound | {"name": label, "udp": True} | options
                            for label, options in encodings],
                "rules": ["MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(config), proxy):
                wait_for_controller(controller)
                proxies = request(controller, "/proxies")["body"]["proxies"]
                for label, _ in encodings:
                    results[f"vless-encoding-{label}"] = proxies[label]["xudp"]

            for label, identity in (
                ("compact", UUID.replace("-", "")),
                ("uppercase", UUID.upper()),
                ("braced", "{" + UUID + "}"),
                ("urn", "urn:uuid:" + UUID),
                ("wrong", "not-in-the-user-list"),
            ):
                config = {
                    "mixed-port": proxy,
                    "proxies": [outbound | {"uuid": identity}],
                    "rules": [
                        f"AND,((NETWORK,TCP),(DST-PORT,{origin})),DIRECT",
                        "MATCH,VLESS", "MATCH,DIRECT",
                    ],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, origin)
                    try:
                        echoed = stream_probe(proxy, "::1", origin6, b"authenticated")
                    except ConnectionError:
                        echoed = False
                    results[f"vless-uuid-{label}"] = echoed
                    if label == "compact":
                        with udp_socket() as client, udp_socket() as direct:
                            address = socks_address(*direct.getsockname())
                            wait_for_udp(client, proxy, direct, address)
                            results["vless-udp-disabled-falls-through"] = True
    results.update(exercise_tls(binary, reference, base, running_service, socks_address))
    return results
