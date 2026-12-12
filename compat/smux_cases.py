from contextlib import ExitStack, contextmanager
from itertools import product
import json
import socket
import socketserver
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from http_inbound_cases import forward_relay
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import PASSWORD, stream_origin, stream_probe, wait_for_stream
from smux_brutal_cases import exercise_brutal_rejection, exercise_smux_brutal
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_xhttp_reuse_cases import ConnectionTap
from vmess_cases import UUID


TARGET = "sing-mux-target.invalid"


class HalfCloseOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        with self.request.makefile("rb") as data:
            try:
                self.request.sendall(data.read())
            except OSError:
                pass


@contextmanager
def held_stream(proxy, target):
    endpoint = f"{TARGET}:{target}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\nhello".encode())
        assert stream.readline().split()[1:2] == [b"200"]
        while stream.readline() not in (b"\r\n", b""):
            pass
        assert stream.read(5) == b"hello"
        yield


def exercise_smux(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {
        "name": "Relay", "type": "ss", "server": LOOPBACK, "port": 1234,
        "cipher": "aes-128-gcm", "password": PASSWORD,
    }
    for label, options in (
        ("disabled-unknown", {"enabled": False, "protocol": "other"}),
        ("unknown", {"enabled": True, "protocol": "other"}),
        ("h2mux", {"enabled": True, "protocol": "h2mux", "min-streams": 2}),
        ("brutal", {"enabled": True, "brutal-opts": {"enabled": True, "up": "10", "down": "5"}}),
        ("non-object", True),
    ):
        results[f"smux-config-{label}"] = check_config(binary, json.dumps({"proxies": [base | {"smux": options}]}))
    results.update(exercise_smux_options(binary, check_config, base))
    for listener in (
        {"type": "sudoku", "key": "sudoku-fixture-key"},
        {"type": "shadowsocks", "cipher": "aes-128-gcm", "password": PASSWORD},
        {"type": "snell", "version": 6, "psk": PASSWORD},
        {"type": "mixed"}, {"type": "http"}, {"type": "socks"},
    ):
        carrier = listener["type"]
        results[f"smux-{carrier}-listener-config"] = listener_options(
            binary, check_config, listener | {"name": "Upstream", "listen": LOOPBACK},
        )
    results.update(exercise_wire(binary, reference, running_service, socks_address, "smux"))
    results.update(exercise_wire(reference, binary, running_service, socks_address, "smux-inbound"))
    results.update(exercise_smux_carriers(binary, reference, running_service, check_config, socks_address))
    results.update(exercise_smux_brutal(binary, reference, running_service))
    results.update(exercise_brutal_rejection(binary, reference, running_service))
    return results


def exercise_smux_options(binary, check_config, base):
    results = {}
    flags = (None, False, True, 0, 1, -1, 1.5, "true", "0", {}, [])
    numbers = (None, False, -1, 0, 1, 1.5, "-1", "0x10", "0b11", "010", "08", "2_0", " 1", "", [], {})
    brutal = (
        None, False, True, 0, "", [], {}, {"enabled": "true"}, {"enabled": 1},
        {"up": True}, {"down": {}}, {"up": 10, "down": "5"},
    )
    listener = {
        "name": "Upstream", "type": "shadowsocks", "listen": LOOPBACK, "port": 12345,
        "cipher": "aes-128-gcm", "password": PASSWORD,
    }

    def status(options):
        return check_config(binary, json.dumps({"proxies": [base | {"smux": options}]}))["exit"]

    for field, values in (
        ("enabled", flags), ("only-tcp", flags), ("statistic", flags), ("padding", flags),
        ("protocol", (None, 0, False, 1.2, "", "smux", "SMUX", "h2mux", "yamux", "other", [], {})),
        ("min-streams", numbers), ("max-streams", numbers), ("max-connections", numbers),
        ("brutal-opts", brutal),
    ):
        results[f"smux-outbound-types-{field}"] = {
            json.dumps(value, sort_keys=True): status({"enabled": True, field: value})
            for value in values
        }
    results["smux-inbound-types-brutal"] = {
        json.dumps(value, sort_keys=True): check_config(
            binary, json.dumps({"listeners": [listener | {"mux-option": {"brutal": value}}]}),
        )["exit"]
        for value in brutal
    }
    for label, options in (
        ("upper-error", {"ENABLED": 1, "PROTOCOL": "not-a-mode"}),
        ("upper-int-error", {"MAX-CONNECTIONS": "08"}),
        ("exact-enabled", {"enabled": False, "ENABLED": 1, "protocol": "unknown"}),
        ("exact-protocol", {"enabled": True, "protocol": "yamux", "PROTOCOL": "bad"}),
        ("disabled-invalid", {"enabled": 0, "protocol": "bad"}),
        ("disabled-number", {"enabled": False, "protocol": 12}),
        ("disabled-bool", {"enabled": False, "protocol": True}),
        ("disabled-brutal", {"enabled": False, "brutal-opts": {"up": True}}),
    ):
        results[f"smux-config-{label}"] = status(options)
    return results


def exercise_wire(client, server, running_service, socks_address, prefix):
    results = {}
    base = {
        "name": "Relay", "type": "ss", "server": LOOPBACK,
        "cipher": "aes-128-gcm", "password": PASSWORD,
    }
    with stream_origin() as origin, stream_origin() as ready, stream_origin(handler=HalfCloseOrigin) as half:
        for label, protocol, mode in (
            ("default", "", {"max-connections": 1}),
            ("h2mux", "h2mux", {"max-connections": 1}),
            ("h2mux-parallel", "h2mux", {"max-streams": 1}),
            ("h2mux-padding", "h2mux", {"max-connections": 1, "padding": True}),
            ("h2mux-only-tcp", "h2mux", {"max-connections": 1, "only-tcp": True}),
            ("int-flags", "h2mux", {
                "enabled": 1, "only-tcp": 0, "max-streams": "0x1", "padding": -1, "statistic": 0,
            }),
            ("text-limit", "h2mux", {
                "max-connections": "0b1", "min-streams": "1_0", "padding": 0, "only-tcp": 1,
            }),
            ("float-limit", "yamux", {"max-streams": 1.75}),
            ("upper", "h2mux", {"MAX-CONNECTIONS": "1", "PADDING": 1, "ONLY-TCP": 1}),
            ("smux", "smux", {"max-connections": 1}),
            ("yamux", "yamux", {"max-connections": 1}),
        ):
            with forward_relay(ConnectionTap) as tap, udp_socket(timeout=3) as first, udp_socket("::1", timeout=3) as second:
                upstream, proxy, controller, mixed = available_ports(4, udp=True)
                tap.upstream = upstream
                server_config = {
                    "mixed-port": mixed,
                    "listeners": [{
                        "name": "Upstream", "type": "shadowsocks", "listen": LOOPBACK, "port": upstream,
                        "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True,
                        "mux-option": {"padding": mode.get("padding", mode.get("PADDING", False))},
                    }],
                    "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                options = {"enabled": True, "protocol": protocol} | mode
                node = base | {"port": tap.server_address[1], "smux": options, "udp": False}
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay", "MATCH,REJECT"],
                }
                with (
                    running_service(server, json.dumps(server_config), mixed),
                    running_service(client, json.dumps(config), proxy),
                    ExitStack() as flows,
                ):
                    wait_for_controller(controller)
                    # Named listeners can bind before the server starts forwarding.
                    # Probe a separate DIRECT connection without warming up the mux.
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    view = request(controller, "/proxies/Relay")["body"]
                    result = {"inventory": {field: view[field] for field in ("smux", "udp", "uot")}}
                    for _ in range(2):
                        flows.enter_context(held_stream(proxy, origin))
                    result["outer-connections"] = tap.requests.qsize()
                    result["third-stream"] = stream_probe(proxy, TARGET, origin, b"multiplex" * 512)
                    try:
                        result["half-close"] = stream_probe(proxy, TARGET, half, b"half-close", half_close=True)
                    except (ConnectionError, TimeoutError):
                        result["half-close"] = False
                    if view["udp"]:
                        with udp_socket(timeout=3) as sender:
                            addr4 = socks_address(*first.getsockname())
                            addr6 = socks_address(*second.getsockname()[:2])
                            peer = round_trip(sender, proxy, first, addr4, addr4)
                            result["udp-ipv6"] = round_trip(sender, proxy, second, addr6, addr6)[0] == "::1"
                            result["udp-empty"] = round_trip(sender, proxy, first, addr4, addr4, b"") == peer
                    results[f"{prefix}-{label}"] = result
    return results


def carrier_modes(binary, reference):
    for side, client, server in (("outbound", binary, reference), ("inbound", reference, binary)):
        for mode, padding in product((None, "yamux", "smux"), (False, True)):
            if padding:
                protocol = mode or "h2mux"
                yield f"{protocol}-padding-{side}", client, server, {"protocol": protocol, "padding": True}, True
            elif mode:
                yield f"{mode}-{side}", client, server, {"protocol": mode}, None
            else:
                yield side, client, server, {}, None
    # The client omits padding even when the server requests it.
    yield "require-padding", reference, binary, {}, True


def exercise_smux_carriers(binary, reference, running_service, check_config, socks_address):
    results = {}
    password = "fixture-trojan-mux"
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan-mux",
            "subjectAltName=DNS:trojan-mux.test\nextendedKeyUsage=serverAuth\n",
        )
        tls = {"certificate": certificate.read_text(), "private-key": key.read_text()}
        name = "trojan-mux.test"
        user = {"username": "test-user", "password": password}
        for carrier, client_opts, listener_opts in (
            ("vmess", {"uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm"}, {"users": [{"uuid": UUID}]}),
            ("vless", {"uuid": UUID}, {"users": [{"uuid": UUID}], "allow-insecure": True}),
            ("trojan", {"password": password, "sni": name}, {
                "users": [{"password": password}], **tls,
            }),
            ("anytls", {"password": password, "sni": name}, tls | {"users": {"fixture": password}}),
            ("trusttunnel", user | {"sni": name}, tls | {"users": [user]}),
            ("tuic", {"uuid": UUID, "password": password, "sni": name}, tls | {"users": {UUID: password}}),
            ("shadowquic", user | {"sni": name}, {
                "users": [user], "jls-upstream": {"addr": f"{LOOPBACK}:9", "sni": name},
            }),
            ("hysteria2", {"password": password, "sni": name}, tls | {"users": {"fixture": password}}),
        ):
            base = {"type": carrier, "name": "Upstream", "listen": LOOPBACK} | listener_opts
            results[f"smux-{carrier}-listener-config"] = listener_options(binary, check_config, base)
            for label, client, server, options, required in carrier_modes(binary, reference):
                upstream, proxy, mixed = available_ports(3)
                target = "mux-carrier.invalid"
                listener = base | {"port": upstream}
                node = {
                    "name": "Relay", "type": carrier, "server": LOOPBACK, "port": upstream,
                    "smux": {"enabled": True, "max-connections": 1} | options,
                } | client_opts
                if required is not None:
                    listener["mux-option"] = {"padding": required}
                client_config = {
                    "mixed-port": proxy, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                server_config = {
                    "mixed-port": mixed,
                    "listeners": [listener], "hosts": {target: LOOPBACK}, "rules": ["MATCH,DIRECT"],
                }
                with (
                    running_service(server, json.dumps(server_config), mixed),
                    running_service(client, json.dumps(client_config), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
                    udp_socket(timeout=3) as echo, udp_socket(timeout=3) as sender,
                ):
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    if label == "require-padding":
                        try:
                            accepted = stream_probe(proxy, target, origin, b"carrier" * 9)
                        except ConnectionError:
                            accepted = False
                        results[f"smux-{carrier}-require-padding"] = {"accept-unpadded": accepted}
                        continue
                    tcp = stream_probe(proxy, target, origin, b"carrier" * 9)
                    address = socks_address(*echo.getsockname())
                    peer = round_trip(sender, proxy, echo, address, address)
                    udp = round_trip(sender, proxy, echo, address, address, b"mux-carrier") == peer
                    results[f"smux-{carrier}-{label}"] = {"tcp": tcp, "udp": udp}
    return results


def listener_options(binary, check_config, base):
    results = {}
    for name, options in (
        ("scalar", True), ("array", []), ("null", None), ("null-value", {"padding": None}),
        ("bad", {"padding": "broken"}), ("text", {"padding": "true"}), ("int", {"padding": 1}),
        ("negative", {"padding": -1}), ("zero", {"padding": 0}), ("float", {"padding": 1.3}),
    ):
        listener = base | {"port": 12345, "mux-option": options}
        results[name] = check_config(binary, json.dumps({"listeners": [listener]}))["exit"]
    return results
