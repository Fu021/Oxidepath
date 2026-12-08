from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile

from controller_cases import LOOPBACK, SECRET, request
from hysteria2_handshake_cases import client_config, start_connect
from hysteria2_window_cases import read_windows
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_xhttp_h3_cases import forwarder


UUID = "20c69ac0-c42a-405d-b78e-4733c4341950"
PASSWORD = "{{SECRET_j8pk7207}}"


def rejects(proxy, host, port):
    try:
        return not stream_probe(proxy, host, port, b"rejected", timeout=1)
    except (ConnectionError, TimeoutError):
        return True


def exercise_tuic(client, reference, fixture, running_service, check_config, socks_address, *, server_binary=None):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin("::1") as origin6, udp_socket() as first, udp_socket("::1") as second,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "tuic-server",
            "subjectAltName=DNS:tuic.test\nextendedKeyUsage=serverAuth\n",
        )
        upstream, ready, proxy, controller = available_ports(4, udp=True)
        aliases = ("target.tuic.invalid", "password.tuic.invalid", "name.tuic.invalid")
        server_config = {
            "mixed-port": ready,
            "listeners": [{
                "name": "upstream", "type": "tuic", "listen": LOOPBACK, "port": upstream,
                "users": {UUID: PASSWORD}, "certificate": certificate.read_text(),
                "private-key": key.read_text(),
            }],
            "hosts": dict.fromkeys(aliases, LOOPBACK),
            "rules": ["MATCH,DIRECT"],
        }
        node = {
            "name": "Relay", "type": "tuic", "server": "tuic.test", "ip": LOOPBACK,
            "port": upstream, "uuid": UUID, "password": PASSWORD,
        }
        for name, value in (("true", True), ("false", False), ("text", "false")):
            results[f"tuic-v5-udp-option-{name}"] = check_config(
                client, json.dumps({"proxies": [node | {"udp": value}]}),
            )
        for name, settings in (
            ("default", {}),
            ("zero-null", {"recv-window-conn": 0, "recv-window": None}),
            ("stream-only", {"recv-window-conn": 8192}),
            ("connection-only", {"recv-window": 32768}),
            ("text-float", {"recv-window-conn": "0x2000", "recv-window": 32768.5}),
        ):
            with tempfile.NamedTemporaryFile(dir=directory) as capture, forwarder(
                fixture, origin, certificate, key, "transport-parameters", capture=capture,
            ) as endpoint:
                probe, = available_ports(1, udp=True)
                config = client_config(probe, [node | {"port": endpoint} | settings], origin)
                with running_service(client, json.dumps(config), probe):
                    wait_for_stream(probe, origin)
                    with start_connect(probe, "target.invalid:80"):
                        results[f"tuic-v5-window-{name}"] = read_windows(Path(capture.name))
        for name, settings in (
            ("bool", {"recv-window-conn": True}),
            ("invalid-text", {"recv-window": "32 KiB"}),
        ):
            results[f"tuic-v5-window-config-{name}"] = check_config(
                client, json.dumps({"proxies": [node | settings]}),
            )
        with running_service(server_binary or reference, json.dumps(server_config), ready):
            for mode in ("native", "quic"):
                relay = node | {"udp": False, "udp-relay-mode": mode, "max-udp-relay-packet-size": 600}
                if mode == "quic":
                    relay |= {"recv-window-conn": 8192, "recv-window": 32768}
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET,
                    "proxies": [
                        relay,
                        relay | {"name": "BadPassword", "password": "incorrect"},
                        relay | {"name": "BadName", "sni": "incorrect.invalid"},
                    ],
                    "rules": [
                        f"DOMAIN,{aliases[1]},BadPassword", f"DOMAIN,{aliases[2]},BadName",
                        "MATCH,Relay",
                    ],
                }
                with (
                    running_service(
                        client, json.dumps(config), proxy,
                        environment={"SSL_CERT_FILE": str(authority[0])},
                    ),
                    udp_socket() as client1, udp_socket() as client2,
                ):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, origin)
                    prefix = f"tuic-v5-{mode}"
                    view = request(controller, "/proxies/Relay")["body"]
                    results[f"{prefix}-inventory"] = {
                        field: view[field] for field in ("name", "type", "udp", "uot", "alive")
                    }
                    results[f"{prefix}-tcp-domain"] = stream_probe(
                        proxy, aliases[0], origin, STREAM_PAYLOAD * 4,
                    )
                    results[f"{prefix}-tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"ipv6")
                    with ThreadPoolExecutor(max_workers=3) as workers:
                        streams = [
                            workers.submit(stream_probe, proxy, LOOPBACK, origin, bytes([index]) * 8192)
                            for index in range(3)
                        ]
                        results[f"{prefix}-tcp-concurrent"] = all(stream.result() for stream in streams)
                    results[f"{prefix}-reject-password"] = rejects(proxy, aliases[1], origin)
                    results[f"{prefix}-reject-name"] = rejects(proxy, aliases[2], origin)
                    addr4 = socks_address(*first.getsockname())
                    addr6 = socks_address(*second.getsockname()[:2])
                    peer = wait_for_udp(client1, proxy, first, addr4)
                    results[f"{prefix}-udp-multitarget"] = (
                        round_trip(client1, proxy, second, addr6, addr6)[0] == "::1"
                        and round_trip(client1, proxy, first, addr4, addr4) == peer
                    )
                    results[f"{prefix}-udp-isolated"] = (
                        round_trip(client2, proxy, first, addr4, addr4) != peer
                    )
                    results[f"{prefix}-udp-large"] = (
                        round_trip(client1, proxy, first, addr4, addr4, bytes(range(250)) * 12) == peer
                    )
                    results[f"{prefix}-udp-empty"] = (
                        round_trip(client1, proxy, first, addr4, addr4, b"") == peer
                    )
    return results
