import json
from pathlib import Path
import tempfile

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tuic_cases import PASSWORD, UUID
from udp_cases import round_trip, udp_socket, wait_for_udp


def exercise_tuic_uot(binary, reference, running_service, check_config, socks_address, *, server_binary=None):
    base = {
        "name": "Relay", "type": "tuic", "server": LOOPBACK, "port": 12345,
        "uuid": UUID, "password": PASSWORD, "sni": "tuic-uot.test",
    }
    results = {}
    for version in (0, 1, 2, 3, -1, 256):
        for enabled in (True, False):
            label = "enabled" if enabled else "disabled"
            results[f"tuic-uot-config-{label}-{version}"] = check_config(
                binary, json.dumps({"proxies": [base | {
                    "udp-over-stream": enabled, "udp-over-stream-version": version,
                }]}),
            )
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as target:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "tuic-uot",
            "subjectAltName=DNS:tuic-uot.test\nextendedKeyUsage=serverAuth\n",
        )
        upstream, ready, proxy, controller = available_ports(4, udp=True)
        server = {
            "mixed-port": ready,
            "listeners": [{
                "name": "upstream", "type": "tuic", "listen": LOOPBACK, "port": upstream,
                "users": {UUID: PASSWORD}, "certificate": certificate.read_text(),
                "private-key": key.read_text(),
            }],
            "rules": ["MATCH,DIRECT"],
        }
        environment = {"SSL_CERT_FILE": str(authority[0])}
        with running_service(server_binary or reference, json.dumps(server), ready):
            for version in (None, 1, 2):
                node = base | {"port": upstream, "udp-over-stream": True}
                if version is not None:
                    node["udp-over-stream-version"] = version
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET, "proxies": [node], "rules": ["MATCH,Relay"],
                }
                label = f"tuic-uot-{version if version is not None else 'default'}"
                with (
                    running_service(binary, json.dumps(config), proxy, environment=environment),
                    udp_socket() as sender, udp_socket() as alternate,
                    udp_socket() as origin, udp_socket("::1") as origin6,
                ):
                    wait_for_stream(proxy, target)
                    wait_for_controller(controller)
                    body = request(controller, "/proxies/Relay")["body"]
                    results[f"{label}-inventory"] = {
                        field: body[field] for field in ("type", "udp", "uot")
                    }
                    address = socks_address(*origin.getsockname())
                    address6 = socks_address(*origin6.getsockname()[:2])
                    peer = wait_for_udp(sender, proxy, origin, address)
                    results[f"{label}-udp-empty"] = (
                        round_trip(sender, proxy, origin, address, address, b"") == peer
                    )
                    results[f"{label}-udp-large"] = (
                        round_trip(sender, proxy, origin, address, address, bytes(range(256)) * 32)
                        == peer
                    )
                    results[f"{label}-udp-ipv6"] = (
                        round_trip(sender, proxy, origin6, address6, address6)[0] == "::1"
                    )
                    results[f"{label}-udp-isolation"] = (
                        round_trip(alternate, proxy, origin, address, address) != peer
                    )
    return results
