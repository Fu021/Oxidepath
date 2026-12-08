import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
from urllib.parse import quote

from controller_cases import LOOPBACK, SECRET
from group_cases import select, selector
from proxy_provider_cases import wait_for_members
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tuic_cases import rejects
from udp_cases import START_TIMEOUT, round_trip, udp_socket, wait_for_udp


TOKEN = "oxidepath-tuic-v4-token/with+chars"
SERVER_NAME = "tuic-v4.test"
TARGET_NAME = "tuic-v4-origin.invalid"


def exercise_tuic_v4(binary, reference, running_service, check_config, socks_address, *, server_binary=None):
    results = {}
    base = {"name": "Relay", "type": "tuic", "server": LOOPBACK, "port": 443}
    for label, extra in (
        ("token", {"token": TOKEN, "sni": SERVER_NAME}),
        ("token-options", {
            "token": TOKEN, "sni": SERVER_NAME, "request-timeout": 5000, "fast-open": False,
        }),
        ("token-with-invalid-uuid", {"token": TOKEN, "uuid": "not-a-uuid", "sni": SERVER_NAME}),
    ):
        results[f"tuic-v4-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | extra]}),
        )

    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as origin,
        stream_origin("::1") as origin6,
        stream_origin() as ready_origin,
        udp_socket(timeout=START_TIMEOUT) as first,
        udp_socket(timeout=START_TIMEOUT) as second,
        udp_socket("::1", timeout=START_TIMEOUT) as target6,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "tuic-v4",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        tls_files = {"server.pem": certificate.read_text(), "server-key.pem": key.read_text()}
        first_address = socks_address(*first.getsockname())
        second_address = socks_address(*second.getsockname())
        ipv6_address = socks_address(*target6.getsockname()[:2])

        upstream, server_ready, proxy, controller = available_ports(4, udp=True)
        server = {
            "mixed-port": server_ready,
            "listeners": [{
                "name": "tuic-v4", "type": "tuic", "listen": LOOPBACK, "port": upstream,
                "token": [TOKEN], "certificate": "server.pem", "private-key": "server-key.pem",
                "alpn": ["h3"],
            }],
            "hosts": {TARGET_NAME: LOOPBACK, "+.invalid": LOOPBACK},
            "rules": ["DST-PORT,1,REJECT", "MATCH,DIRECT"],
        }
        node = {
            "type": "tuic", "server": LOOPBACK, "port": upstream,
            "token": TOKEN, "sni": SERVER_NAME, "alpn": ["h3"],
        }
        client = {
            "mixed-port": proxy,
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [
                node | {"name": "native", "udp-relay-mode": "native"},
                node | {"name": "quic", "udp-relay-mode": "quic"},
                node | {"name": "uos-v1", "udp-over-stream": True, "udp-over-stream-version": 1},
                node | {"name": "uos-v2", "udp-over-stream": True, "udp-over-stream-version": 2},
                node | {"name": "wrong-token", "token": "wrong-token"},
            ],
            "proxy-groups": [selector("Use", ["native", "quic", "uos-v1", "uos-v2", "wrong-token"])],
            "rules": [f"DST-PORT,{ready_origin},DIRECT", "MATCH,Use"],
        }
        with (
            running_service(server_binary or reference, json.dumps(server), server_ready, files=tls_files),
            running_service(binary, json.dumps(client), proxy, environment=trust),
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready_origin)

            # TCP IPv4 / IPv6 / domain / concurrent / upstream reject / wrong token.
            results["tuic-v4-tcp-ipv4"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
            results["tuic-v4-tcp-ipv6"] = stream_probe(proxy, "::1", origin6, STREAM_PAYLOAD)
            results["tuic-v4-tcp-domain"] = stream_probe(proxy, TARGET_NAME, origin, STREAM_PAYLOAD)
            with ThreadPoolExecutor(max_workers=4) as pool:
                concurrent = [
                    pool.submit(stream_probe, proxy, TARGET_NAME, origin, f"stream-{i}".encode() * 128)
                    for i in range(4)
                ]
                results["tuic-v4-tcp-concurrent"] = all(future.result() for future in concurrent)
            results["tuic-v4-tcp-upstream-reject"] = rejects(proxy, TARGET_NAME, 1)

            # Native UDP mode: multi-target, IPv6, empty datagram, session isolation.
            with udp_socket(timeout=START_TIMEOUT) as sender, udp_socket(timeout=START_TIMEOUT) as other:
                peer = wait_for_udp(sender, proxy, first, first_address)
                results["tuic-v4-udp-native-multitarget"] = (
                    round_trip(sender, proxy, second, second_address, second_address) == peer
                )
                results["tuic-v4-udp-native-ipv6"] = (
                    round_trip(sender, proxy, target6, ipv6_address, ipv6_address)[0] == "::1"
                )
                results["tuic-v4-udp-native-empty"] = (
                    round_trip(sender, proxy, first, first_address, first_address, b"") == peer
                )
                results["tuic-v4-udp-native-isolated"] = (
                    round_trip(other, proxy, first, first_address, first_address) != peer
                )

            # QUIC uni-stream UDP mode: multi-target, IPv6, empty datagram, 3 KiB payload.
            assert select(controller, "Use", "quic")["status"] == 204
            with udp_socket(timeout=START_TIMEOUT) as sender:
                peer = wait_for_udp(sender, proxy, first, first_address)
                results["tuic-v4-udp-quic-multitarget"] = (
                    round_trip(sender, proxy, second, second_address, second_address) == peer
                )
                results["tuic-v4-udp-quic-ipv6"] = (
                    round_trip(sender, proxy, target6, ipv6_address, ipv6_address)[0] == "::1"
                )
                results["tuic-v4-udp-quic-empty"] = (
                    round_trip(sender, proxy, first, first_address, first_address, b"") == peer
                )
                results["tuic-v4-udp-quic-large"] = (
                    round_trip(sender, proxy, first, first_address, first_address, b"q" * 3072) == peer
                )

            # UDP over Stream v1 and v2 over TUIC v4.
            for mode in ("uos-v1", "uos-v2"):
                assert select(controller, "Use", mode)["status"] == 204
                with udp_socket(timeout=START_TIMEOUT) as sender:
                    peer = wait_for_udp(sender, proxy, first, first_address)
                    results[f"tuic-v4-{mode}-udp"] = (
                        round_trip(sender, proxy, second, second_address, second_address) == peer
                        and round_trip(sender, proxy, target6, ipv6_address, ipv6_address)[0] == "::1"
                        and round_trip(sender, proxy, first, first_address, first_address, b"") == peer
                    )

            # Wrong token rejection.
            assert select(controller, "Use", "wrong-token")["status"] == 204
            results["tuic-v4-wrong-token"] = rejects(proxy, TARGET_NAME, origin)

            # Share links: tuic://token@host:port?... (plaintext and Base64).
            link_proxy, link_controller = available_ports(2, udp=True)
            encoded_token = quote(TOKEN, safe="")
            plain_links = "\n".join([
                f"tuic://{encoded_token}@{LOOPBACK}:{upstream}?sni={SERVER_NAME}&alpn=h3&udp_relay_mode=native#v4-native",
                f"tuic://{encoded_token}@{LOOPBACK}:{upstream}?disable_sni=1&alpn=h3&udp_relay_mode=quic#v4-quic",
            ]) + "\n"
            b64_links = base64.b64encode(plain_links.encode()).decode() + "\n"
            link_cfg = {
                "mixed-port": link_proxy,
                "external-controller": f"{LOOPBACK}:{link_controller}", "secret": SECRET,
                "proxy-providers": {"links": {"type": "file", "path": "links.txt"}},
                "proxy-groups": [selector("Use", [], use=["links"])],
                "rules": [f"DST-PORT,{ready_origin},DIRECT", "MATCH,Use"],
            }
            with running_service(
                binary, json.dumps(link_cfg), link_proxy,
                files={"links.txt": b64_links}, environment=trust,
            ):
                wait_for_controller(link_controller)
                wait_for_members(link_controller, "Use", ["v4-native", "v4-quic"])
                wait_for_stream(link_proxy, ready_origin)
                for label in ("v4-native", "v4-quic"):
                    assert select(link_controller, "Use", label)["status"] == 204
                    results[f"tuic-v4-link-{label}-tcp"] = stream_probe(
                        link_proxy, TARGET_NAME, origin, STREAM_PAYLOAD,
                    )
                    with udp_socket(timeout=START_TIMEOUT) as sender:
                        peer = wait_for_udp(sender, link_proxy, first, first_address)
                        results[f"tuic-v4-link-{label}-udp"] = (
                            round_trip(sender, link_proxy, second, second_address, second_address) == peer
                        )
    return results
