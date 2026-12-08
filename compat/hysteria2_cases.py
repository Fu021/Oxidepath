from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import socket
import ssl
import tempfile

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp


PASSWORD = "hysteria2-test-password"


def rejects(proxy, host, port):
    try:
        return not stream_probe(proxy, host, port, b"rejected", timeout=1)
    except (ConnectionError, TimeoutError):
        return True


def exercise_hysteria2(client, reference, running_service, socks_address, *, server_binary=None):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin("::1") as origin6, udp_socket() as first, udp_socket("::1") as second,
        udp_socket() as client1, udp_socket() as client2, socket.socket() as refused,
    ):
        refused.bind((LOOPBACK, 0))
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "hysteria2-server",
            "subjectAltName=DNS:hysteria2.test\nextendedKeyUsage=serverAuth\n",
        )
        client_certificate, client_key = issue_certificate(
            directory, authority, "hysteria2-client", "extendedKeyUsage=clientAuth\n",
        )
        pem = certificate.read_text()
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        upstream, mutual, ready, proxy, controller = available_ports(5, udp=True)
        server = {
            "name": "upstream", "type": "hysteria2", "listen": LOOPBACK, "port": upstream,
            "users": {"test": PASSWORD}, "certificate": pem, "private-key": key.read_text(),
        }
        variants = {
            "BadPassword": {"password": "incorrect"},
            "BadName": {"sni": "wrong.invalid"},
            "BadPin": {"fingerprint": "0" * 64},
            "Pin": {"sni": "wrong.invalid", "fingerprint": fingerprint},
            "Skip": {"sni": "wrong.invalid", "skip-cert-verify": True, "alpn": ["h3"]},
            "Name": {"sni": "wrong.invalid", "name-cert-verify": "hysteria2.test"},
            "NoClientCert": {"port": mutual},
            "ClientCert": {
                "port": mutual, "certificate": client_certificate.read_text(),
                "private-key": client_key.read_text(),
            },
        }
        hosts = {name.lower() + ".invalid": LOOPBACK for name in variants}
        server_config = {
            "mixed-port": ready,
            "listeners": [
                server,
                server | {
                    "name": "mutual", "port": mutual, "client-auth-type": "require-and-verify",
                    "client-auth-cert": authority[0].read_text(),
                },
            ],
            "hosts": hosts | {"hysteria2-target.invalid": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        node = {
            "name": "Relay", "type": "hysteria2", "server": LOOPBACK, "port": upstream,
            "password": PASSWORD, "sni": "hysteria2.test", "udp-mtu": 600,
        }
        client_config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [node] + [node | {"name": name} | value for name, value in variants.items()],
            "rules": [f"DOMAIN,{name.lower()}.invalid,{name}" for name in variants] + ["MATCH,Relay"],
        }
        with (
            running_service(server_binary or reference, json.dumps(server_config), ready),
            running_service(
                client, json.dumps(client_config), proxy,
                environment={"SSL_CERT_FILE": str(authority[0])},
            ),
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, origin)
            view = request(controller, "/proxies/Relay")["body"]
            results["hysteria2-inventory"] = {
                field: view[field] for field in ("name", "type", "udp", "uot", "alive")
            }
            results["hysteria2-tcp-domain"] = stream_probe(
                proxy, "hysteria2-target.invalid", origin, STREAM_PAYLOAD * 4,
            )
            results["hysteria2-tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"ipv6")
            with ThreadPoolExecutor(max_workers=3) as workers:
                streams = [
                    workers.submit(stream_probe, proxy, LOOPBACK, origin, bytes([index]) * 8192)
                    for index in range(3)
                ]
                results["hysteria2-tcp-concurrent"] = all(stream.result() for stream in streams)
            results["hysteria2-reject-target"] = rejects(proxy, LOOPBACK, refused.getsockname()[1])
            for name in ("BadPassword", "BadName", "BadPin", "NoClientCert"):
                results[f"hysteria2-reject-{name.lower()}"] = rejects(
                    proxy, name.lower() + ".invalid", origin,
                )
            for name in ("Pin", "Skip", "Name", "ClientCert"):
                results[f"hysteria2-tls-{name.lower()}"] = stream_probe(
                    proxy, name.lower() + ".invalid", origin, b"authenticated",
                )
            addr4 = socks_address(*first.getsockname())
            addr6 = socks_address(*second.getsockname()[:2])
            peer = wait_for_udp(client1, proxy, first, addr4)
            results["hysteria2-udp-multitarget"] = (
                round_trip(client1, proxy, second, addr6, addr6)[0] == "::1"
                and round_trip(client1, proxy, first, addr4, addr4) == peer
            )
            results["hysteria2-udp-isolated"] = (
                round_trip(client2, proxy, first, addr4, addr4) != peer
            )
            results["hysteria2-udp-fragmented"] = (
                round_trip(client1, proxy, first, addr4, addr4, bytes(range(250)) * 12) == peer
            )
            results["hysteria2-udp-empty"] = (
                round_trip(client1, proxy, first, addr4, addr4, b"") == peer
            )
    return results
