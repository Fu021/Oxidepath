import base64
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile

from anytls_cases import PASSWORD, rejects
from anytls_fingerprint_cases import CHROME, FINGERPRINTS, request_hello
from controller_cases import LOOPBACK, TIMEOUT
from dns_cases import dns_upstream, upstream_response
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


PRIVATE_NAME = "anytls-ech.test"
COVER_NAME = "anytls-cover.test"
PROXY_HOST = "anytls-upstream.test"
DIRECT_HOST = "anytls-direct.test"
ECH_FINGERPRINTS = (*CHROME, "firefox", "firefox120")


def ech_keypair(reference):
    output = subprocess.check_output(
        [reference, "generate", "ech-keypair", COVER_NAME], text=True, timeout=TIMEOUT,
    )
    config, key = output.split("\nKey: ", 1)
    return config.removeprefix("Config: ").strip(), key.strip() + "\n"


def ech_dns(host, config, address_name):
    encoded = base64.b64decode(config)
    record = struct.pack("!HBHH", 1, 0, 5, len(encoded)) + encoded
    answers = {(f"{host}.", 65): (record, 60), (f"{address_name}.", 1): (LOOPBACK, 60)}
    return dns_upstream(lambda packet, queries, protocol: upstream_response(
        packet, queries, protocol, answers,
    ))


def exercise_anytls_ech(binary, reference, running_service, check_config, socks_address):
    config, ech_key = ech_keypair(reference)
    other_config, _ = ech_keypair(reference)
    trailing_config = base64.b64encode(base64.b64decode(config) + b"extra").decode()
    invalid_length = base64.b64encode(b"\x00\x01" + base64.b64decode(config)[2:]).decode()
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin() as ready,
        udp_socket(timeout=TIMEOUT) as datagram, udp_socket(timeout=TIMEOUT) as client,
        ech_dns(PRIVATE_NAME, config, DIRECT_HOST) as primary,
        ech_dns("anytls-override.test", config, PROXY_HOST) as policy,
        dns_upstream() as dedicated,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "anytls-ech",
            f"subjectAltName=DNS:{PRIVATE_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        upstream, proxy, upstream_ready = available_ports(3, udp=True)
        server_config = {
            "mixed-port": upstream_ready,
            "listeners": [{
                "name": "server", "type": "anytls", "listen": LOOPBACK, "port": upstream,
                "users": {"test": PASSWORD}, "certificate": certificate.read_text(),
                "private-key": key.read_text(), "ech-key": ech_key,
            }],
            "hosts": {"anytls-target.invalid": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        node = {
            "name": "Relay", "type": "anytls", "server": LOOPBACK, "port": upstream,
            "password": PASSWORD, "sni": PRIVATE_NAME, "udp": True,
        }
        target = "anytls-target.invalid"
        udp_port = datagram.getsockname()[1]
        options = [
            ("disabled", {"enable": False, "config": "invalid!"}, True),
            ("inline", {"enable": True, "config": config}, True),
            ("wrong-key", {"enable": True, "config": other_config}, False),
            ("malformed-list", {"enable": True, "config": "AAE="}, False),
            ("trailing-data", {"enable": True, "config": trailing_config}, False),
            ("invalid-length", {"enable": True, "config": invalid_length}, False),
            ("dns", {"enable": True}, True),
            ("missing-record", {"enable": True, "query-server-name": "missing-ech.test"}, False),
        ]
        results = {
            f"anytls-ech-config-{label}": check_config(
                binary, json.dumps({"proxies": [node | {"ech-opts": ech}]}),
            )
            for label, ech in [
                ("disabled", options[0][1]),
                ("inline", options[1][1]),
                ("invalid-base64", {"enable": True, "config": "invalid!"}),
                ("malformed-list", options[3][1]),
            ]
        }
        upstream_url = lambda server: f"udp://{LOOPBACK}:{server.server_address[1]}"
        environment = {"SSL_CERT_FILE": str(authority[0])}
        with running_service(reference, json.dumps(server_config), upstream):
            wait_for_stream(upstream_ready, ready)
            for label, ech, success in options + [
                ("dns-override", {"enable": True, "query-server-name": "anytls-override.test"}, True),
            ]:
                dns = {"enable": True, "nameserver": [upstream_url(primary)]}
                selected = node | {"ech-opts": ech}
                if label == "dns-override":
                    dns["proxy-server-nameserver"] = [upstream_url(dedicated)]
                    dns["proxy-server-nameserver-policy"] = {
                        "anytls-override.test": [upstream_url(policy)],
                        PROXY_HOST: [upstream_url(policy)],
                    }
                    selected["server"] = PROXY_HOST
                contents = {
                    "mixed-port": proxy, "dns": dns,
                    "proxies": [selected],
                    "rules": [f"DST-PORT,{origin},Relay", f"DST-PORT,{udp_port},Relay", "MATCH,DIRECT"],
                }
                with running_service(binary, json.dumps(contents), proxy, environment=environment):
                    wait_for_stream(proxy, ready)
                    if success:
                        passed = stream_probe(proxy, target, origin, b"anytls-ech")
                    else:
                        passed = rejects(proxy, target, origin)
                    results[f"anytls-ech-{label}"] = passed
                    if label == "inline":
                        address = socks_address(LOOPBACK, udp_port)
                        round_trip(client, proxy, datagram, address, address)
                        results["anytls-ech-inline-udp"] = True
                    if label == "dns-override":
                        results["anytls-ech-dns-direct"] = stream_probe(
                            proxy, DIRECT_HOST, ready, b"direct",
                        )
            for fingerprint in FINGERPRINTS:
                prefix = f"anytls-ech-fingerprint-{fingerprint}"
                selected = node | {
                    "client-fingerprint": fingerprint,
                    "ech-opts": {"enable": True, "config": config},
                }
                results[f"{prefix}-config"] = check_config(
                    binary, json.dumps({"proxies": [selected]}),
                )
                contents = {
                    "mixed-port": proxy, "proxies": [selected],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                if fingerprint in ECH_FINGERPRINTS:
                    with socket.create_server((LOOPBACK, 0)) as wire:
                        wire.settimeout(TIMEOUT)
                        wire_config = contents | {"proxies": [
                            selected | {"port": wire.getsockname()[1]},
                        ]}
                        with running_service(binary, json.dumps(wire_config), proxy):
                            wait_for_stream(proxy, ready)
                            hello = request_hello(
                                wire, proxy, socks_address, ordered=False,
                                ech_id=base64.b64decode(config)[6],
                            )
                            results[f"{prefix}-outer"] = {
                                key: hello[key] for key in (
                                    "sni", "key-shares", "alpn", "cert-compression", "ech-encrypted",
                                )
                            }
                    with running_service(binary, json.dumps(contents), proxy, environment=environment):
                        wait_for_stream(proxy, ready)
                        results[f"{prefix}-tcp"] = stream_probe(
                            proxy, target, origin, bytes(range(256)) * 256,
                        )
                        address = socks_address(LOOPBACK, udp_port)
                        round_trip(client, proxy, datagram, address, address)
                        results[f"{prefix}-udp"] = True
                    selected["ech-opts"] = {"enable": True, "config": other_config}
                with running_service(binary, json.dumps(contents), proxy, environment=environment):
                    wait_for_stream(proxy, ready)
                    results[f"{prefix}-rejected"] = rejects(proxy, target, origin)
            contents = {
                "mixed-port": proxy,
                "dns": {"enable": True, "nameserver": [upstream_url(primary)]},
                "proxies": [node | {
                    "client-fingerprint": "firefox", "ech-opts": {"enable": True},
                }],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            with running_service(binary, json.dumps(contents), proxy, environment=environment):
                wait_for_stream(proxy, ready)
                results["anytls-ech-fingerprint-firefox-dns"] = stream_probe(
                    proxy, target, origin, b"anytls-ech-dns",
                )
        results["anytls-ech-dns-private-name"] = primary.queries["udp", f"{PRIVATE_NAME}.", 65] > 0
        results["anytls-ech-dns-dedicated"] = (
            policy.queries["udp", "anytls-override.test.", 65] > 0
            and primary.queries["udp", "anytls-override.test.", 65] == 0
            and dedicated.queries["udp", "anytls-override.test.", 65] == 0
        )
        results["anytls-ech-dns-proxy-address"] = (
            policy.queries["udp", f"{PROXY_HOST}.", 1] > 0
            and primary.queries["udp", f"{PROXY_HOST}.", 1] == 0
            and dedicated.queries["udp", f"{PROXY_HOST}.", 1] == 0
        )
        return results
