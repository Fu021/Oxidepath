from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import time

from controller_cases import LOOPBACK
from hysteria2_cases import PASSWORD
from hysteria2_handshake_cases import BASE, SNI, client_config
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


PAYLOAD = bytes(range(256)) * 768


def exercise_hysteria2_upload(binary, reference, running_service, check_config, socks_address):
    results = {}
    for label, value in (
        ("null", None), ("numeric", 1), ("negative", -1), ("float", 1.5),
        ("invalid-rate", "unlimited"), ("invalid-bool", True), ("invalid-list", [100]),
    ):
        results[f"hysteria2-up-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [BASE | {"port": 443, "up": value}]}),
        )

    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin("::1") as origin,
        stream_origin() as ready,
        udp_socket("::1", timeout=5) as udp_origin,
        udp_socket(timeout=5) as udp_client,
    ):
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "hysteria2-upload",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        upstream, limited, auto, server_ready, proxy = available_ports(5, udp=True)
        listener = {
            "type": "hysteria2", "name": "Upstream", "listen": LOOPBACK, "port": upstream,
            "users": {"fixture": PASSWORD},
            "certificate": certificate.read_text(), "private-key": key.read_text(),
        }
        server = {
            "mixed-port": server_ready, "ipv6": True,
            "listeners": [
                listener,
                listener | {"name": "Limited", "port": limited, "down": "1 Mbps"},
                listener | {"name": "Auto", "port": auto, "ignore-client-bandwidth": True},
            ],
            "rules": ["MATCH,DIRECT"],
        }
        cases = (
            ("client-limit", upstream, "1 Mbps", "200 Mbps"),
            ("server-limit", limited, "4 Mbps", "200 Mbps"),
            ("auto", auto, "1 Mbps", "200 Mbps"),
            ("unset-up", limited, None, "200 Mbps"),
            ("unset-down", limited, "1 Mbps", 0),
        )
        hosts = {f"{name}.invalid": "::1" for name, *_ in cases}
        server["hosts"] = hosts
        nodes = [
            BASE | {"name": name, "port": port, "up": up, "down": down}
            for name, port, up, down in cases
        ]
        config = client_config(proxy, nodes, ready)
        config["rules"][-1:] = [
            f"DOMAIN,{name}.invalid,{name}" for name, *_ in cases
        ] + [f"DST-PORT,{udp_origin.getsockname()[1]},client-limit", "MATCH,REJECT"]
        with (
            running_service(reference, json.dumps(server), server_ready),
            running_service(binary, json.dumps(config), proxy),
            ThreadPoolExecutor(max_workers=len(cases)) as workers,
        ):
            wait_for_stream(server_ready, ready)
            wait_for_stream(proxy, ready)
            for name, *_ in cases:
                assert stream_probe(proxy, f"{name}.invalid", origin, b"ready"), name
            udp_address = socks_address(*udp_origin.getsockname()[:2])
            results["hysteria2-up-udp"] = (
                round_trip(udp_client, proxy, udp_origin, udp_address, udp_address, PAYLOAD[:3000])[0] == "::1"
            )

            def upload(name):
                started = time.monotonic()
                forwarded = stream_probe(proxy, f"{name}.invalid", origin, PAYLOAD, timeout=6)
                elapsed = time.monotonic() - started
                return {"forwarded": forwarded, "paced": 0.9 <= elapsed < 3.8}

            trials = {name: workers.submit(upload, name) for name, *_ in cases}
            for name, trial in trials.items():
                results[f"hysteria2-up-{name}"] = trial.result()
    return results
