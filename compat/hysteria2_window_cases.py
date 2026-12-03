import json
from pathlib import Path
import tempfile
import time

from controller_cases import TIMEOUT
from hysteria2_cases import PASSWORD
from hysteria2_handshake_cases import BASE, SNI, client_config, start_connect
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from vless_xhttp_h3_cases import forwarder


STREAM = "initial-stream-receive-window"
CONNECTION = "initial-connection-receive-window"


def exercise_hysteria2_windows(binary, reference, fixture, running_service, check_config):
    results = {}
    for label, options in (
        ("negative-number", {STREAM: -1}),
        ("negative-text", {STREAM: "-1"}),
        ("positive-sign", {CONNECTION: "+8192"}),
        ("uint64-text", {CONNECTION: "0xffff_ffff_ffff_ffff"}),
        ("overflow-text", {CONNECTION: "18446744073709551616"}),
        ("bool", {STREAM: True}),
        ("list", {CONNECTION: [8192]}),
    ):
        results[f"hysteria2-window-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [BASE | {"port": 443} | options]}),
        )

    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "hysteria2-windows",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        for label, options in (
            ("default", {}),
            ("null-zero", {STREAM: None, CONNECTION: 0}),
            ("stream-only", {STREAM: 8192}),
            ("connection-only", {CONNECTION: 12288}),
            ("string-float", {STREAM: "0x40_00", CONNECTION: 43008.5}),
            ("quic-varint-limit", {STREAM: (1 << 62) - 1, CONNECTION: (1 << 62) - 1}),
        ):
            with tempfile.NamedTemporaryFile(dir=directory) as capture, forwarder(
                fixture, ready, certificate, key, "transport-parameters", capture=capture,
            ) as upstream:
                proxy, = available_ports(1, udp=True)
                node = BASE | {"port": upstream} | options
                config = client_config(proxy, [node], ready)
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    with start_connect(proxy, "target.invalid:80"):
                        results[f"hysteria2-window-wire-{label}"] = read_windows(Path(capture.name))

        upstream, server_ready, proxy = available_ports(3, udp=True)
        server = {
            "mixed-port": server_ready,
            "listeners": [{
                "type": "hysteria2", "name": "Upstream", "listen": "127.0.0.1",
                "port": upstream, "users": {"fixture": PASSWORD},
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            }],
            "rules": ["MATCH,DIRECT"],
        }
        node = BASE | {"port": upstream, STREAM: 8192, CONNECTION: 12288}
        config = client_config(proxy, [node], ready)
        with running_service(reference, json.dumps(server), server_ready):
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                results["hysteria2-window-small-stream-forwarding"] = stream_probe(
                    proxy, "127.0.0.1", origin, bytes(range(256)) * 768,
                )
    return results


def read_windows(capture):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        observed = capture.read_text(encoding="utf-8")
        if "\n" in observed:
            return json.loads(observed.splitlines()[0])
        time.sleep(0.01)
    raise TimeoutError("Hysteria2 QUIC transport parameters were not observed")
