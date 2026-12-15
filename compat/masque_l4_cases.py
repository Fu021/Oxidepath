"""Loopback observations of the MASQUE HTTP/3 L4 proxy mode."""

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from controller_cases import LOOPBACK, SECRET, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from trusttunnel_wire_cases import recorder, collect


TARGET = "target.masque.invalid"


def key_material(directory):
    server = ec.generate_private_key(ec.SECP256R1())
    client = ec.generate_private_key(ec.SECP256R1())
    other = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback MASQUE fixture")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(server.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(server, hashes.SHA256()))
    certificate = directory / "server.pem"
    key = directory / "server-key.pem"
    certificate.write_bytes(cert.public_bytes(ser.Encoding.PEM))
    key.write_bytes(server.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))

    def public(private):
        return base64.b64encode(private.public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo,
        )).decode()

    client_key = base64.b64encode(client.private_bytes(
        ser.Encoding.DER, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption(),
    )).decode()
    client_pub = directory / "client-key.der"
    client_pub.write_bytes(base64.b64decode(public(client)))
    return certificate, key, client_key, public(server), public(other), client_pub


def exercise_masque_l4(binary, trusttunnel_fixture, running_service, check_config):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        certificate, key, private, public, other, client_pub = key_material(Path(temp))

        def node(port, /, **options):
            return {
                "name": "L4", "type": "masque", "network": "h3-l4proxy",
                "server": LOOPBACK, "port": port,
                "private-key": private, "public-key": public, "udp": True,
            } | options

        for label, options in (
            ("default", {}), ("bad-private-key", {"private-key": "invalid"}),
            ("bad-public-key", {"public-key": "invalid"}),
            ("negative-timeout", {"handshake-timeout": -1}),
            ("sni", {"sni": "custom.masque.invalid"}), ("skip-verify", {"skip-cert-verify": True}),
            ("stack-null", {"ip-stack": None}), ("stack-mode-null", {"ip-stack": {"mode": None}}),
            ("stack-cc-null", {"ip-stack": {"congestion-controller": None}}),
            ("stack-bad-mode", {"ip-stack": {"mode": 123}}), ("stack-bad-type", {"ip-stack": True}),
            ("unknown-stack-field", {"ip-stack": {"type": "invalid"}}),
            ("invalid-stack-mode", {"ip-stack": {"mode": "invalid"}}),
        ):
            results[f"masque-l4-config-{label}"] = check_config(binary, json.dumps({"proxies": [node(443, **options)]}))

        for label, options in (
            ("pinned", {}), ("wrong-pin", {"public-key": other}),
            ("skip-pin", {"public-key": other, "skip-cert-verify": True}),
        ):
            with recorder(trusttunnel_fixture, certificate, key, client_pub) as (upstream, records):
                proxy, controller = available_ports(2)
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET, "proxies": [node(upstream, **options)], "hosts": {TARGET: "127.0.0.8"},
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,L4"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    prefix = f"masque-l4-{label}"
                    view = request(controller, "/proxies/L4")["body"]
                    results[prefix + "-view"] = {field: view.get(field) for field in ("type", "udp", "uot")}
                    if label == "wrong-pin":
                        results[prefix + "-rejected"] = rejects(proxy, TARGET, 8766)
                    else:
                        results[prefix + "-tcp"] = [
                            stream_probe(proxy, TARGET, 8766, STREAM_PAYLOAD),
                            stream_probe(proxy, "::1", 8767, b"ipv6 l4 proxy"),
                        ]
                    observed = collect(records)
                    results[prefix + "-wire"] = [
                        {field: record[field] for field in ("authority", "method", "headers", "carrier")}
                        for record in observed
                    ]
                    if observed:
                        results[prefix + "-reuse"] = len({record["peer"] for record in observed}) == 1
    return results


def exercise_masque_l4_dns(binary, trusttunnel_fixture, running_service, check_config):
    """Tunnel DNS for L4 nodes goes through the node's own CONNECT streams."""
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        certificate, key, private, public, _, client_pub = key_material(Path(temp))
        base = {
            "name": "L4", "type": "masque", "network": "h3-l4proxy", "server": LOOPBACK,
            "private-key": private, "public-key": public,
        }
        bad = base | {"port": 443, "remote-dns-resolve": True, "dns": ["udp://["]}
        results["masque-l4-dns-config-bad-url"] = check_config(binary, json.dumps({"proxies": [bad]}))
        for label, options in (
            ("tcp", {"remote-dns-resolve": True, "dns": ["tcp://192.0.2.53:53"]}),
            ("udp", {"remote-dns-resolve": True, "dns": ["udp://192.0.2.53:53"]}),
            ("disabled", {"dns": ["tcp://192.0.2.53:53"]}),
            ("tcp-ipv4", {"remote-dns-resolve": True, "dns": ["tcp://192.0.2.53:53"], "ip-version": "ipv4"}),
        ):
            with recorder(trusttunnel_fixture, certificate, key, client_pub) as (upstream, records):
                proxy, = available_ports(1)
                config = {
                    "mixed-port": proxy, "proxies": [base | {"port": upstream} | options],
                    "hosts": {"static.masque.invalid": "127.0.0.8"},
                    "dns": {"enable": True, "nameserver": ["rcode://name_error"]},
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,L4"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    outcomes = []
                    for host in ("lookup.masque.invalid", "lookup.masque.invalid", "static.masque.invalid", "127.0.0.9", "::1"):
                        try:
                            outcomes.append(stream_probe(proxy, host, 8766, b"l4-dns", timeout=3))
                        except (ConnectionError, TimeoutError):
                            outcomes.append(False)
                    seen = collect(records, 0.5)
                    prefix = f"masque-l4-dns-{label}"
                    results[prefix + "-tcp"] = outcomes
                    results[prefix + "-connects"] = [record["authority"] for record in seen if "authority" in record]
                    results[prefix + "-queries"] = sorted(f"{record['dns']} {record['type']}" for record in seen if "dns" in record)
    return results
