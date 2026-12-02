"""VLESS TLS and Reality benchmarks with a fixed mihomo server."""

from contextlib import contextmanager
import json
import ssl

from http_inbound_cases import forward_relay
from reload_cases import available_ports
from run import LOOPBACK, running_process
from tls_fixtures import certificate_authority, issue_certificate
from vless_cases import UUID
from vless_reality_cases import COVER_NAME, SHORT_ID, Cover, configure_cover, keypair
from vless_vision_cases import FLOW, SERVER_NAME


@contextmanager
def vision_server(reference, directory, *, debug=False):
    authority = certificate_authority(directory)
    certificate, key = issue_certificate(
        directory, authority, "vision-probe" if debug else "vision-server",
        f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
    )
    upstream, = available_ports(1)
    config = {
        "log-level": "debug" if debug else "silent",
        "listeners": [{
            "name": "benchmark", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID, "flow": FLOW}], "certificate": certificate.read_text(),
            "private-key": key.read_text(),
        }],
        "rules": ["IN-NAME,benchmark,DIRECT", "MATCH,REJECT"],
    }
    with running_process(reference, json.dumps(config), upstream) as (service_dir, process):
        yield (upstream, authority[0], process, None), service_dir / "proxy.log"


@contextmanager
def reality_server(reference, directory, *, flow, debug=False):
    private, public = keypair()
    upstream, = available_ports(1)
    with forward_relay(Cover) as cover:
        authority, _, _ = configure_cover(cover, directory)
        config = {
            "log-level": "debug" if debug else "silent",
            "listeners": [{
                "name": "benchmark", "type": "vless", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "fixture", "uuid": UUID, "flow": flow}],
                "reality-config": {
                    "dest": f"{LOOPBACK}:{cover.server_address[1]}", "private-key": private,
                    "short-id": [SHORT_ID], "server-names": [COVER_NAME],
                },
            }],
            "rules": ["MATCH,DIRECT"],
        }
        with running_process(reference, json.dumps(config), upstream) as (service_dir, process):
            yield (upstream, authority, process, public), service_dir / "proxy.log"


def client_config(proxy, upstream, *, public_key=None, flow=FLOW):
    node = {
        "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
        "uuid": UUID, "flow": flow, "tls": True, "servername": SERVER_NAME,
    }
    if public_key is None:
        node["skip-cert-verify"] = True
    else:
        node |= {
            "servername": COVER_NAME, "client-fingerprint": "chrome",
            "reality-opts": {"public-key": public_key, "short-id": SHORT_ID},
        }
    return json.dumps({
        "mixed-port": proxy,
        "log-level": "silent",
        "allow-lan": False,
        "proxies": [node],
        "rules": ["MATCH,Relay"],
    })


def target_tls(directory):
    authority = certificate_authority(directory)
    certificate, key = issue_certificate(
        directory, authority, "vision-target",
        f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
    )
    client = ssl.create_default_context(cafile=str(authority[0]))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(certificate, key)
    client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1_3
    server.minimum_version = server.maximum_version = ssl.TLSVersion.TLSv1_3
    return client, server
