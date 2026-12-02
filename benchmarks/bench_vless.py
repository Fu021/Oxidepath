"""VLESS Vision benchmark profiles with a fixed mihomo TLS server."""

from contextlib import contextmanager
import json
import ssl

from reload_cases import available_ports
from run import LOOPBACK, running_process
from tls_fixtures import certificate_authority, issue_certificate
from vless_cases import UUID
from vless_vision_cases import FLOW, SERVER_NAME


@contextmanager
def vision_server(reference, directory):
    authority = certificate_authority(directory)
    certificate, key = issue_certificate(
        directory, authority, "vision-server",
        f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
    )
    upstream, = available_ports(1)
    config = {
        "log-level": "silent",
        "listeners": [{
            "name": "benchmark", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID, "flow": FLOW}], "certificate": certificate.read_text(),
            "private-key": key.read_text(),
        }],
        "rules": ["IN-NAME,benchmark,DIRECT", "MATCH,REJECT"],
    }
    with running_process(reference, json.dumps(config), upstream) as (_, process):
        yield upstream, authority[0], process, None


@contextmanager
def vision_probe_server(reference, directory):
    authority = certificate_authority(directory)
    certificate, key = issue_certificate(
        directory, authority, "vision-probe",
        f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
    )
    upstream, = available_ports(1)
    config = {
        "log-level": "debug",
        "listeners": [{
            "name": "benchmark", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID, "flow": FLOW}], "certificate": certificate.read_text(),
            "private-key": key.read_text(),
        }],
        "rules": ["IN-NAME,benchmark,DIRECT", "MATCH,REJECT"],
    }
    with running_process(reference, json.dumps(config), upstream) as (service_dir, process):
        yield upstream, service_dir / "proxy.log", process


def client_config(proxy, upstream, _fingerprint):
    return json.dumps({
        "mixed-port": proxy,
        "log-level": "silent",
        "allow-lan": False,
        "proxies": [{
            "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
            "uuid": UUID, "flow": FLOW, "tls": True, "servername": SERVER_NAME,
            "skip-cert-verify": True,
        }],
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
