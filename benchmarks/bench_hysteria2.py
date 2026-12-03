"""Fixed-version Hysteria2 server and client profiles for loopback benchmarks."""

from contextlib import contextmanager
import hashlib
import json
import ssl

from hysteria2_cases import PASSWORD
from reload_cases import available_ports
from run import LOOPBACK, running_process
from tls_fixtures import certificate_authority, issue_certificate


NAME = "hysteria2.test"


@contextmanager
def hysteria2_server(reference, directory):
    authority = certificate_authority(directory)
    certificate, key = issue_certificate(
        directory, authority, "hysteria2-server",
        f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n",
    )
    upstream, ready = available_ports(2, udp=True)
    pem = certificate.read_text()
    config = {
        "mixed-port": ready,
        "log-level": "silent",
        "listeners": [{
            "name": "benchmark", "type": "hysteria2", "listen": LOOPBACK, "port": upstream,
            "users": {"test": PASSWORD}, "certificate": pem, "private-key": key.read_text(),
        }],
        "rules": ["IN-NAME,benchmark,DIRECT", "MATCH,REJECT"],
    }
    with running_process(reference, json.dumps(config), ready) as (_, process):
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        yield upstream, authority[0], process, fingerprint


def client_config(proxy, upstream, fingerprint=None):
    options = {"fingerprint": fingerprint} if fingerprint else {}
    return json.dumps({
        "mixed-port": proxy,
        "log-level": "silent",
        "allow-lan": False,
        "proxies": [{
            "name": "Relay", "type": "hysteria2", "server": LOOPBACK, "port": upstream,
            "password": PASSWORD, "sni": NAME, "udp": True, **options,
        }],
        "rules": ["MATCH,Relay"],
    })
