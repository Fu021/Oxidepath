"""Loopback fixtures shared by the AnyTLS benchmark workloads."""

from contextlib import contextmanager
import json
from pathlib import Path

from anytls_cases import PADDING, PASSWORD
from reload_cases import available_ports
from run import LOOPBACK, running_process
from tls_fixtures import certificate_authority, issue_certificate


NAME = "anytls.test"
REUSE_RATE = 250
SESSION_OPTIONS = {
    "idle-session-check-interval": 30,
    "idle-session-timeout": 30,
    "min-idle-session": 1,
    "disable-reuse": False,
}


@contextmanager
def anytls_server(reference, directory):
    authority = certificate_authority(directory)
    certificate, key = issue_certificate(
        directory, authority, "anytls-server",
        f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n",
    )
    upstream, = available_ports(1)
    config = {
        "log-level": "silent",
        "listeners": [{
            "name": "benchmark", "type": "anytls", "listen": LOOPBACK, "port": upstream,
            "users": {"test": PASSWORD}, "certificate": certificate.read_text(),
            "private-key": key.read_text(), "padding-scheme": PADDING.decode(),
        }],
        "rules": ["IN-NAME,benchmark,DIRECT", "MATCH,REJECT"],
    }
    with running_process(reference, json.dumps(config), upstream) as (_, process):
        yield upstream, authority[0], process


def client_config(proxy, upstream):
    return json.dumps({
        "mixed-port": proxy,
        "log-level": "silent",
        "allow-lan": False,
        "proxies": [{
            "name": "Relay", "type": "anytls", "server": LOOPBACK, "port": upstream,
            "password": PASSWORD, "sni": NAME, "udp": True, **SESSION_OPTIONS,
        }],
        "rules": ["MATCH,Relay"],
    })


def upstream_sockets(port):
    established = set()
    observed = set()
    for table in ("tcp", "tcp6"):
        for line in Path(f"/proc/net/{table}").read_text().splitlines()[1:]:
            _, local, remote, state, *_ = line.split()
            local_port = int(local.split(":")[1], 16)
            remote_port = int(remote.split(":")[1], 16)
            if local_port != port or state == "0A":
                continue
            endpoint = (remote.split(":")[0], remote_port)
            observed.add(endpoint)
            if state == "01":
                established.add(endpoint)
    return established, observed
