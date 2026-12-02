"""Loopback client and fixed mihomo server profiles for Trojan and Shadowsocks."""

from contextlib import contextmanager
import json

from reload_cases import available_ports
from run import LOOPBACK, running_process
from shadowsocks_cases import PASSWORD as SHADOWSOCKS_PASSWORD
from shadowsocks2022_cases import password as ss2022_password
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD as TROJAN_PASSWORD


TROJAN_SNI = "trojan.test"
CIPHERS = {
    "ss-aes-gcm": ("aes-128-gcm", SHADOWSOCKS_PASSWORD),
    "ss-chacha": ("chacha20-ietf-poly1305", SHADOWSOCKS_PASSWORD),
    "ss-2022": ("2022-blake3-aes-128-gcm", ss2022_password(16, 1)),
}
PROFILES = ("trojan", *CIPHERS)


@contextmanager
def classic_server(reference, directory, profile):
    upstream, = available_ports(1, udp=True)
    listener = {"name": "benchmark", "listen": LOOPBACK, "port": upstream}
    if profile == "trojan":
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trojan-server",
            f"subjectAltName=DNS:{TROJAN_SNI}\nextendedKeyUsage=serverAuth\n",
        )
        listener |= {
            "type": "trojan", "users": [{"username": "test", "password": TROJAN_PASSWORD}],
            "certificate": certificate.read_text(), "private-key": key.read_text(),
        }
    else:
        cipher, password = CIPHERS[profile]
        listener |= {
            "type": "shadowsocks", "cipher": cipher, "password": password, "udp": True,
        }
    config = {
        "log-level": "silent", "listeners": [listener],
        "rules": ["IN-NAME,benchmark,DIRECT", "MATCH,REJECT"],
    }
    with running_process(reference, json.dumps(config), upstream) as (_, process):
        yield upstream, None, process, None


def client_config(proxy, upstream, profile):
    node = {"name": "Relay", "server": LOOPBACK, "port": upstream, "udp": True}
    if profile == "trojan":
        node |= {"type": "trojan", "password": TROJAN_PASSWORD, "sni": TROJAN_SNI, "skip-cert-verify": True}
    else:
        cipher, password = CIPHERS[profile]
        node |= {"type": "ss", "cipher": cipher, "password": password}
    return json.dumps({
        "mixed-port": proxy, "log-level": "silent", "allow-lan": False,
        "proxies": [node], "rules": ["MATCH,Relay"],
    })
