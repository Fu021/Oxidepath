"""Loopback client and fixed mihomo server profiles for Trojan and Shadowsocks."""

from contextlib import contextmanager
import json

from reload_cases import available_ports
from run import LOOPBACK, running_process
from shadowsocks_cases import PASSWORD as SHADOWSOCKS_PASSWORD
from shadowsocks2022_cases import password as ss2022_password
from snell_cases import PSK
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD as TROJAN_PASSWORD
from tuic_cases import PASSWORD as TUIC_PASSWORD
from vless_cases import UUID


TROJAN_SNI = "trojan.test"
CIPHERS = {
    "ss-aes-gcm": ("aes-128-gcm", SHADOWSOCKS_PASSWORD),
    "ss-chacha": ("chacha20-ietf-poly1305", SHADOWSOCKS_PASSWORD),
    "ss-2022": ("2022-blake3-aes-128-gcm", ss2022_password(16, 1)),
}
EXTENDED = {
    "vmess-aead": {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm"},
    "vless-tcp": {"type": "vless", "uuid": UUID},
    "vless-tls": {"type": "vless", "uuid": UUID, "tls": True, "servername": "vless.test"},
    "snell-v3": {"type": "snell", "version": 3, "psk": PSK},
    "tuic-v5": {"type": "tuic", "uuid": UUID, "password": TUIC_PASSWORD, "sni": "tuic.test",
                "udp-relay-mode": "native"},
}
TLS_PROFILES = {"trojan": TROJAN_SNI, "vless-tls": "vless.test", "tuic-v5": "tuic.test"}
PROFILES = ("trojan", *CIPHERS, *EXTENDED)


@contextmanager
def classic_server(reference, directory, profile):
    ports = available_ports(2 if profile == "tuic-v5" else 1, udp=True)
    upstream = ports[0]
    ready = ports[-1]
    listener = {"name": "benchmark", "listen": LOOPBACK, "port": upstream}
    sni = TLS_PROFILES.get(profile)
    if sni:
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, f"{profile}-server",
            f"subjectAltName=DNS:{sni}\nextendedKeyUsage=serverAuth\n",
        )
        listener |= {"certificate": certificate.read_text(), "private-key": key.read_text()}
    if profile == "trojan":
        listener |= {
            "type": "trojan", "users": [{"username": "test", "password": TROJAN_PASSWORD}],
        }
    elif profile in CIPHERS:
        cipher, password = CIPHERS[profile]
        listener |= {
            "type": "shadowsocks", "cipher": cipher, "password": password, "udp": True,
        }
    elif profile == "snell-v3":
        listener |= EXTENDED[profile] | {"udp": True}
    elif profile == "tuic-v5":
        listener |= {"type": "tuic", "users": {UUID: TUIC_PASSWORD}}
    else:
        listener |= {"type": EXTENDED[profile]["type"], "users": [{"username": "test", "uuid": UUID}]}
        if profile == "vless-tcp":
            listener["allow-insecure"] = True
    config = {
        "log-level": "silent", "listeners": [listener],
        "rules": ["IN-NAME,benchmark,DIRECT", "MATCH,REJECT"],
    }
    if ready != upstream:
        config["mixed-port"] = ready
    with running_process(reference, json.dumps(config), ready) as (_, process):
        yield upstream, None, process, None


def client_config(proxy, upstream, profile):
    node = {"name": "Relay", "server": LOOPBACK, "port": upstream, "udp": True}
    if profile == "trojan":
        node |= {"type": "trojan", "password": TROJAN_PASSWORD, "sni": TROJAN_SNI}
    elif profile in CIPHERS:
        cipher, password = CIPHERS[profile]
        node |= {"type": "ss", "cipher": cipher, "password": password}
    else:
        node |= EXTENDED[profile]
        if profile == "tuic-v5":
            node.pop("udp")
    if profile in TLS_PROFILES:
        node["skip-cert-verify"] = True
    return json.dumps({
        "mixed-port": proxy, "log-level": "silent", "allow-lan": False,
        "proxies": [node], "rules": ["MATCH,Relay"],
    })
