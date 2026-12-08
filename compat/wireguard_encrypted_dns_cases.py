import json
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK
from hysteria2_cases import rejects
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket
from wireguard_cases import DOH3_PORT, DOH_PORT, DOQ_PORT, DOT_PORT, IPV4, IPV6, PRIVATE, PUBLIC, b64, wait_for_wireguard, wireguard_echo
from wireguard_dns_cases import DNS4, DNS6, probe_udp


def exercise_wireguard_encrypted_dns(binary, fixture, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "wireguard-dns",
            f"subjectAltName=IP:{IPV4},IP:{IPV6}\nextendedKeyUsage=serverAuth\n",
        )
        cases = (
            ("dot", f"tls://{IPV4}:{DOT_PORT}", True, True),
            ("doh", f"https://[{IPV6}]:{DOH_PORT}/query", True, True),
            ("dot-untrusted", f"tls://{IPV4}:{DOT_PORT}", False, False),
            ("doh-untrusted", f"https://{IPV4}:{DOH_PORT}/query", False, False),
            ("doq", f"quic://{IPV4}:{DOQ_PORT}", True, True),
            ("doh3", f"https://[{IPV6}]:{DOH3_PORT}/query#h3=true", True, True),
            ("doq-untrusted", f"quic://{IPV4}:{DOQ_PORT}", False, False),
            ("doh3-untrusted", f"https://{IPV4}:{DOH3_PORT}/query#h3=true", False, False),
        )
        for label, nameserver, trusted, passes in cases:
            with wireguard_echo(fixture, dns_tls=(certificate, key)) as (endpoint, echo), udp_socket(timeout=3) as sender:
                proxy, = available_ports(1, udp=True)
                config = {
                    "mixed-port": proxy, "ipv6": True, "proxies": [{
                        "name": "Relay", "type": "wireguard", "server": LOOPBACK, "port": endpoint,
                        "private-key": b64(PRIVATE), "public-key": b64(PUBLIC),
                        "ip": "10.88.0.2", "ipv6": "fd88::2", "udp": True, "persistent-keepalive": 3,
                        "remote-dns-resolve": True, "dns": [nameserver],
                    }],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                environment = {"SSL_CERT_FILE": str(authority[0])} if trusted else {}
                prefix = f"wireguard-remote-dns-{label}"
                with running_service(binary, json.dumps(config), proxy, environment=environment):
                    wait_for_stream(proxy, ready)
                    wait_for_wireguard(proxy, echo)
                    if not passes:
                        results[f"{prefix}-rejected"] = rejects(proxy, DNS4, echo)
                        continue
                    for family, name, ip in ((4, DNS4, IPV4), (6, DNS6, IPV6)):
                        results[f"{prefix}-tcp-ipv{family}"] = stream_probe(proxy, name, echo, b"encrypted-dns-tcp")
                        results[f"{prefix}-udp-ipv{family}"] = probe_udp(
                            sender, proxy, socks_address(name, echo), socks_address(ip, echo),
                        )
    return results
