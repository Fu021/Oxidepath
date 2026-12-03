import json
from pathlib import Path
import tempfile

from anytls_ech_cases import ech_dns, ech_keypair
from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import rejected
from udp_cases import round_trip, udp_socket
from vless_xhttp_cases import PATH, PAYLOAD, SERVER_ENV, TARGET
from vmess_cases import UUID


SERVER_NAME = "xhttp-ech.test"
QUERY_NAME = "xhttp-ech-config.test"


def exercise_xhttp_ech(binary, reference, running_service, socks_address):
    ech_config, ech_key = ech_keypair(reference)
    other_config, _ = ech_keypair(reference)
    inline = {"enable": True, "config": ech_config}
    wrong_key = {"enable": True, "config": other_config}
    dns_option = {"enable": True, "query-server-name": QUERY_NAME}
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as origin,
        stream_origin() as ready,
        udp_socket(timeout=TIMEOUT) as datagram,
        ech_dns(QUERY_NAME, ech_config, SERVER_NAME) as dns,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "xhttp-ech",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        tls = {
            "certificate": certificate.read_text(), "private-key": key.read_text(),
            "ech-key": ech_key,
        }
        plain, secure, quic, control, proxy = available_ports(5, udp=True)
        listener = {
            "type": "vless", "listen": LOOPBACK, "users": [{"uuid": UUID}],
            "xhttp-config": {"mode": "auto", "path": PATH, "host": SERVER_NAME},
        }
        server = {
            "listeners": [
                listener | {"name": "Plain", "port": plain, "allow-insecure": True},
                listener | {"name": "TLS", "port": secure} | tls,
            ],
            "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"],
        }
        h3 = {
            "mixed-port": control,
            "listeners": [{
                "type": "hysteria2", "name": "HTTP3", "listen": LOOPBACK, "port": quic,
                "users": {"fixture": "xhttp-ech-fixture"},
                "masquerade": f"http://{LOOPBACK}:{plain}",
            } | tls],
            "rules": ["MATCH,DIRECT"],
        }
        options = {
            "mode": "packet-up", "path": PATH, "host": SERVER_NAME,
            "sc-max-each-post-bytes": "16384", "sc-min-posts-interval-ms": "1",
        }
        node = {
            "name": "Relay", "type": "vless", "server": LOOPBACK, "uuid": UUID,
            "network": "xhttp", "udp": True, "tls": True, "servername": SERVER_NAME,
            "xhttp-opts": options,
        }
        download = {
            "port": quic, "tls": True, "alpn": ["h3"], "ech-opts": inline,
        }
        client = {
            "mixed-port": proxy,
            "dns": {"enable": True, "nameserver": [f"udp://{LOOPBACK}:{dns.server_address[1]}"]},
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
        }
        trust = {"SSL_CERT_FILE": str(authority[0])}
        udp_target = socks_address(*datagram.getsockname())
        with running_service(
            reference, json.dumps(server), plain, environment=SERVER_ENV,
        ), running_service(
            reference, json.dumps(h3), control, environment=SERVER_ENV,
        ):
            for protocol, port in (("http/1.1", secure), ("h2", secure), ("h3", quic), ("h3-download", plain)):
                for label, ech in (("inline", inline), ("dns", dns_option), ("wrong-key", wrong_key)):
                    if protocol == "h3-download":
                        selected = node | {
                            "port": port, "alpn": ["h2"], "tls": False,
                            "xhttp-opts": options | {"download-settings": download | {"ech-opts": ech}},
                        }
                    else:
                        selected = node | {"port": port, "alpn": [protocol], "ech-opts": ech}
                    prefix = f"vless-xhttp-ech-{protocol}-{label}"
                    query = ("udp", f"{QUERY_NAME}.", 65)
                    previous = dns.queries[query]
                    config = json.dumps(client | {"proxies": [selected]})
                    with running_service(binary, config, proxy, environment=trust):
                        wait_for_stream(proxy, ready)
                        if label == "wrong-key":
                            results[f"{prefix}-rejected"] = rejected(proxy, TARGET, origin)
                            continue
                        results[f"{prefix}-tcp"] = stream_probe(proxy, TARGET, origin, PAYLOAD)
                        with udp_socket(timeout=TIMEOUT) as sender:
                            try:
                                round_trip(sender, proxy, datagram, udp_target, udp_target)
                            except TimeoutError as error:
                                raise RuntimeError(f"{prefix} UDP round trip timed out") from error
                        results[f"{prefix}-udp"] = True
                    if label == "dns":
                        results[f"{prefix}-query"] = dns.queries[query] > previous
    return results
