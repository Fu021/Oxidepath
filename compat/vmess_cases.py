import json
from pathlib import Path
import tempfile

from controller_cases import LOOPBACK, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp


UUID = "20c69ac0-c42a-405d-b78e-4733c4341950"
CIPHERS = ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero")
USER = "oxidepath-vmess-fixture"


def forwards(proxy, host, target):
    try:
        return stream_probe(proxy, host, target, b"VMess probe", timeout=1)
    except (ConnectionError, TimeoutError):
        return False


def exercise_vmess(client, reference, running_service, check_config, socks_address):
    results = {}
    node = {
        "name": "Relay", "type": "vmess", "server": LOOPBACK, "port": 4443,
        "uuid": UUID, "alterId": 0, "udp": True,
    }
    for name, options in (
        ("missing-cipher", {}),
        ("unknown-cipher", {"cipher": "invalid"}),
        ("chacha-ietf-alias", {"cipher": "chacha20-ietf-poly1305"}),
        ("uppercase-cipher", {"cipher": "AES-128-GCM"}),
        ("short-uuid", {"cipher": "aes-128-gcm", "uuid": USER}),
        ("unknown-network", {"cipher": "aes-128-gcm", "network": "invalid"}),
    ):
        results[f"vmess-config-{name}"] = check_config(
            client, json.dumps({"proxies": [node | options]}),
        )
    with (
        stream_origin() as target, stream_origin("::1") as target6, udp_socket() as udp_origin,
        udp_socket("::1") as udp_origin6, udp_socket() as sender,
        tempfile.TemporaryDirectory() as temporary,
    ):
        upstream, ready = available_ports(2, udp=True)
        domain = "target.vmess.invalid"
        mapped = "mapped.vmess.invalid"
        wrong = "wrong.vmess.invalid"
        listener = {
            "name": "upstream", "type": "vmess", "listen": LOOPBACK, "port": upstream,
            "users": [{"username": "fixture", "uuid": UUID}, {"username": "mapped", "uuid": USER}],
        }
        server = {
            "mixed-port": ready,
            "listeners": [listener],
            "hosts": {domain: LOOPBACK, mapped: LOOPBACK, wrong: LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        address = socks_address(*udp_origin.getsockname())
        address6 = socks_address(*udp_origin6.getsockname()[:2])
        with running_service(reference, json.dumps(server), ready):
            for cipher in CIPHERS:
                proxy, controller = available_ports(2, udp=True)
                relay = node | {"port": upstream, "cipher": cipher}
                config = {
                    "mixed-port": proxy,
                    "external-controller": f"{LOOPBACK}:{controller}",
                    "proxies": [relay],
                    "rules": ["MATCH,Relay"],
                }
                with running_service(client, json.dumps(config), proxy):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, target)
                    prefix = f"vmess-{cipher}"
                    view = request(controller, "/proxies/Relay")["body"]
                    results[f"{prefix}-inventory"] = {
                        field: view[field] for field in ("type", "udp", "uot", "xudp")
                    }
                    results[f"{prefix}-tcp-domain"] = stream_probe(
                        proxy, domain, target, STREAM_PAYLOAD,
                    )
                    results[f"{prefix}-tcp-ipv6"] = stream_probe(proxy, "::1", target6, b"ipv6")
                    results[f"{prefix}-udp"] = bool(wait_for_udp(sender, proxy, udp_origin, address))
            for encoding in ("fixed", "packetaddr", "xudp"):
                proxy, controller = available_ports(2, udp=True)
                relay = node | {
                    "port": upstream, "cipher": "aes-128-gcm", "global-padding": True,
                }
                if encoding != "fixed":
                    relay["packet-encoding"] = encoding
                config = {
                    "mixed-port": proxy,
                    "external-controller": f"{LOOPBACK}:{controller}",
                    "proxies": [relay],
                    "rules": ["MATCH,Relay"],
                }
                if encoding == "fixed":
                    config["proxies"].extend([
                        relay | {"name": "Mapped", "uuid": USER},
                        relay | {"name": "Wrong", "uuid": "unexpected-user"},
                    ])
                    config["rules"][:0] = [f"DOMAIN,{mapped},Mapped", f"DOMAIN,{wrong},Wrong"]
                with running_service(client, json.dumps(config), proxy):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, target)
                    prefix = f"vmess-{encoding}"
                    results[f"{prefix}-xudp"] = request(controller, "/proxies/Relay")["body"]["xudp"]
                    peer = wait_for_udp(sender, proxy, udp_origin, address)
                    results[f"{prefix}-udp-reuse"] = (
                        round_trip(sender, proxy, udp_origin, address, address, b"repeat") == peer
                    )
                    if encoding == "fixed":
                        results[f"{prefix}-udp-retains-destination"] = (
                            round_trip(sender, proxy, udp_origin, address6, address, b"fixed") == peer
                        )
                        results["vmess-large-tcp"] = stream_probe(
                            proxy, domain, target, bytes(range(256)) * 513,
                        )
                        results["vmess-mapped-uuid"] = forwards(proxy, mapped, target)
                        results["vmess-reject-uuid"] = not forwards(proxy, wrong, target)
                    else:
                        results[f"{prefix}-udp-second-destination"] = (
                            round_trip(sender, proxy, udp_origin6, address6, address6)[0] == "::1"
                        )

        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vmess",
            "subjectAltName=DNS:vmess.test\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        for network, secure in (("tcp", True), ("ws", False), ("ws", True), ("grpc", True)):
            upstream, ready, proxy = available_ports(3, udp=True)
            options = listener | {"port": upstream}
            relay = node | {"port": upstream, "cipher": "chacha20-poly1305", "network": network}
            if network == "ws":
                options["ws-path"] = "/vmess"
                relay["ws-opts"] = {"path": "/vmess?test=1", "headers": {"Host": "vmess.test"}}
            if network == "grpc":
                options["grpc-service-name"] = "Oxidepath"
                relay["grpc-opts"] = {"grpc-service-name": "Oxidepath"}
            if secure:
                options |= {"certificate": certificate.read_text(), "private-key": key.read_text()}
                relay |= {"tls": True, "servername": "vmess.test"}
            server_config = server | {"listeners": [options], "mixed-port": ready}
            client_config = {"mixed-port": proxy, "proxies": [relay], "rules": ["MATCH,Relay"]}
            if secure:
                client_config["proxies"].append(relay | {"name": "Wrong", "servername": "wrong.test"})
                client_config["rules"].insert(0, f"DOMAIN,{wrong},Wrong")
            prefix = f"vmess-{network}-{'tls' if secure else 'plain'}"
            with (
                running_service(reference, json.dumps(server_config), ready),
                running_service(client, json.dumps(client_config), proxy, environment=trust),
            ):
                wait_for_stream(proxy, target)
                results[f"{prefix}-tcp"] = forwards(proxy, domain, target)
                results[f"{prefix}-udp"] = bool(wait_for_udp(sender, proxy, udp_origin, address))
                if secure:
                    results[f"{prefix}-reject-certificate"] = not forwards(proxy, wrong, target)
    return results
