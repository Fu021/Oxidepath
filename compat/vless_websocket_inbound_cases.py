import json
from pathlib import Path
import socket
import tempfile

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from vless_cases import UUID


def http_status(port, path):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        with client.makefile("rb") as stream:
            client.sendall(
                f"GET {path} HTTP/1.1\r\nHost: ws-inbound.test\r\n"
                "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode()
            )
            return int(stream.readline().split()[1])


def exercise_vless_websocket_inbound(binary, reference, running_service):
    results = {}
    with stream_origin() as origin, tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-ws-inbound",
            "subjectAltName=DNS:ws-inbound.test\nextendedKeyUsage=serverAuth\n",
        )
        trusted = {"SSL_CERT_FILE": str(authority[0])}
        upstream, proxy = available_ports(2)
        listener = {
            "name": "server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"username": "test", "uuid": UUID}], "ws-path": "/vless",
        }
        server = {
            "hosts": {"ws-inbound.invalid": LOOPBACK},
            "rules": ["IN-NAME,server,DIRECT", "MATCH,REJECT"],
        }
        outbound = {
            "name": "Relay", "type": "vless", "server": LOOPBACK, "port": upstream,
            "uuid": UUID, "network": "ws",
        }
        for tls in (False, True):
            security = {
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            } if tls else {"allow-insecure": True}
            config = server | {"listeners": [listener | security]}
            with running_service(binary, json.dumps(config), upstream):
                if not tls:
                    results["vless-inbound-ws-wrong-path"] = http_status(upstream, "/wrong")
                    results["vless-inbound-ws-query"] = http_status(upstream, "/vless?a=b")
                for mode, path, extra in (
                    ("ws", "/vless?mode=standard", {}),
                    ("upgrade", "/vless?mode=raw", {"v2ray-http-upgrade": True}),
                    ("fast-open", "/vless?mode=fast", {
                        "v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True,
                    }),
                    ("early-data", "/vless?ed=2048", {}),
                    ("split-early-data", "/vless?ed=8", {}),
                ):
                    node = outbound | {
                        "tls": tls,
                        "ws-opts": {"path": path, "headers": {"Host": "ws-inbound.test"}} | extra,
                    }
                    client_config = {
                        "mixed-port": proxy, "proxies": [node],
                        "rules": ["DOMAIN,ws-inbound.invalid,Relay", "MATCH,DIRECT"],
                    }
                    with running_service(
                        reference, json.dumps(client_config), proxy, environment=trusted if tls else {},
                    ):
                        wait_for_stream(proxy, origin)
                        label = "wss" if tls else "ws"
                        results[f"vless-inbound-{label}-{mode}"] = stream_probe(
                            proxy, "ws-inbound.invalid", origin, STREAM_PAYLOAD,
                        )
    return results
