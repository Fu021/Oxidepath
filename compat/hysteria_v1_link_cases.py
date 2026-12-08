import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote, urlencode

from controller_cases import LOOPBACK, SECRET
from group_cases import select, selector
from hysteria2_cases import rejects
from hysteria_v1_cases import OBFS, PASSWORD, serve_hysteria_v1
from proxy_provider_cases import provider_view, wait_for_members
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_hysteria_v1_links(binary, server_binary, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        sni = "hy1-link.test"
        certificate, key = issue_certificate(
            directory, authority, "hy1-link",
            f"subjectAltName=DNS:{sni}\nextendedKeyUsage=serverAuth\n",
        )
        plain, obfuscated, proxy, controller = available_ports(4, udp=True)

        def link(port, name, **params):
            return f"hysteria://{LOOPBACK}:{port}/?{urlencode(params)}#{quote(name, safe='')}"

        regular = dict(peer=sni, auth=PASSWORD, up="30 Mbps", down="35 Mbps", alpn="hysteria")
        files = {
            "plain.txt": "\n".join([
                link(plain, "Plain Link", **regular),
                link(plain, "Plain Link", **(regular | {"auth": "wrong"})),
                link(plain, "Bad Name", **(regular | {"peer": "wrong.invalid"})),
            ]),
            "encoded.txt": base64.b64encode((link(
                obfuscated, "WeChat Link", peer="wrong.invalid", auth=PASSWORD, protocol="wechat-video",
                obfs=OBFS, upmbps=30, downmbps=35, insecure="True",
            ) + "\n").encode()).decode(),
        }
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-providers": {
                "plain": {"type": "file", "path": "plain.txt"},
                "encoded": {"type": "file", "path": "encoded.txt"},
            },
            "proxy-groups": [selector("Use", [], use=["plain", "encoded"])],
            "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Use"],
        }
        with (
            serve_hysteria_v1(server_binary, directory, plain, certificate, key),
            serve_hysteria_v1(server_binary, directory, obfuscated, certificate, key, protocol="wechat-video", obfs=OBFS),
            running_service(binary, json.dumps(config), proxy, files=files, environment={"SSL_CERT_FILE": str(authority[0])}),
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            wait_for_members(controller, "Use", ["Plain Link", "Plain Link-01", "Bad Name", "WeChat Link"])
            prefix = "hysteria-v1-provider-link"
            for provider in ("plain", "encoded"):
                results[f"{prefix}-{provider}-inventory"] = provider_view(controller, provider)["proxies"]
            for label, name in (("plain", "Plain Link"), ("wechat", "WeChat Link")):
                assert select(controller, "Use", name)["status"] == 204
                results[f"{prefix}-{label}-tcp"] = stream_probe(proxy, LOOPBACK, origin, b"hysteria-link")
                with udp_socket(timeout=3) as sender, udp_socket(timeout=3) as target:
                    address = socks_address(*target.getsockname())
                    first = round_trip(sender, proxy, target, address, address)
                    results[f"{prefix}-{label}-udp"] = round_trip(sender, proxy, target, address, address, b"") == first
            for label, name in (("bad-auth", "Plain Link-01"), ("bad-name", "Bad Name")):
                assert select(controller, "Use", name)["status"] == 204
                results[f"{prefix}-{label}"] = rejects(proxy, LOOPBACK, origin)
    return results
