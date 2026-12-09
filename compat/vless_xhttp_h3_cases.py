from contextlib import contextmanager
import json
from pathlib import Path
import select
import subprocess
import tempfile

from controller_cases import LOOPBACK, TIMEOUT
from reality_cases import COVER_NAME, SHORT_ID, cover_site, keypair
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from trojan_transport_cases import rejected
from udp_cases import round_trip, udp_socket
from vless_xhttp_cases import PATH, PAYLOAD, SERVER_ENV, TARGET
from vmess_cases import UUID


@contextmanager
def forwarder(binary, upstream, certificate, key, *options, capture=None, host=LOOPBACK):
    with (
        tempfile.TemporaryFile(mode="w+", encoding="utf-8") as logs,
        subprocess.Popen(
            [binary, f"{host}:0", f"{LOOPBACK}:{upstream}", certificate, key, *options],
            stdout=subprocess.PIPE, stderr=capture or logs, text=True,
        ) as process,
    ):
        try:
            if not select.select([process.stdout], [], [], TIMEOUT)[0]:
                raise TimeoutError("XHTTP HTTP/3 fixture did not open its UDP port")
            address = process.stdout.readline().strip()
            if not address:
                raise RuntimeError(f"XHTTP HTTP/3 fixture exited with {process.wait(timeout=TIMEOUT)}")
            yield int(address.rsplit(":", 1)[1])
        except Exception as error:
            if capture is None:
                logs.seek(0)
                output = logs.read()
            else:
                output = Path(capture.name).read_text(encoding="utf-8")
            error.add_note(f"XHTTP HTTP/3 fixture output:\n{output}")
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=TIMEOUT)


def exercise_vless_xhttp_h3(binary, reference, fixture, running_service, check_config, socks_address):
    results = {}
    _, public = keypair()
    with (
        cover_site() as (_, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as first,
        udp_socket(timeout=TIMEOUT) as second,
    ):
        upstream, = available_ports(1, udp=True)
        listener = {
            "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID}], "allow-insecure": True,
            "xhttp-config": {"mode": "auto", "path": PATH, "host": COVER_NAME},
        }
        server = {"listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"]}
        with running_service(reference, json.dumps(server), upstream, environment=SERVER_ENV), forwarder(
            fixture, upstream, certificate, key,
        ) as quic_port:
            proxy, = available_ports(1, udp=True)
            node = {
                "name": "Relay", "type": "vless", "server": LOOPBACK, "port": quic_port,
                "uuid": UUID, "network": "xhttp", "udp": True, "alpn": ["h3"],
                "tls": True, "servername": COVER_NAME,
            }
            client = {"mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
            trust = {"SSL_CERT_FILE": str(authority)}
            options = {
                "path": PATH, "host": COVER_NAME, "sc-max-each-post-bytes": "16384",
                "sc-min-posts-interval-ms": "1",
            }
            for mode in ("auto", "stream-one", "stream-up", "packet-up"):
                config = client | {"proxies": [node | {"xhttp-opts": options | {"mode": mode}}]}
                with running_service(binary, json.dumps(config), proxy, environment=trust):
                    wait_for_stream(proxy, ready)
                    results[f"vless-xhttp-h3-{mode}-tcp"] = stream_probe(proxy, TARGET, origin, PAYLOAD)
                    with udp_socket() as sender:
                        for echo in (first, second):
                            target = socks_address(*echo.getsockname())
                            round_trip(sender, proxy, echo, target, target)
                    results[f"vless-xhttp-h3-{mode}-udp"] = True
            for label, settings, env in (
                ("plain", {"tls": False}, trust),
                ("wrong-sni", {"servername": "invalid.test"}, trust),
                ("untrusted", {}, {}),
                ("reality", {
                    "client-fingerprint": "chrome",
                    "reality-opts": {"public-key": public, "short-id": SHORT_ID},
                }, trust),
            ):
                selected = node | settings | {"xhttp-opts": options}
                config = json.dumps(client | {"proxies": [selected]})
                results[f"vless-xhttp-h3-{label}-config"] = check_config(binary, config)
                if results[f"vless-xhttp-h3-{label}-config"]["exit"] == 0:
                    with running_service(binary, config, proxy, environment=env):
                        wait_for_stream(proxy, ready)
                        results[f"vless-xhttp-h3-{label}-rejected"] = rejected(proxy, TARGET, origin)
    return results


def exercise_xhttp_h3_download(binary, reference, fixture, running_service, check_config, socks_address):
    results = {}
    with (
        cover_site() as (_, authority, certificate, key), stream_origin() as origin,
        stream_origin() as ready, udp_socket(timeout=TIMEOUT) as first,
        udp_socket(timeout=TIMEOUT) as second,
    ):
        upstream, = available_ports(1, udp=True)
        listener = {
            "name": "Server", "type": "vless", "listen": LOOPBACK, "port": upstream,
            "users": [{"uuid": UUID}], "allow-insecure": True,
            "xhttp-config": {"mode": "auto", "path": PATH, "host": COVER_NAME},
        }
        server = {"listeners": [listener], "hosts": {TARGET: LOOPBACK}, "rules": ["MATCH,DIRECT"]}
        with (
            running_service(reference, json.dumps(server), upstream, environment=SERVER_ENV),
            forwarder(fixture, upstream, certificate, key, "upload") as upload_port,
            forwarder(fixture, upstream, certificate, key, "download") as download_port,
        ):
            proxy, = available_ports(1, udp=True)
            node = {
                "name": "Relay", "type": "vless", "server": LOOPBACK,
                "uuid": UUID, "network": "xhttp", "udp": True, "servername": COVER_NAME,
            }
            client = {"mixed-port": proxy, "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
            trust = {"SSL_CERT_FILE": str(authority)}
            options = {
                "path": PATH, "host": COVER_NAME, "sc-max-each-post-bytes": "16384",
                "sc-min-posts-interval-ms": "1",
            }
            for upload, download in (
                ("h3", "h3"), ("h3", "h2"), ("h2", "h3"), ("h3", "http/1.1"), ("http/1.1", "h3"),
            ):
                route = node | {
                    "port": upload_port if upload == "h3" else upstream,
                    "tls": upload == "h3", "alpn": [upload],
                }
                down = {
                    "port": download_port if download == "h3" else upstream,
                    "tls": download == "h3",
                }
                if upload != download:
                    down["alpn"] = [download]
                for mode in ("stream-up", "packet-up"):
                    settings = options | {"mode": mode, "download-settings": down}
                    config = client | {"proxies": [route | {"xhttp-opts": settings}]}
                    prefix = f"vless-xhttp-h3-download-{upload}-{download}-{mode}"
                    with running_service(binary, json.dumps(config), proxy, environment=trust):
                        wait_for_stream(proxy, ready)
                        results[f"{prefix}-tcp"] = stream_probe(proxy, TARGET, origin, PAYLOAD)
                        with udp_socket() as sender:
                            for echo in (first, second):
                                target = socks_address(*echo.getsockname())
                                round_trip(sender, proxy, echo, target, target)
                        results[f"{prefix}-udp"] = True
            route = node | {"port": upstream, "alpn": ["h2"]}
            for label, overrides in (
                ("plain", {"tls": False}),
                ("wrong-sni", {"servername": "invalid.test"}),
            ):
                down = {"port": download_port, "tls": True, "alpn": ["h3"]} | overrides
                settings = options | {"mode": "stream-up", "download-settings": down}
                config = json.dumps(client | {"proxies": [route | {"xhttp-opts": settings}]})
                prefix = f"vless-xhttp-h3-download-{label}"
                results[f"{prefix}-config"] = check_config(binary, config)
                if results[f"{prefix}-config"]["exit"] == 0:
                    with running_service(binary, config, proxy, environment=trust):
                        wait_for_stream(proxy, ready)
                        results[f"{prefix}-rejected"] = rejected(proxy, TARGET, origin)
    return results
