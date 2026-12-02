from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import tempfile
from threading import Thread
import uuid

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_cases import UUID


class RejectUpgrade(BaseHTTPRequestHandler):
    def do_GET(self):
        has_key = "Sec-WebSocket-Key" in self.headers
        initial = b""
        if not has_key:
            self.connection.settimeout(0.25)
            try:
                initial = self.rfile.read(19)
            except TimeoutError:
                pass
            self.connection.settimeout(TIMEOUT)
        self.server.requests.put({
            "path": self.path,
            "host": self.headers.get("Host"),
            "custom-header": self.headers.get("X-Route"),
            "connection": self.headers.get("Connection", "").lower(),
            "upgrade": self.headers.get("Upgrade", "").lower(),
            "version": self.headers.get("Sec-WebSocket-Version"),
            "has-key": has_key,
            "vless-before-response": initial == b"\x00" + uuid.UUID(UUID).bytes + b"\x00\x01",
        })
        try:
            self.send_error(403)
        except ConnectionError:
            pass

    def log_message(self, *_args):
        pass


@contextmanager
def reject_upgrade():
    with ThreadingHTTPServer((LOOPBACK, 0), RejectUpgrade) as server:
        server.requests = Queue()
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def exercise_vless_websocket(binary, reference, running_service, socks_address):
    results = {}
    base = {"name": "VLESS", "type": "vless", "uuid": UUID, "server": LOOPBACK, "network": "ws"}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-ws-server",
            "subjectAltName=DNS:relay.test\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        for label, extra in (
            ("ws", {}),
            ("ws-early-data-path", {"max-early-data": 8}),
            ("ws-early-data-header", {
                "max-early-data": 8, "early-data-header-name": "X-Route",
            }),
            ("http-upgrade", {"v2ray-http-upgrade": True}),
            ("http-upgrade-fast-open", {
                "v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True,
            }),
        ):
            with reject_upgrade() as reject:
                proxy, = available_ports(1)
                outbound = base | {
                    "port": reject.server_port,
                    "ws-opts": {
                        "path": "vless/path?mode=fixture",
                        "headers": {"Host": "relay.test", "X-Route": "socket"},
                    } | extra,
                }
                config = {
                    "mixed-port": proxy, "proxies": [outbound],
                    "rules": [f"DST-PORT,{origin},DIRECT", "MATCH,VLESS"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, origin)
                    try:
                        echoed = stream_probe(proxy, LOOPBACK, 1, b"rejected", timeout=1)
                    except (ConnectionError, TimeoutError):
                        echoed = False
                results[f"vless-{label}-request"] = reject.requests.get(timeout=TIMEOUT)
                results[f"vless-{label}-reject-upgrade"] = not echoed

        for label, options, ws_options, security, environment in (
            ("ws", {}, {}, {"allow-insecure": True}, {}),
            ("ws-early-data", {}, {"path": "/vless?ed=8&mode=fixture"}, {
                "allow-insecure": True,
            }, {}),
            ("wss", {"tls": True, "alpn": ["h2"]}, {}, {
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            }, trust),
            ("http-upgrade", {}, {"v2ray-http-upgrade": True}, {"allow-insecure": True}, {}),
            ("http-upgrade-fast-open", {"packet-encoding": "packetaddr"}, {
                "v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True,
            }, {"allow-insecure": True}, {}),
        ):
            upstream, proxy = available_ports(2)
            server_config = {
                "listeners": [{
                    "type": "vless", "name": "Server", "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": "vless", "uuid": UUID}], "ws-path": "/vless",
                } | security],
                "hosts": {"ws-target.invalid": LOOPBACK},
                "rules": ["MATCH,DIRECT"],
            }
            ws_opts = {"path": "/vless?mode=fixture", "headers": {"Host": "relay.test"}}
            outbound = base | {
                "port": upstream, "udp": True, "ws-opts": ws_opts | ws_options,
            } | options
            config = {"mixed-port": proxy, "proxies": [outbound], "rules": ["MATCH,VLESS"]}
            with (
                running_service(reference, json.dumps(server_config), upstream),
                running_service(binary, json.dumps(config), proxy, environment=environment),
                udp_socket() as client, udp_socket() as target, udp_socket("::1") as target6,
            ):
                wait_for_stream(proxy, origin)
                results[f"vless-{label}-tcp"] = stream_probe(
                    proxy, "ws-target.invalid", origin, STREAM_PAYLOAD,
                )
                address = socks_address(*target.getsockname())
                wait_for_udp(client, proxy, target, address)
                address6 = socks_address(*target6.getsockname()[:2])
                peer6 = round_trip(client, proxy, target6, address6, address6, b"vless-datagram")
                results[f"vless-{label}-udp"] = peer6[0] == "::1"
    return results
