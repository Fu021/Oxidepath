import base64
from collections import defaultdict
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Empty, Queue
import re
import ssl
import tempfile
from threading import Lock, Thread
from urllib.parse import quote

from controller_cases import LOOPBACK, SECRET, TIMEOUT
from group_cases import select, selector
from proxy_provider_cases import wait_for_members
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD as TROJAN_PASSWORD
from vless_cases import UUID
from vmess_cases import UUID as VMESS_UUID

RANDOM_HOST = re.compile(
    r"[a-z0-9]{3}---[a-z0-9]{2}-[a-z0-9]{8}(-cdn\.aliyuncs\.com|\.alicdn\.com|\.pan\.baidu\.com|"
    r"\.tbcache\.com|\.aliyuncdn\.com|\.vod\.miguvideo\.com|\.cibntv\.net|\.myqcloud\.com|"
    r"\.smtcdns\.com|\.alikunlun\.com|\.smtcdns\.net|\.apcdns\.net|\.cdn-go\.cn|\.cdntip\.com|"
    r"\.cdntips\.com|\.alidayu\.com|\.alidns\.com|\.cdngslb\.com|\.mxhichina\.com|\.alibabadns\.com)"
)
BROWSER_AGENT = re.compile(
    r"Mozilla/5\.0 \(.+\) AppleWebKit/[0-9.]+ \(KHTML, like Gecko\) "
    r".*Chrome/v?[0-9.]+ .*Safari/[0-9.]+( MVisionPlayer/[0-9.]+)?"
)
SNI = "ws-header.test"
CONNECTIONS = 4


WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class Recorder(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        with self.server.lock:
            queue = self.server.requests[self.path]
        queue.put({
            "host": self.headers.get("Host"),
            "user-agent": self.headers.get("User-Agent"),
        })
        lines = [
            "HTTP/1.1 101 Switching Protocols",
            "Connection: Upgrade",
            "Upgrade: websocket",
        ]
        key = self.headers.get("Sec-WebSocket-Key")
        if key:
            accept = base64.b64encode(hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest()).decode()
            lines.append(f"Sec-WebSocket-Accept: {accept}")
        try:
            self.wfile.write(("\r\n".join(lines) + "\r\n\r\n").encode())
            self.wfile.flush()
            self.connection.settimeout(0.2)
            self.connection.recv(4096)
        except OSError:
            pass
        self.close_connection = True

    def log_message(self, *_args):
        pass


@contextmanager
def recorder(context=None):
    with ThreadingHTTPServer((LOOPBACK, 0), Recorder) as server:
        if context is not None:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        server.lock = Lock()
        server.requests = defaultdict(Queue)
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def classify(requests):
    if not requests:
        return None
    hosts = [entry["host"] for entry in requests]
    agents = [entry["user-agent"] for entry in requests]
    random_hosts = all(host and RANDOM_HOST.fullmatch(host) for host in hosts)
    browser_agents = all(agent and BROWSER_AGENT.fullmatch(agent) for agent in agents)
    return {
        "host": "random-cdn" if random_hosts else sorted(set(hosts)),
        "host-varies": len(set(hosts)) > 1,
        "user-agent": "browser" if browser_agents else sorted(set(map(str, agents))),
        "same-user-agent": len(set(agents)) == 1,
    }


def capture(server, path, proxy, host=LOOPBACK, target=1):
    with server.lock:
        queue = server.requests[path]
    requests = []
    for _ in range(CONNECTIONS):
        try:
            stream_probe(proxy, host, target, b"rejected", timeout=1)
        except (ConnectionError, TimeoutError):
            pass
        try:
            requests.append(queue.get(timeout=TIMEOUT))
        except Empty:
            break
    while not queue.empty():
        requests.append(queue.get_nowait())
    return classify(requests)


def configured_outbounds(port, tls_port):
    vless = {"type": "vless", "uuid": UUID, "server": LOOPBACK, "network": "ws"}
    vmess = {
        "type": "vmess", "uuid": VMESS_UUID, "alterId": 0, "cipher": "auto",
        "server": LOOPBACK, "network": "ws",
    }
    trojan = {
        "type": "trojan", "password": TROJAN_PASSWORD, "server": LOOPBACK,
        "network": "ws", "skip-cert-verify": True,
    }
    entries = (
        ("vless-ws", vless | {"port": port, "ws-opts": {}}, False),
        ("vless-http-upgrade", vless | {
            "port": port, "ws-opts": {"v2ray-http-upgrade": True},
        }, False),
        ("vless-ws-agent", vless | {
            "port": port, "ws-opts": {"headers": {"User-Agent": "Fixture/1"}},
        }, False),
        ("vless-ws-empty-agent", vless | {
            "port": port, "ws-opts": {"headers": {"User-Agent": ""}},
        }, False),
        ("vless-ws-host", vless | {
            "port": port, "ws-opts": {"headers": {"Host": "relay.test"}},
        }, False),
        ("vless-wss", vless | {
            "port": tls_port, "tls": True, "skip-cert-verify": True, "ws-opts": {},
        }, True),
        ("vmess-ws", vmess | {"port": port, "ws-opts": {}}, False),
        ("vmess-http-upgrade", vmess | {
            "port": port, "ws-opts": {"v2ray-http-upgrade": True},
        }, False),
        ("trojan-ws", trojan | {"port": tls_port, "ws-opts": {}}, True),
        ("trojan-ws-sni", trojan | {"port": tls_port, "sni": SNI, "ws-opts": {}}, True),
    )
    result = []
    for label, outbound, tls in entries:
        path = f"/probe/cfg/{label}"
        ws_opts = outbound["ws-opts"] | {"path": path}
        result.append((label, path, outbound | {"name": label, "ws-opts": ws_opts}, tls))
    return tuple(result)


def share_links(port, tls_port):
    vmess_path = "/probe/link/vmess-json-ws"
    vmess_json = base64.b64encode(json.dumps({
        "v": "2", "ps": "vmess-json-ws", "add": LOOPBACK, "port": str(port), "id": VMESS_UUID, "aid": "0",
        "scy": "auto", "net": "ws", "path": vmess_path,
    }).encode()).decode()
    trojan = f"trojan://{quote(TROJAN_PASSWORD, safe='')}@{LOOPBACK}:{tls_port}?allowInsecure=1&sni={SNI}"
    def link_path(label):
        return f"/probe/link/{label}"
    return (
        ("trojan-ws", link_path("trojan-ws"), f"{trojan}&type=ws&path={quote(link_path('trojan-ws'), safe='')}#trojan-ws", True),
        ("trojan-http-upgrade", link_path("trojan-http-upgrade"), f"{trojan}&type=httpupgrade&path={quote(link_path('trojan-http-upgrade'), safe='')}#trojan-http-upgrade", True),
        ("vless-ws", link_path("vless-ws"), f"vless://{UUID}@{LOOPBACK}:{port}?type=ws&path={quote(link_path('vless-ws'), safe='')}#vless-ws", False),
        ("vless-http-upgrade", link_path("vless-http-upgrade"), f"vless://{UUID}@{LOOPBACK}:{port}?type=httpupgrade&path={quote(link_path('vless-http-upgrade'), safe='')}#vless-http-upgrade", False),
        ("vless-ws-host", link_path("vless-ws-host"), f"vless://{UUID}@{LOOPBACK}:{port}?type=ws&host=relay.test&path={quote(link_path('vless-ws-host'), safe='')}#vless-ws-host", False),
        ("vmess-share-ws", link_path("vmess-share-ws"), f"vmess://{VMESS_UUID}@{LOOPBACK}:{port}?type=ws&path={quote(link_path('vmess-share-ws'), safe='')}#vmess-share-ws", False),
        ("vmess-json-ws", vmess_path, f"vmess://{vmess_json}", False),
    )


def exercise_websocket_headers(binary, running_service):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "ws-header",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        with recorder() as plain, recorder(context) as secure:
            ports = plain.server_port, secure.server_port
            outbounds = configured_outbounds(*ports)
            proxy, = available_ports(1)
            config = {
                "mixed-port": proxy,
                "proxies": [outbound for _, _, outbound, _ in outbounds],
                "rules": [
                    f"DST-PORT,{origin},DIRECT",
                    *(f"DOMAIN,{label}.test,{label}" for label, _, _, _ in outbounds),
                    "MATCH,REJECT",
                ],
            }
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, origin)
                for label, path, _, tls in outbounds:
                    results[f"websocket-header-{label}"] = capture(
                        secure if tls else plain, path, proxy, f"{label}.test", 1,
                    )
            links = share_links(*ports)
            proxy, controller = available_ports(2)
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxy-providers": {"links": {"type": "file", "path": "links.txt"}},
                "proxy-groups": [selector("Use", [], use=["links"])],
                "rules": [f"DST-PORT,{origin},DIRECT", "MATCH,Use"],
            }
            payload = "\n".join(link for _, _, link, _ in links) + "\n"
            expected_members = [label for label, _, _, _ in links]
            with running_service(binary, json.dumps(config), proxy, files={"links.txt": payload}):
                wait_for_controller(controller)
                wait_for_members(controller, "Use", expected_members)
                wait_for_stream(proxy, origin)
                for label, path, _, tls in links:
                    switched = select(controller, "Use", label)
                    assert switched["status"] == 204, switched
                    results[f"websocket-header-link-{label}"] = capture(
                        secure if tls else plain, path, proxy, LOOPBACK, 1,
                    )
    return results
