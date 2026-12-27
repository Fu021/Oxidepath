"""Observe how proxies with empty names or servers, odd ports and unusable certificate pins load,
which share links become provider nodes, and which server ports proxies dial."""

import base64
from contextlib import suppress
import json
import socket
import threading
import time

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream



def b64(s, urlsafe=False, pad=True):
    e = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(s.encode()).decode()
    return e if pad else e.rstrip("=")

U = "b831381d-6324-4d53-ad4f-8cda48b30811"
def vm(**kw):
    base = {"v": "2", "ps": kw.pop("ps"), "add": "198.51.100.1", "port": "443", "id": U, "aid": "0", "net": "tcp", "type": "none", "host": "", "path": "", "tls": ""}
    base.update(kw)
    return "vmess://" + b64(json.dumps(base))


SHARE_LINKS = [
    # shadowsocks
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388#ss-sip002",
    "ss://" + b64("aes-128-gcm:pw@198.51.100.1:8388") + "#ss-legacy",
    "ss://" + b64("aes-128-gcm:pw", urlsafe=True, pad=False) + "@198.51.100.1:8388#ss-nopad",
    "ss://aes-128-gcm:pw@198.51.100.1:8388#ss-plain",
    "ss://2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA%3D%3D@198.51.100.1:8388#ss-2022-plain",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#ss-obfs",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dexample.com%3Bpath%3D%2Fws%3Bmux%3Dtrue#ss-v2ray",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388?udp-over-tcp=true#ss-uot",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388?uot=1#ss-uot1",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388?plugin=shadow-tls%3Bhost%3Dexample.com%3Bpassword%3Dx%3Bversion%3D3#ss-shadowtls",
    "ss://" + b64("aes-128-gcm:pw") + "@[2001:db8::1]:8388#ss-v6",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388?tfo=1#ss-tfo",
    # trojan
    "trojan://pw@198.51.100.1:443?sni=example.com#trojan-basic",
    "trojan://pw@198.51.100.1:443?type=ws&path=%2Fws&host=example.com&allowInsecure=1#trojan-ws",
    "trojan://pw@198.51.100.1:443?type=grpc&serviceName=svc&fp=chrome&alpn=h2%2Chttp%2F1.1#trojan-grpc",
    "trojan://pw@198.51.100.1:443?security=reality&pbk=" + "A" * 43 + "&sid=abcd#trojan-reality",
    "trojan://pw@198.51.100.1:443?type=httpupgrade&path=%2Fup&ed=2048#trojan-hu",
    "trojan://pw@198.51.100.1:443?udp=false#trojan-noudp",
    # vless
    f"vless://{U}@198.51.100.1:443?encryption=none&security=tls&sni=example.com&type=tcp&flow=xtls-rprx-vision#vless-vision",
    f"vless://{U}@198.51.100.1:443?security=reality&pbk={'A'*43}&sid=ab&fp=chrome&type=tcp#vless-reality",
    f"vless://{U}@198.51.100.1:443?type=ws&path=%2Fws%3Fed%3D2048&host=example.com&security=tls#vless-ws-ed",
    f"vless://{U}@198.51.100.1:443?type=grpc&serviceName=svc&mode=multi#vless-grpc",
    f"vless://{U}@198.51.100.1:443?type=xhttp&path=%2Fx&mode=packet-up&security=tls#vless-xhttp",
    f"vless://{U}@198.51.100.1:443?packetEncoding=none#vless-pe-none",
    f"vless://{U}@198.51.100.1:443?packetEncoding=packet#vless-pe-packet",
    f"vless://{U}@198.51.100.1:443?type=http&path=%2Fh&host=a.com%2Cb.com#vless-h2",
    f"vless://{U}@198.51.100.1:443?type=tcp&headerType=http&path=%2Fp&host=a.com#vless-tcp-http",
    f"vless://{U}@198.51.100.1:443?type=kcp#vless-kcp",
    f"vless://{U}@198.51.100.1:443?type=ws&security=none&ech=AEX%2BDQBB#vless-ech",
    # vmess
    vm(ps="vmess-tcp"),
    vm(ps="vmess-ws-tls", net="ws", path="/ws", host="example.com", tls="tls", sni="example.com"),
    vm(ps="vmess-h2", net="h2", path="/h2", host="a.com", tls="tls"),
    vm(ps="vmess-grpc", net="grpc", path="svc", tls="tls"),
    vm(ps="vmess-http", net="tcp", type="http", path="/p", host="a.com"),
    vm(ps="vmess-aid-int", aid=64, port=443),
    vm(ps="vmess-scy", scy="chacha20-poly1305"),
    vm(ps="vmess-kcp", net="kcp"),
    vm(ps="vmess-quic", net="quic"),
    vm(ps="vmess-hu", net="httpupgrade", path="/u", host="a.com"),
    vm(ps="vmess-alpn-fp", tls="tls", alpn="h2,http/1.1", fp="chrome"),
    f"vmess://{U}@198.51.100.1:443?encryption=auto&type=ws&path=%2Fws#vmess-xray",
    # hysteria2
    "hysteria2://pw@198.51.100.1:443?sni=example.com&insecure=1#hy2-basic",
    "hy2://pw@198.51.100.1:443/?obfs=salamander&obfs-password=x#hy2-obfs",
    "hy2://user:pw@198.51.100.1:443?pinSHA256=AA:BB#hy2-userpass",
    "hy2://pw@198.51.100.1:443,20000-30000?mport=20000-30000#hy2-mport",
    "hy2://pw@198.51.100.1?sni=x#hy2-noport",
    "hy2://pw@198.51.100.1:443?up=10&down=50#hy2-bw",
    # tuic
    f"tuic://{U}:pw@198.51.100.1:443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3&allow_insecure=1#tuic-v5",
    "tuic://token@198.51.100.1:443?disable_sni=1#tuic-v4",
    f"tuic://{U}:pw@198.51.100.1:443?sni=a.com&udp_relay_mode=native&reduce_rtt=1#tuic-opts",
    # hysteria
    "hysteria://198.51.100.1:443?protocol=udp&auth=secret&peer=example.com&insecure=1&upmbps=10&downmbps=50&alpn=h3&obfs=xplus&obfsParam=key#hy1",
    "hysteria://198.51.100.1:443?auth=a&up=10&down=20&mport=1000-2000&fastopen=1#hy1-alt",
    # socks/http
    "socks://" + b64("u:p") + "@198.51.100.1:1080#socks-b64",
    "socks5://u:p@198.51.100.1:1080#socks5-plain",
    "socks5://198.51.100.1:1080#socks5-noauth",
    "http://u:p@198.51.100.1:8080#http-plain",
    "https://u:p@198.51.100.1:8443?sni=a.com&skip-cert-verify=true#https-sni",
    # anytls
    "anytls://pw@198.51.100.1:443?sni=a.com&insecure=1#anytls-basic",
    "anytls://pw@198.51.100.1:443/?hpkp=AA#anytls-hpkp",
    # ssr
    "ssr://" + b64("198.51.100.1:8388:auth_aes128_md5:aes-128-cfb:tls1.2_ticket_auth:" + b64("pw", urlsafe=True, pad=False) + "/?remarks=" + b64("ssr-basic", urlsafe=True, pad=False) + "&obfsparam=" + b64("a.com", urlsafe=True, pad=False), urlsafe=True, pad=False),
    # mierus
    "mierus://u:p@198.51.100.1?port=8964&protocol=TCP&profile=mieru-a&multiplexing=MULTIPLEXING_LOW",
    "mierus://u:p@198.51.100.1?port=8964-8970&protocol=UDP&port=9000&protocol=TCP&profile=mieru-b&handshake-mode=HANDSHAKE_NO_WAIT",
    # junk
    "unknown://x#junk",
    "trojan://@198.51.100.1:443#trojan-nopass",
    "vless://198.51.100.1:443#vless-nouuid",
    "anytls://pw@198.51.100.1:443/?sni=a.com#anytls-slash",
    "anytls://pw@198.51.100.1:443?hpkp=AA#anytls-hpkp-bad",
    "anytls://pw@198.51.100.1:443?hpkp=" + "ab" * 32 + "#anytls-hpkp-hex",
    "trojan://pw@198.51.100.1:443",
    f"vless://{U}@198.51.100.1:443",
    "hy2://pw@198.51.100.1:443",
    f"tuic://{U}:pw@198.51.100.1:443",
    "hysteria://198.51.100.1:443?auth=a&up=10&down=20",
    vm(ps=""),
    "socks5://198.51.100.1:1080",
    "ss://" + b64("aes-128-gcm:pw@198.51.100.1:8388").rstrip("=") + "#ss-legacy-raw",
    "ss://" + b64("aes-128-gcm:pw@198.51.100.1:8388") + "#ss-legacy-padded",
    "ss://" + b64("aes-128-gcm:pw@198.51.100.1:8388", urlsafe=True).rstrip("=") + "#ss-legacy-url",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388#dup",
    "ss://" + b64("aes-128-gcm:pw") + "@198.51.100.1:8388#dup",
    "trojan://pw@198.51.100.1:443#dup",
]

PROTOCOLS = {
    "trojan": {"type": "trojan", "password": "pw"},
    "ss": {"type": "ss", "cipher": "aes-128-gcm", "password": "pw"},
    "vless": {"type": "vless", "uuid": U},
    "vmess": {"type": "vmess", "uuid": U, "alterId": 0, "cipher": "auto"},
    "socks5": {"type": "socks5"},
    "http": {"type": "http"},
    "hysteria2": {"type": "hysteria2", "password": "a"},
    "hysteria": {"type": "hysteria", "auth-str": "a", "up": 10, "down": 10},
    "tuic": {"type": "tuic", "uuid": U, "password": "a"},
    "anytls": {"type": "anytls", "password": "a"},
    "snell": {"type": "snell", "psk": "a"},
    "sudoku": {"type": "sudoku", "key": "a"},
    "ssh": {"type": "ssh", "username": "a", "password": "a"},
    "mieru": {"type": "mieru", "username": "a", "password": "a", "transport": "TCP"},
    "trusttunnel": {"type": "trusttunnel", "username": "a", "password": "a"},
    "ssr": {"type": "ssr", "cipher": "aes-128-cfb", "password": "a", "obfs": "plain", "protocol": "origin"},
    "direct": {"type": "direct"},
    "reject": {"type": "reject"},
}
FIELD_VARIANTS = {
    "empty-name": {"name": ""},
    "empty-server": {"server": ""},
    "port-zero": {"port": 0},
    "port-large": {"port": 70000},
    "port-negative": {"port": -1},
    "port-text": {"port": "443"},
    "port-empty-text": {"port": ""},
    "port-missing": {"port": None},
}
PIN = "AA"
PINNED = {
    "http-tls": {"type": "http", "tls": True, "fingerprint": PIN},
    "http-plain": {"type": "http", "fingerprint": PIN},
    "socks5-tls": {"type": "socks5", "tls": True, "fingerprint": PIN},
    "trojan": {"type": "trojan", "password": "pw", "fingerprint": PIN},
    "trojan-ws": {"type": "trojan", "password": "pw", "network": "ws", "fingerprint": PIN},
    "trojan-grpc": {"type": "trojan", "password": "pw", "network": "grpc", "fingerprint": PIN},
    "trojan-colon": {"type": "trojan", "password": "pw", "fingerprint": ":".join(["AB"] * 32)},
    "vless-tls": {"type": "vless", "uuid": U, "tls": True, "fingerprint": PIN},
    "vless-plain": {"type": "vless", "uuid": U, "fingerprint": PIN},
    "vless-browser": {"type": "vless", "uuid": U, "tls": True, "fingerprint": "chrome"},
    "vless-client-fingerprint": {"type": "vless", "uuid": U, "tls": True, "fingerprint": PIN, "client-fingerprint": "chrome"},
    "vless-ech": {"type": "vless", "uuid": U, "tls": True, "fingerprint": PIN, "ech-opts": {"enable": True}},
    "vmess-tls": {"type": "vmess", "uuid": U, "alterId": 0, "cipher": "auto", "tls": True, "fingerprint": PIN},
    "anytls": {"type": "anytls", "password": "a", "fingerprint": PIN},
    "anytls-client-fingerprint": {"type": "anytls", "password": "a", "fingerprint": PIN, "client-fingerprint": "chrome"},
    "hysteria": {"type": "hysteria", "auth-str": "a", "up": 10, "down": 10, "fingerprint": PIN},
    "hysteria2": {"type": "hysteria2", "password": "a", "fingerprint": PIN},
    "tuic": {"type": "tuic", "uuid": U, "password": "a", "fingerprint": PIN},
    "trusttunnel": {"type": "trusttunnel", "username": "a", "password": "a", "fingerprint": PIN},
    "gost-relay": {"type": "gost-relay", "tls": True, "fingerprint": PIN},
    "shadowquic": {"type": "shadowquic", "username": "a", "password": "a", "fingerprint": PIN},
    "ss-v2ray": {"type": "ss", "cipher": "aes-128-gcm", "password": "a", "plugin": "v2ray-plugin",
                 "plugin-opts": {"mode": "websocket", "tls": True, "fingerprint": PIN}},
    "ss-shadow-tls": {"type": "ss", "cipher": "aes-128-gcm", "password": "a", "plugin": "shadow-tls",
                      "plugin-opts": {"host": "a.com", "password": "x", "version": 3, "fingerprint": PIN}},
    "ss-restls": {"type": "ss", "cipher": "aes-128-gcm", "password": "a", "plugin": "restls",
                  "plugin-opts": {"host": "a.com", "password": "x", "version-hint": "tls13", "fingerprint": PIN}},
}
DIAL_PORTS = {"zero": 0, "max": 65535, "wrap": 65536, "large": 70000, "negative": -1}
DIAL_PROTOCOLS = (
    "trojan", "ss", "vless", "vmess", "socks5", "http", "anytls", "snell", "sudoku", "ssh", "mieru", "trusttunnel", "ssr",
)
PIN_DIALS = (
    "trojan", "trojan-ws", "trojan-grpc", "trojan-colon", "vless-tls", "vless-plain", "vless-browser",
    "vless-client-fingerprint", "vmess-tls", "anytls", "anytls-client-fingerprint", "trusttunnel", "gost-relay",
    "ss-v2ray", "ss-shadow-tls", "http-plain",
)
NODE_FIELDS = ("name", "type", "udp", "uot", "xudp", "tfo", "mptcp", "smux", "interface", "routing-mark", "dialer-proxy")


def _config(node):
    return json.dumps({"proxies": [node], "rules": ["MATCH,DIRECT"]})


def _provider_nodes(binary, running_service, payload):
    proxy, controller = available_ports(2)
    cfg = {
        "mixed-port": proxy,
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "proxy-providers": {"p": {"type": "file", "path": "./links.txt", "health-check": {"enable": False}}},
        "proxy-groups": [{"name": "g", "type": "select", "use": ["p"]}],
        "rules": ["MATCH,DIRECT"],
    }
    with running_service(binary, json.dumps(cfg), proxy, files={"links.txt": payload}):
        # 端口先于订阅文件加载完成打开；无有效节点的内容始终不会写入更新时间。
        deadline = time.monotonic() + 2
        while True:
            body = request(controller, "/providers/proxies/p").get("body") or {}
            if time.monotonic() > deadline:
                break
            if not body.get("updatedAt", "0001").startswith("0001"):
                # 节点列表先于更新时间读取，可能还是加载前的内容。
                body = request(controller, "/providers/proxies/p").get("body") or {}
                break
            time.sleep(0.02)
    return [{key: node.get(key) for key in NODE_FIELDS} for node in body.get("proxies", [])]


class _Recorder:
    def __init__(self):
        self.server = socket.create_server((LOOPBACK, 0))
        self.port = self.server.getsockname()[1]
        self.lines = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.answer, args=(connection,), daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        # Linux 上只关闭描述符不会唤醒另一线程正在执行的 accept()。
        with suppress(OSError):
            self.server.shutdown(socket.SHUT_RDWR)
        self.server.close()
        self.thread.join(timeout=1)


def _read_headers(connection, data=b""):
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


class ConnectRecorder(_Recorder):
    """Records each CONNECT request line. By default the proxy refuses it."""

    def __init__(self, *, accept=False):
        self.accept = accept
        super().__init__()

    def answer(self, connection):
        with connection:
            connection.settimeout(2)
            try:
                data = _read_headers(connection)
                self.lines.append(data.split(b"\r\n", 1)[0].decode(errors="replace"))
                if self.accept:
                    connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                else:
                    connection.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass


class FirstByteRecorder(_Recorder):
    """A TCP server that records the first byte of each connection, or "" when it closes first."""

    def __init__(self, *, accept_http=False):
        self.accept_http = accept_http
        super().__init__()

    def answer(self, connection):
        with connection:
            connection.settimeout(2)
            try:
                first = connection.recv(1)
            except TimeoutError:
                self.lines.append("silent")
            except OSError:
                self.lines.append("")
            else:
                if self.accept_http and first:
                    # 读到首字节就关闭会触发连续重拨，关停时最后一次可能还没来得及写请求。
                    with suppress(OSError):
                        data = _read_headers(connection, first)
                        if data.startswith(b"CONNECT ") and b"\r\n\r\n" in data:
                            connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.lines.append(first.hex())


def _connect_status(proxy, port, recorder):
    """Sends a CONNECT and keeps the client open until the dialer proxy sees a request."""
    try:
        with socket.create_connection((LOOPBACK, proxy), timeout=5) as client:
            client.sendall(f"CONNECT 198.51.100.9:{port} HTTP/1.1\r\nHost: 198.51.100.9:{port}\r\n\r\n".encode())
            status = client.recv(64).split(b"\r\n", 1)[0].decode(errors="replace").split(" ")[1]
            deadline = time.monotonic() + 3
            while not recorder.lines and time.monotonic() < deadline:
                time.sleep(0.05)
            return status
    except (OSError, IndexError):
        return None


def exercise_dial_ports(binary, running_service, check_config):
    """Dial each server port through a recording HTTP CONNECT dialer proxy."""
    results = {}
    with stream_origin() as ready:
        for variant, port in DIAL_PORTS.items():
            for protocol in DIAL_PROTOCOLS:
                with ConnectRecorder() as recorder:
                    proxy, = available_ports(1)
                    cfg = json.dumps({
                        "mixed-port": proxy,
                        "proxies": [
                            {"name": "rec", "type": "http", "server": LOOPBACK, "port": recorder.port},
                            {"name": "x", "server": LOOPBACK, "port": port, "dialer-proxy": "rec", **PROTOCOLS[protocol]},
                        ],
                        "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,x"],
                    })
                    key = f"leniency-dial-{variant}-{protocol}"
                    checked = check_config(binary, cfg)
                    if checked["exit"]:
                        results[key] = {"config": checked["exit"]}
                        continue
                    with running_service(binary, cfg, proxy):
                        wait_for_stream(proxy, ready)
                        status = _connect_status(proxy, 80, recorder)
                    # Retries repeat the same request a varying number of times, and a dial cut
                    # short by shutdown may connect without a request.
                    results[key] = {"status": status, "connects": sorted(set(filter(None, recorder.lines)))}
    return results


def exercise_pin_dials(binary, running_service):
    """Record what a server sees from proxies whose certificate pin is unusable."""
    results = {}
    with stream_origin() as ready:
        for label in PIN_DIALS:
            with FirstByteRecorder(accept_http=label == "http-plain") as recorder:
                proxy, = available_ports(1)
                cfg = json.dumps({
                    "mixed-port": proxy,
                    "proxies": [{"name": "x", "server": LOOPBACK, "port": recorder.port, **PINNED[label]}],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,x"],
                })
                with running_service(binary, cfg, proxy):
                    wait_for_stream(proxy, ready)
                    _connect_status(proxy, 80, recorder)
                    time.sleep(0.3)
                results[f"leniency-pin-dial-{label}"] = sorted(set(recorder.lines))
    return results


def exercise_proxy_leniency(binary, running_service, check_config):
    results = {}
    for variant, fields in FIELD_VARIANTS.items():
        for protocol, options in PROTOCOLS.items():
            node = {"name": "x", "server": "198.51.100.1", "port": 443, **options}
            for key, value in fields.items():
                if value is None:
                    node.pop(key, None)
                else:
                    node[key] = value
            results[f"leniency-config-{variant}-{protocol}"] = check_config(binary, _config(node))
    for label, options in PINNED.items():
        node = {"name": "x", "server": "198.51.100.1", "port": 443, **options}
        results[f"leniency-pin-{label}"] = check_config(binary, _config(node))
    for index, link in enumerate(SHARE_LINKS):
        results[f"leniency-share-{index:02d}"] = _provider_nodes(binary, running_service, link)
    with stream_origin() as ready:
        proxy, controller = available_ports(2)
        cfg = {
            "mixed-port": proxy,
            "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET,
            "proxies": [{"name": "", "type": "direct"}],
            "proxy-groups": [{"name": "g", "type": "select", "proxies": [""]}],
            "rules": ["MATCH,g"],
        }
        with running_service(binary, json.dumps(cfg), proxy):
            wait_for_stream(proxy, ready)
            proxies = request(controller, "/proxies").get("body", {}).get("proxies", {})
            results["leniency-empty-name-routes"] = {
                "listed": "" in proxies,
                "group": proxies.get("g", {}).get("all"),
                "type": proxies.get("", {}).get("type"),
            }
    results.update(exercise_dial_ports(binary, running_service, check_config))
    results.update(exercise_pin_dials(binary, running_service))
    return results
