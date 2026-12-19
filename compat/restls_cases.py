"""ResTLS 的配置、双向回环互通和原始流回退。"""
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import socket
import socketserver
import ssl
import sys
from tempfile import TemporaryDirectory
from threading import Event
import time

from anytls_shadowtls_cases import OUTER_PASSWORD, SERVER_NAME, handshake_origin
from controller_cases import LOOPBACK, TIMEOUT
from http_inbound_cases import application_stream, forward_relay, half_close, relay
from jls_cases import SS, SS2022, SNELL, TLS_NODES, fallback_echo, tls_hello
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from snell_cases import SnellOrigin, snell_probe
from tls_fixtures import certificate_authority, client_record_sizes, issue_certificate
from udp_cases import round_trip, udp_socket


NODES = (("ss", SS, SS), ("snell", SNELL, SNELL), *TLS_NODES)
OPTIONS = {"password": OUTER_PASSWORD, "version-hint": "tls13"}
SERVER = {"enable": True, "password": OUTER_PASSWORD}


def client_options(protocol, opts):
    if protocol == "ss":
        return {"plugin": "restls", "plugin-opts": {"host": SERVER_NAME} | opts}
    if protocol == "snell":
        return {"obfs-opts": {"mode": "restls", "host": SERVER_NAME} | opts}
    sni = "servername" if protocol in ("vless", "vmess") else "sni"
    return {sni: SERVER_NAME, "restls-opts": opts}


def config_cases(binary, check_config):
    results = {}
    for proto, users, node in NODES:
        base = {"type": proto, "name": "Relay", "server": LOOPBACK, "port": 4321} | node
        for name, opts in (
            ("default", OPTIONS), ("upper", OPTIONS | {"version-hint": "TLS13"}),
            ("tls12", OPTIONS | {"version-hint": "tls12"}), ("bad-version", OPTIONS | {"version-hint": "bad"}),
            ("missing-version", {"password": "test"}), ("missing-key", {"version-hint": "tls13"}),
            ("empty", {}), ("empty-key", OPTIONS | {"password": ""}),
            ("commands", OPTIONS | {"restls-script": "64?16<1, 350~100<2,600"}),
            ("zero", OPTIONS | {"restls-script": "0"}), ("bad", OPTIONS | {"restls-script": "bad"}),
            ("oversize", OPTIONS | {"restls-script": "32768"}),
            ("range", OPTIONS | {"restls-script": "20000~12768"}),
            ("bad-range", OPTIONS | {"restls-script": "20000?12769"}),
            ("responses", OPTIONS | {"restls-script": "16<254"}),
            ("bad-responses", OPTIONS | {"restls-script": "16<255"}),
        ):
            cfg = {"proxies": [base | client_options(proto, opts)]}
            results[f"restls-{proto}-config-{name}"] = check_config(binary, json.dumps(cfg))
        if proto in ("ss", "snell"):
            key = "plugin-opts" if proto == "ss" else "obfs-opts"
            cfg = client_options(proto, OPTIONS)[key]
            variants = (
                ("missing-host", {key: {k: v for k, v in cfg.items() if k != "host"}}),
                ("empty-host", {key: cfg | {"host": ""}}),
                ("invalid-pin", {key: cfg | {"fingerprint": "bad"}}),
                ("force-tls12", {key: cfg | {"force-tls12": True}}),
            )
        else:
            variants = (
                ("no-tls", {"tls": False}),
                ("shadow", {"shadow-tls-opts": {"version": 2, "password": "abc"}}),
                ("jls", {"jls-opts": {"password": "abc", "username": "something"}}),
                ("restls-only-script", {"restls-opts": {"restls-script": "100"}}),
                ("ws", {"network": "ws"}), ("grpc", {"network": "grpc"}),
            )
        for name, overrides in (*variants, ("unknown-profile", {"client-fingerprint": "nonexistent"})):
            cfg = {"proxies": [base | client_options(proto, OPTIONS) | overrides]}
            results[f"restls-{proto}-mode-{name}"] = check_config(binary, json.dumps(cfg))
        server = listener(proto, 4322) | users
        default = SERVER | {"dest": f"{LOOPBACK}:4323"}
        for name, opts in (
            ("default", default), ("no-dest", SERVER), ("no-password", {"enable": True, "dest": "bad"}),
            ("no-enable", {"password": "secret", "dest": "bad"}), ("bad-script", default | {"restls-script": "bad"}),
            ("disabled", default | {"enable": False}), ("bad-size", default | {"min-record-len": "bad"}),
        ):
            results[f"restls-{proto}-listener-{name}"] = check_config(
                binary, json.dumps({"listeners": [server | {"res-tls": opts}]}))
    return results


def listener(proto, port):
    return {
        "name": "Entry", "type": "shadowsocks" if proto == "ss" else proto,
        "listen": LOOPBACK, "port": port,
    }


def fallback_cases(binary, running_service, ready, origin):
    results = {}
    for name, opts in (
        ("direct", {}), ("limited", {"rate-limit": 10000000}),
        ("unknown-proxy", {"proxy": "unknown"}), ("bad-script", {"restls-script": "bad"}),
    ):
        mixed, port = available_ports(2)
        outer = SERVER | {"dest": f"{LOOPBACK}:{origin}"} | opts
        entry = listener("ss", port) | SS | {"res-tls": outer}
        server = {"mixed-port": mixed, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
        with running_service(binary, json.dumps(server), mixed):
            wait_for_stream(mixed, ready)
            for kind, payload in (("plain", b"GET / HTTP/1.1\r\n\r\n"), ("hello", tls_hello())):
                results[f"restls-fallback-{name}-{kind}"] = fallback_echo(port, payload)
    return results


def layers():
    for proto, fields, opts in NODES:
        yield f"{proto}-dialer", proto, fields, opts | {"dialer-proxy": "DIRECT"}
        if proto in ("vmess", "vless", "trojan"):
            for network, incoming, outgoing in (
                ("ws", {"ws-path": "/stream"}, {"ws-opts": {"path": "/stream"}}),
                ("grpc", {"grpc-service-name": "Relay"}, {"grpc-opts": {"grpc-service-name": "Relay"}}),
            ):
                node = opts | {"network": network} | outgoing
                yield f"{proto}-{network}", proto, fields | incoming, node
                if network == "grpc":
                    yield f"{proto}-grpc-chrome", proto, fields | incoming, node | {"client-fingerprint": "chrome"}
    yield "ss2022", "ss", SS2022, SS2022
    for profile in ("chrome", "firefox", "safari"):
        yield f"ss-{profile}", "ss", SS, SS | {"client-fingerprint": profile}


def cases(label, trust, *, default_script=False):
    # 分开观测记录分片和请求对端回应。默认脚本下，固定版两轮之间也会出现回显超时。
    script = {} if default_script else {"restls-script": "250?100,350~100,600~100,300~200,300~100"}
    for proto, fields, opts in NODES:
        outer = {} if proto == "ss" else script
        yield f"{proto}-{label}", proto, fields, opts, outer, outer, trust, True
    for name, client, server, env in (
        ("script", {"restls-script": "64?16<1,32~8<2,20,0,400"},
         {"restls-script": "80~10<1,200?20,100", "min-record-len": 100}, trust),
        ("wrong-password", {"password": "wrong"}, {}, trust),
        ("untrusted", {}, {}, {}),
        ("skip", {"skip-cert-verify": True}, {}, {}),
        ("bad-script", {}, {"restls-script": "bad"}, trust),
    ):
        yield f"{label}-{name}", "ss", SS, SS, client, server, env, False
    if label == "tls13":
        for name, proto, fields, opts in layers():
            yield name, proto, fields, opts, script, script, trust, True


def probe(proxy, proto, origin, greeting):
    # 固定版在 CI 上偶发单次回显超时，失败时重试一次，只记录能否打通。
    for _ in range(2):
        try:
            if proto == "snell":
                # Snell 有服务端问候时，等它到达再发送应用数据。
                if snell_probe(proxy, LOOPBACK, greeting, STREAM_PAYLOAD, timeout=3):
                    return True
            elif stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD, timeout=3):
                return True
        except (ConnectionError, TimeoutError):
            pass
    return False


def datagrams(proxy, socks_address, trace=None):
    with udp_socket(timeout=2) as src, udp_socket(timeout=2) as dst:
        addr = socks_address(*dst.getsockname())
        if trace is not None:
            trace["port"] = dst.getsockname()[1]
        seen = trace["origin"] if trace is not None else None
        try:
            peer = round_trip(src, proxy, dst, addr, addr, origin_seen=seen)
            if trace is not None:
                trace["first-reply"] = True
                seen.clear()
            return round_trip(src, proxy, dst, addr, addr, b"again", origin_seen=seen) == peer
        except (ConnectionError, TimeoutError):
            return False


class PausedOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            self.request.sendall(b"ready")
            if not self.server.resume.wait(3):
                return
            self.request.sendall(b"resume")
            while data := self.request.recv(65536):
                self.request.sendall(data)
        except (ConnectionError, TimeoutError):
            pass


def interrupted_upload(proxy, sizes, overhead):
    payload = bytes(range(256))
    with forward_relay(PausedOrigin) as origin:
        origin.resume = Event()
        with application_stream(proxy, origin) as (client, stream):
            if stream.read(5) != b"ready":
                raise AssertionError("missing ResTLS origin greeting")
            first = len(sizes)
            client.sendall(payload)
            deadline = time.monotonic() + 2
            while len(sizes) == first and time.monotonic() < deadline:
                time.sleep(0.005)
            if len(sizes) == first or sizes[first] != 64 + overhead:
                raise AssertionError(f"unexpected first upload record: {sizes}")
            # 从首个分片到达开始计时，源站收到放行信号之前不发送任何数据。
            deadline = time.monotonic() + 0.3
            while len(sizes) == first + 1 and time.monotonic() < deadline:
                time.sleep(0.005)
            before = len(sizes) - first
            origin.resume.set()
            echoed = stream.read(6 + len(payload)) == b"resume" + payload
            return {"records-before-resume": before, "echo": echoed}


@contextmanager
def scripted_pair(client_bin, server_bin, running_service, ready, cover, trust, label, client_script,
                  server_script, hosts=None):
    port, mixed, proxy = available_ports(3, udp=True)
    outer = SERVER | {"dest": f"{LOOPBACK}:{cover}", "restls-script": server_script}
    entry = listener("ss", port) | SS | {"res-tls": outer}
    server = {"mixed-port": mixed, "listeners": [entry], "hosts": hosts or {}, "rules": ["MATCH,DIRECT"]}
    with running_service(server_bin, json.dumps(server), mixed), client_record_sizes(port) as (gateway, sizes):
        wait_for_stream(mixed, ready)
        options = OPTIONS | {"restls-script": client_script, "version-hint": label}
        node = {
            "name": "Relay", "type": "ss", "server": LOOPBACK, "port": gateway,
        } | SS | client_options("ss", options)
        config = {
            "mixed-port": proxy, "proxies": [node],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
        }
        with running_service(client_bin, json.dumps(config), proxy, environment=trust):
            wait_for_stream(proxy, ready)
            yield proxy, sizes


def response_order(binary, reference, running_service, ready, origin, cover, trust, label):
    # 首条记录只发送 32 字节。长域名使剩余应用数据超过 150 字节，
    # 单独的随机回应即使算上 TLS 1.2 显式 nonce 也不会达到这一长度。
    host = ".".join(["x" * 55] * 3 + ["test"])
    results = {}
    overhead = 12 if label == "tls13" else 20
    for replies in (0, 1, 2):
        with scripted_pair(
            binary, reference, running_service, ready, cover, trust, label,
            "32<1", f"181<{replies},1200", {host: LOOPBACK},
        ) as (proxy, sizes):
            echoed = stream_probe(proxy, host, origin, b"reply-order", timeout=3)
            first = sizes.index(32 + overhead)
            results[f"restls-{label}-pending-{replies}"] = {
                "echo": echoed, "data-first": sizes[first + 1] > 150,
            }
    for kind, client_script, server_script in (
        ("plain", "256,64,512", "128,512"),
        ("client", "256,64<0,512", "128,512"),
        ("server", "256,64,512", "128,64<0,512"),
    ):
        client, server = (reference, binary) if kind == "server" else (binary, reference)
        with scripted_pair(
            client, server, running_service, ready, cover, trust, label, client_script, server_script,
        ) as (proxy, sizes):
            results[f"restls-{label}-zero-{kind}"] = interrupted_upload(proxy, sizes, overhead)
    return results


class WebSocketRelay(socketserver.BaseRequestHandler):
    """透明转发，不解析记录、不改变载荷，也不重试握手。"""

    def handle(self):
        with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
            relay(self.request, upstream)


def websocket_probes(results, prefix, proxy, socks_address, handshake_done, client_dir, server_dir):
    origin_seen = Event()

    class Origin(StreamingOrigin):
        def handle(self):
            origin_seen.set()
            super().handle()

    with stream_origin(handler=Origin) as origin:
        for protocol in ("tcp", "udp"):
            trace = {"port": origin, "origin": origin_seen}
            handshake_done.clear()
            origin_seen.clear()
            started = time.monotonic()
            key = f"{prefix}-{protocol}"
            if protocol == "tcp":
                results[key] = probe(proxy, "vmess", origin, None)
            else:
                results[key] = datagrams(proxy, socks_address, trace)
            if not results[key]:
                # 握手服务也会触发规则匹配。只统计本次回显目标的日志。
                marker = f":{trace['port']} match "
                matches = [(path / "proxy.log").read_text().count(marker) for path in (client_dir, server_dir)]
                print(
                    f"{key}: tls_complete={handshake_done.is_set()} "
                    f"client_matches={matches[0]} server_matches={matches[1]} "
                    f"origin_seen={origin_seen.is_set()} first_udp_reply={trace.get('first-reply', False)} "
                    f"elapsed={time.monotonic() - started:.3f}s",
                    file=sys.stderr,
                )


def exercise_restls(
    binary, reference, running_service, check_config, socks_address, *, default_script=False, direct_ws=False,
):
    results = config_cases(binary, check_config)
    with (
        TemporaryDirectory() as temp, stream_origin() as ready,
        stream_origin() as origin, stream_origin(handler=SnellOrigin) as greeting,
    ):
        results.update(fallback_cases(binary, running_service, ready, origin))
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, SERVER_NAME, f"subjectAltName=DNS:{SERVER_NAME}\n")
        trust = {"SSL_CERT_FILE": str(ca[0])}
        results.update(handshake_cases(binary, reference, running_service, ready, origin, cert, key, trust))
        for label, version in (("tls13", ssl.TLSVersion.TLSv1_3), ("tls12", ssl.TLSVersion.TLSv1_2)):
            handshake_done = Event()
            with handshake_origin(cert, key, version, handshake_done=handshake_done) as cover:
                results.update(response_order(binary, reference, running_service, ready, origin, cover, trust, label))
                for name, proto, fields, opts, outgoing, incoming, env, udp in cases(
                    label, trust, default_script=default_script,
                ):
                    for direction, client_bin, server_bin in (("out", binary, reference), ("in", reference, binary)):
                        prefix = f"restls-{name}-{direction}"
                        upstream, proxy, mixed = available_ports(3, udp=True)
                        outer = SERVER | {"dest": f"{LOOPBACK}:{cover}"} | incoming
                        entry = listener(proto, upstream) | fields | {"res-tls": outer}
                        if proto in ("ss", "snell"):
                            entry["udp"] = True
                        server = {"mixed-port": mixed, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
                        node = {
                            "name": "Relay", "type": proto, "server": LOOPBACK, "port": upstream, "udp": True,
                        } | opts | client_options(proto, OPTIONS | {"version-hint": label} | outgoing)
                        if proto == "ss":
                            node["udp-over-tcp"] = True
                        client = {
                            "mixed-port": proxy, "proxies": [node],
                            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                        }
                        with ExitStack() as services:
                            server_dir = services.enter_context(running_service(server_bin, json.dumps(server), mixed))
                            # 固定版作为 WebSocket 服务端时，两端直连会偶发回显失败。
                            if name.endswith("-ws") and not (direct_ws or default_script):
                                hop = services.enter_context(forward_relay(WebSocketRelay))
                                hop.upstream = upstream
                                node["port"] = hop.server_address[1]
                            client_dir = services.enter_context(
                                running_service(client_bin, json.dumps(client), proxy, environment=env)
                            )
                            wait_for_stream(mixed, ready)
                            wait_for_stream(proxy, ready)
                            if name == "vmess-ws":
                                websocket_probes(
                                    results, prefix, proxy, socks_address, handshake_done, client_dir, server_dir,
                                )
                                continue
                            results[prefix + "-tcp"] = probe(proxy, proto, origin, greeting)
                            if udp:
                                results[prefix + "-udp"] = datagrams(proxy, socks_address)
                            if name == f"{proto}-{label}":
                                # 仅在握手后未收到任何问候就断开时重建连接，不重试半关闭本身。
                                results[prefix + "-half-close"] = half_close(proxy, setup_attempts=2)
    return results


def handshake_cases(binary, reference, running_service, ready, origin, cert, key, trust):
    results = {}
    for name, version, settings, change in (
        ("tickets", ssl.TLSVersion.TLSv1_3, {"tickets": True}, {}),
        ("p384", ssl.TLSVersion.TLSv1_2, {"retry": True}, {"version-hint": "tls12"}),
        ("force-tls12", ssl.TLSVersion.TLSv1_2, {}, {"force-tls12": True}),
        ("wrong-hint", ssl.TLSVersion.TLSv1_3, {}, {"version-hint": "tls12"}),
    ):
        with handshake_origin(cert, key, version, **settings) as cover:
            for direction, client_bin, server_bin in (("out", binary, reference), ("in", reference, binary)):
                upstream, proxy, mixed = available_ports(3)
                outer = SERVER | {"dest": f"{LOOPBACK}:{cover}"}
                entry = listener("ss", upstream) | SS | {"res-tls": outer}
                server = {"mixed-port": mixed, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
                node = {
                    "name": "Relay", "type": "ss", "server": LOOPBACK, "port": upstream,
                } | SS | client_options("ss", OPTIONS | change)
                client = {
                    "mixed-port": proxy, "proxies": [node],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with (
                    running_service(server_bin, json.dumps(server), mixed),
                    running_service(client_bin, json.dumps(client), proxy, environment=trust),
                ):
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    results[f"restls-handshake-{name}-{direction}"] = probe(proxy, "ss", origin, None)
    return results
