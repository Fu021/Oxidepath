"""一端先结束写方向时，各协议是否保留另一个方向，与固定版对比。

应用经一个客户端和一个服务端转发到目标，被测程序分别担任两侧，另一侧为固定版。双向通过数据后：
`client` 由应用结束写方向，目标读到结束后（或 0.8 秒后）回复；`target` 由目标结束写方向，应用随后写入。
用例记录双方收到的内容，以及操作后哪一端看到连接结束。

固定版整条关闭时偶尔来不及发出最后一段数据，由它发送的用例丢失数据后重试；被测程序不允许丢失。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

from anytls_shadowtls_cases import handshake_origin  # noqa: E402
from backpressure_cases import LOOPBACK  # noqa: E402
from transport_fixtures import PASSWORD, UUID, naive_pairs, protocols, sudoku_v2_pairs  # noqa: E402
from reality_cases import keypair  # noqa: E402
from websocket_frame_cases import Watched, enter, entrance, receive_until  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "half_close_expected.json"
SETTLE = 0.8


def step(first, first_end, second, second_end):
    return [{"received": first, "end": first_end}, {"received": second, "end": second_end}]


HALF = {"ended": step("", "open", "last", "closed"), "answered": step("answer", "open", "", "closed")}
WHOLE = {"ended": step("", "closed", "last", "closed"), "answered": step("", "closed", "", "closed")}
# 固定版在这些组合里没有把结束传给另一端，应用会一直等待。Oxidepath 照常传递，原因见兼容性矩阵。
KEPT = {
    "server-ss-h2mux-target": HALF, "client-sudoku-ws-client": HALF,
    "server-ss-restls-target": WHOLE, "client-ss-restls-target": WHOLE,
}


def cases(certificate, key, sites, ca):
    """`sites` 是只支持 TLS 1.2 与只支持 TLS 1.3 的两个伪装站点端口。"""
    result = protocols(certificate, key)
    result.update(naive_pairs(certificate, key, ca))
    result.update(sudoku_v2_pairs())
    for name in ("ss-stream", "ss2022-aes-256", "ss2022-chacha20"):
        del result[name]
    tls_in = {"certificate": certificate, "private-key": key}
    tls_out = {"skip-cert-verify": True, "sni": "lab.test"}
    web_tls = {"tls": True, "skip-cert-verify": True, "servername": "lab.test"}
    ids = {"username": "u", "uuid": UUID}
    websocket = {"network": "ws", "ws-opts": {"path": "/ws"}}
    upgrade = {"network": "ws", "ws-opts": {"path": "/ws", "v2ray-http-upgrade": True}}
    grpc = {"network": "grpc", "grpc-opts": {"grpc-service-name": "g"}}
    vless = {"type": "vless", "users": [ids], **tls_in}, {"type": "vless", "uuid": UUID, **web_tls}
    vmess = {"type": "vmess", "users": [ids | {"alterId": 0}], **tls_in}, {
        "type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto", **web_tls,
    }
    trojan = result["trojan"]
    shadowsocks = result["ss"]

    def add(name, pair, inbound, outbound):
        result[name] = pair[0] | inbound, pair[1] | outbound

    add("vless-tls", vless, {}, {})
    add("vless-ws", vless, {"ws-path": "/ws"}, websocket)
    add("vless-upgrade", vless, {"ws-path": "/ws"}, upgrade)
    add("vmess-tls", vmess, {}, {})
    add("vmess-wss", vmess, {"ws-path": "/ws"}, websocket)
    add("vmess-grpc", vmess, {"grpc-service-name": "g"}, grpc)
    add("trojan-grpc", trojan, {"grpc-service-name": "g"}, grpc)
    for mode in ("stream-one", "stream-up", "packet-up"):
        add(f"vless-xhttp-{mode}", vless, {"xhttp-config": {"path": "/x", "mode": mode}}, {
            "network": "xhttp", "alpn": ["h2"], "xhttp-opts": {"path": "/x", "mode": mode},
        })
    for protocol in ("smux", "yamux", "h2mux"):
        add(f"ss-{protocol}", shadowsocks, {}, {"smux": {"enabled": True, "protocol": protocol}})
    for mode in ("http", "tls"):
        add(f"ss-obfs-{mode}", shadowsocks, {"simple-obfs": {"enable": True, "mode": mode}},
            {"plugin": "obfs", "plugin-opts": {"mode": mode, "host": "lab.test"}})
    for version in (1, 2, 3, 5, 6):
        result[f"snell-v{version}"] = tuple({"type": "snell", "psk": PASSWORD, "version": version} for _ in range(2))
    for version in (2, 4, 6):
        add(f"snell-v{version}-reuse", result.get(f"snell-v{version}", result["snell"]), {}, {"reuse": True})
    add("trusttunnel-h3", result["trusttunnel"], {"network": ["tcp", "udp"]}, {"quic": True})
    result |= {
        "tuic-v4": (
            {"type": "tuic", "token": [PASSWORD], **tls_in},
            {"type": "tuic", "token": PASSWORD, "alpn": ["h3"], **tls_out},
        ),
        "sudoku": (
            {"type": "sudoku", "key": PASSWORD, "aead-method": "chacha20-poly1305"},
            {"type": "sudoku", "key": PASSWORD, "aead-method": "chacha20-poly1305"},
        ),
        "shadowquic": (
            {"type": "shadowquic", "users": [{"username": "u", "password": PASSWORD}],
             "jls-upstream": {"addr": "127.0.0.1:9", "sni": "lab.test"}},
            {"type": "shadowquic", "username": "u", "password": PASSWORD, "sni": "lab.test"},
        ),
    }
    tls12, tls13 = (f"{LOOPBACK}:{port}" for port in sites)
    for version, site in ((1, tls12), (2, tls13), (3, tls13)):
        secret = {2: {"password": "outer"}, 3: {"users": [{"name": "u", "password": "outer"}]}}.get(version, {})
        add(f"ss-shadowtls-v{version}", shadowsocks,
            {"shadow-tls": {"enable": True, "version": version, "handshake": {"dest": site}, **secret}},
            {"plugin": "shadow-tls", "client-fingerprint": "chrome",
             "plugin-opts": {"host": "lab.test", "password": "outer", "version": version, "skip-cert-verify": True}})
    script = {"restls-script": "250?100,350~100,600~100,300~200,300~100"}
    add("ss-restls", shadowsocks, {"res-tls": {"enable": True, "password": "outer", "dest": tls13, **script}},
        {"plugin": "restls", "client-fingerprint": "chrome", "plugin-opts": {
            "host": "lab.test", "password": "outer", "version-hint": "tls13", "skip-cert-verify": True, **script}})
    add("ss-jls", shadowsocks,
        {"jls-config": {"enable": True, "users": [{"username": "u", "password": "outer"}], "dest": tls13,
                        "sni": "lab.test"}},
        {"plugin": "jls", "plugin-opts": {"host": "lab.test", "username": "u", "password": "outer"}})
    private, public = keypair()
    reality = {"reality-config": {"dest": tls13, "private-key": private, "short-id": ["ab"], "server-names": ["lab.test"]}}
    for name, flow in (("vless-reality", {}), ("vless-reality-vision", {"flow": "xtls-rprx-vision"})):
        result[name] = {"type": "vless", "users": [ids | flow], **reality}, {
            "type": "vless", "uuid": UUID, "tls": True, "servername": "lab.test", "client-fingerprint": "chrome",
            "reality-opts": {"public-key": public, "short-id": "ab"}, **flow,
        }
    for mode in ("native", "random"):
        secrets = [f"mlkem768x25519plus.{mode}.{value}" for value in (f"600s.{private}", f"1rtt.{public}")]
        plain = {"type": "vless", "users": [ids], "decryption": secrets[0]}, {
            "type": "vless", "uuid": UUID, "encryption": secrets[1],
        }
        result[f"vless-encryption-{mode}"] = plain
        add(f"vless-encryption-{mode}-ws", plain, {"ws-path": "/ws"}, websocket)
        add(f"vless-encryption-{mode}-grpc", vless, {"grpc-service-name": "g", "decryption": secrets[0]},
            grpc | {"encryption": secrets[1]})
    add("mieru-high", result["mieru"], {}, {"multiplexing": "MULTIPLEXING_HIGH"})
    for mode in ("legacy", "stream", "poll", "ws"):
        add(f"sudoku-{mode}", result["sudoku"], {"http-mask-mode": mode}, {"http-mask-mode": mode})
    add("sudoku-multiplex", result["sudoku"], {"http-mask-mode": "stream"},
        {"http-mask-mode": "stream", "httpmask": {"mode": "stream", "multiplex": "on"}})
    add("trojan-ss", trojan, {"ss-option": {"enabled": True, "method": "aes-128-gcm", "password": "inner"}},
        {"ss-opts": {"enabled": True, "method": "aes-128-gcm", "password": "inner"}})
    add("http-tls", result["http"], tls_in, {"tls": True, **tls_out})
    add("socks-tls", result["socks"], tls_in, {"tls": True, "skip-cert-verify": True})
    return result


def connect(proxy, user, listener):
    app = enter(proxy, listener.getsockname(), user)
    app.sendall(b"hello")
    listener.settimeout(10)
    target, _ = listener.accept()
    target.settimeout(10)
    receive_until(target, b"hello")
    target.sendall(b"world")
    receive_until(app, b"world")
    return Watched(app), Watched(target)


def observe(proxy, user, ending):
    with socket.create_server((LOOPBACK, 0)) as listener:
        app, target = connect(proxy, user, listener)
    first, second = (app, target) if ending == "client" else (target, app)
    first.send(b"last")
    first.stream.shutdown(socket.SHUT_WR)
    result = {}
    for step in ("ended", "answered"):
        if step == "answered":
            second.send(b"answer")
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda side: side.collect(SETTLE), (first, second)))
        result[step] = [
            {"received": side.take().decode("latin-1"), "end": side.end} for side in (first, second)
        ]
    for side in (app, target):
        side.stream.close()
    return result


def exercise(server_binary, client_binary, reference, only=None):
    from http_origin_idle_cases import warm
    from reload_cases import available_ports
    from run import running_service
    from tls_fixtures import certificate_authority, issue_certificate

    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "lab",
            "subjectAltName=DNS:lab.test\nextendedKeyUsage=serverAuth\n",
        )
        with ExitStack() as opened:
            sites = [opened.enter_context(handshake_origin(certificate, key, version)) for version in (
                ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3,
            )]
            stack = opened.pop_all()
        table = cases(certificate.read_text(), key.read_text(), sites, authority[0].read_text())
    if only:
        table = {name: case for name, case in table.items() if name in only}
    ports = available_ports(len(table) + 3)
    listeners, nodes = [], []
    entry, rules = entrance(ports[-3], list(table))
    for (name, (inbound, outbound)), upstream in zip(table.items(), ports):
        listeners.append({"name": name, "listen": LOOPBACK, "port": upstream, **inbound})
        nodes.append({"name": name, "server": LOOPBACK, "port": upstream, **outbound})
    server = {"mixed-port": ports[-2], "listeners": listeners, "rules": ["MATCH,DIRECT"]}
    client = {"mixed-port": ports[-1], "proxies": nodes, "listeners": [entry], "rules": [*rules, "MATCH,DIRECT"]}
    with (
        stack,
        running_service(server_binary, json.dumps(server), ports[-2]),
        running_service(client_binary, json.dumps(client), ports[-1]),
        ThreadPoolExecutor(8) as pool,
    ):
        warm(ports[-2])
        warm(ports[-1])

        def run(name, ending):
            sender = client_binary if ending == "client" else server_binary
            for _ in range(5):
                try:
                    outcome = observe(ports[-3], name, ending)
                except OSError as error:
                    outcome = type(error).__name__
                    continue
                if outcome["ended"][1]["received"] == "last" or sender != reference:
                    break
            return outcome

        for ending in ("client", "target"):
            pending = {name: pool.submit(run, name, ending) for name in table}
            results |= {f"{name}-{ending}": outcome.result() for name, outcome in pending.items()}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--only", nargs="*", help="Protocols to run.")
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite half_close_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            text = json.dumps(
                exercise(reference, reference, reference, args.only), indent=1, sort_keys=True, ensure_ascii=False,
            ) + "\n"
            if args.observe:
                print(text, end="")
            if args.update:
                EXPECTED.write_text(text, encoding="utf-8")
        if args.candidate is None:
            return
        candidate = args.candidate.resolve()
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        total, failures = 0, 0
        for role, server, client in (("server", candidate, reference), ("client", reference, candidate)):
            actual = exercise(server, client, reference, args.only)
            for name, outcome in sorted(actual.items()):
                total += 1
                wanted = KEPT.get(f"{role}-{name}", expected.get(name))
                if outcome != wanted:
                    failures += 1
                    print(f"{role}-{name}: expected {json.dumps(wanted)}")
                    print(f"{' ' * len(role + name)}   got {json.dumps(outcome)}")
        if failures:
            raise SystemExit(f"half-close: {failures} of {total} cases failed")
        print(f"half-close: {total} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
