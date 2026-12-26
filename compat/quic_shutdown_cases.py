"""服务端正常退出后，保持原客户端进程、UDP 发送端口和转发地址，检查新请求。

固定版不会主动通知这些旧会话。--observe-reference 能单独复现该现象。
对候选服务端要求旧流及时结束，并允许固定版及候选客户端立即重连。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from itertools import product
import json
from pathlib import Path
import signal
import tempfile

from controller_cases import LOOPBACK, SECRET
from controller_restart_cases import restart
from reload_cases import available_ports
from run import install_reference, running_process, socks_address
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tuic_pool_0rtt_cases import PASSWORD, UUID, V4_TOKEN, UdpQuicTap, open_connect_tunnel
from udp_cases import round_trip, udp_socket, wait_for_udp


def protocols(cert, key):
    tls = {"certificate": cert, "private-key": key}
    client = {"sni": "lab.test", "skip-cert-verify": True}
    tuic = {"type": "tuic", "alpn": ["h3"], **client}
    user = {"username": "u", "password": PASSWORD}
    return {
        "hysteria2": (
            {"type": "hysteria2", "users": {"u": PASSWORD}, **tls},
            {"type": "hysteria2", "password": PASSWORD, **client},
        ),
        "tuic-v5": (
            {"type": "tuic", "users": {UUID: PASSWORD}, **tls},
            {**tuic, "uuid": UUID, "password": PASSWORD},
        ),
        "tuic-v4": (
            {"type": "tuic", "token": [V4_TOKEN], **tls},
            {**tuic, "token": V4_TOKEN},
        ),
        "trusttunnel-h3": (
            {"type": "trusttunnel", "users": [user], "network": ["tcp", "udp"], **tls},
            {"type": "trusttunnel", **user, **client, "quic": True},
        ),
        "shadowquic": (
            {"type": "shadowquic", "users": [user], "jls-upstream": {"addr": f"{LOOPBACK}:9", "sni": "lab.test"}},
            {"type": "shadowquic", **user, "sni": "lab.test"},
        ),
    }


def exercise(server_binary, client_binary, templates, stop):
    with stream_origin() as origin, stream_origin() as ready, ExitStack() as stack:
        srv, cli, api, replacement, *ports = available_ports(len(templates) * 2 + 4, udp=True)
        server = {
            "mixed-port": srv, "listeners": [], "rules": ["MATCH,DIRECT"],
            "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
        }
        client = {"mixed-port": cli, "listeners": [], "proxies": [], "rules": ["MATCH,DIRECT"]}
        entries = {}
        for (name, (inbound, outbound)), up, entry in zip(templates.items(), ports[::2], ports[1::2]):
            # 即使服务端短暂离线，客户端连的 UDP 地址也始终有人监听，
            # 防止操作系统的端口不可达错误替代服务端的关闭通知。
            tap = stack.enter_context(UdpQuicTap(up))
            server["listeners"].append({"name": name, "listen": LOOPBACK, "port": up, **inbound})
            client["proxies"].append({"name": name, "server": LOOPBACK, "port": tap.port, "udp": True, **outbound})
            client["listeners"].append({
                "name": name, "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": name, "udp": True,
            })
            entries[name] = entry

        def start():
            directory, process = stack.enter_context(running_process(server_binary, json.dumps(server), srv))
            wait_for_stream(srv, ready)
            return directory, process

        directory, process = start()
        stack.enter_context(running_process(client_binary, json.dumps(client), cli))
        wait_for_stream(cli, ready)
        opened = {}
        senders = {}
        for name, entry in entries.items():
            wait_for_stream(entry, origin)
            opened[name] = stack.enter_context(open_connect_tunnel(entry, LOOPBACK, origin, b"before"))
            sender = stack.enter_context(udp_socket(timeout=2))
            echo = stack.enter_context(udp_socket(timeout=2))
            address = socks_address(*echo.getsockname())
            wait_for_udp(sender, entry, echo, address)
            senders[name] = (sender, echo, address)
        if stop is None:
            # 用新端口的回显确认新进程已经就绪，QUIC 监听地址保持不变。
            (directory / "config.yaml").write_text(json.dumps(server | {"mixed-port": replacement}), encoding="utf-8")
            assert restart(api, "/restart")[0] == 200
            wait_for_stream(replacement, ready)
        else:
            process.send_signal(stop)
            if process.wait(timeout=6) != 0:
                raise RuntimeError(f"server failed on {stop.name}: {process.returncode}")
            start()

        def check(name):
            old = opened[name]
            old.settimeout(1)
            try:
                closed = "eof" if old.recv(1) == b"" else "unexpected-data"
            except TimeoutError:
                closed = "pending"
            except ConnectionError:
                closed = "reset"
            try:
                received = stream_probe(entries[name], LOOPBACK, origin, b"after", timeout=2)
            except (ConnectionError, TimeoutError) as error:
                received = type(error).__name__
            sender, echo, address = senders[name]
            try:
                packet = bool(round_trip(sender, entries[name], echo, address, address, payload=b"after"))
            except (OSError, AssertionError) as error:
                packet = type(error).__name__
            return name, (closed, received, packet)

        with ThreadPoolExecutor(max_workers=len(entries)) as pool:
            return dict(pool.map(check, entries))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--candidate", type=Path)
    mode.add_argument("--observe-reference", action="store_true")
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        reference = install_reference(args.reference_archive, root)
        cert, key = issue_certificate(
            root, certificate_authority(root), "lab", "subjectAltName=DNS:lab.test\nextendedKeyUsage=serverAuth\n"
        )
        templates = protocols(cert.read_text(), key.read_text())
        candidate = reference if args.observe_reference else args.candidate.resolve()
        clients = (reference,) if args.observe_reference else (reference, candidate)
        for client, stop in product(clients, (signal.SIGTERM, signal.SIGINT, None)):
            results = exercise(candidate, client, templates, stop)
            print(client.name, stop.name if stop else "/restart", results, flush=True)
            if args.candidate and not all(
                closed in ("eof", "reset") and tcp is True and udp is True for closed, tcp, udp in results.values()
            ):
                raise SystemExit("QUIC sessions did not close and reconnect")


if __name__ == "__main__":
    main()
