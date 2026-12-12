"""VMess mKCP configuration and loopback interoperability."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import json
import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tlsmirror_cases import HOST, KEY, USERS, VMESS
from udp_cases import round_trip, udp_socket, wait_for_udp
from vless_cases import UUID
from vless_vision_cases import tls_origin


def config_cases(binary, check_config):
    results = {}
    for network in ("mkcp", "kcp"):
        prefix = f"mkcp-config-{network}-"
        node = VMESS | {"name": "Relay", "server": LOOPBACK, "port": 12345, "uuid": UUID, "network": network}
        for name, override in (
            ("default", {}), ("unknown", {"mkcp-opts": {"header": "unknown"}}),
            ("bad-mtu", {"mkcp-opts": {"mtu": "bad"}}), ("bad-seed", {"mkcp-opts": {"seed": []}}),
            ("tls", {"tls": True}), ("tlsmirror", {"tls": True, "tlsmirror-opts": {"primary-key": KEY}}),
            ("jls", {"tls": True, "jls-opts": {"username": "user", "password": "secret"}}),
            ("dialer", {"dialer-proxy": "DIRECT"}),
        ):
            results[prefix + name] = check_config(binary, json.dumps({"proxies": [node | override]}))
    for name, config in (
        ("enabled", {}), ("unknown", {"header": "unknown"}), ("disabled", {"enable": False}),
        ("bad-mtu", {"mtu": "bad"}), ("bad-seed", {"seed": []}),
    ):
        listener = {
            "type": "vmess", "name": "Entry", "listen": LOOPBACK, "port": 12346, "users": USERS,
            "mkcp-config": {"enable": True} | config,
        }
        results[f"mkcp-config-in-{name}"] = check_config(binary, json.dumps({"listeners": [listener]}))
    return results


def wire_cases(binary, reference, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, HOST, f"subjectAltName=DNS:{HOST}\n")
        with tls_origin(cert, key) as cover:
            tls = {"tls": True, "servername": HOST, "skip-cert-verify": True}
            mirror = {"primary-key": KEY}
            for mode, network, options, inbound, outbound in (
                ("plain", "mkcp", {}, {}, {}),
                ("alias", "kcp", {}, {}, {}),
                ("seed", "mkcp", {"seed": "loopback"}, {}, {}),
                ("small", "mkcp", {"mtu": 576, "tti": 20, "congestion": True}, {}, {}),
                ("socks", "mkcp", {}, {}, {"dialer-proxy": "Hop"}),
                ("dialer", "kcp", {}, {}, {"dialer-proxy": "DIRECT"}),
                ("tls", "mkcp", {}, {"certificate": cert.read_text(), "private-key": key.read_text()}, tls),
                ("mirror", "kcp", {}, {"tlsmirror-config": mirror | {"dest": f"{LOOPBACK}:{cover}"}},
                 tls | {"tlsmirror-opts": mirror}),
                *((name, "mkcp", {"header": name, "seed": "loopback"}, {}, {})
                  for name in ("srtp", "utp", "wechat-video", "dtls", "wireguard", "unknown")),
            ):
                for direction, client_binary, server_binary in (("out", binary, reference), ("in", reference, binary)):
                    prefix = f"mkcp-{mode}-{direction}-"
                    port, proxy, mixed = available_ports(3)
                    listener = {
                        "name": "Entry", "listen": LOOPBACK, "port": port, "type": "vmess", "users": USERS,
                        "mkcp-config": {"enable": True} | options,
                    } | inbound
                    node = VMESS | {
                        "name": "Relay", "server": LOOPBACK, "port": port, "uuid": UUID, "udp": True,
                        "network": network, "mkcp-opts": options,
                    } | outbound
                    server = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
                    client = {"mixed-port": proxy, "proxies": [node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
                    hop = nullcontext()
                    if mode == "socks":
                        first, api = available_ports(2)
                        config = {
                            "mixed-port": first, "external-controller": f"{LOOPBACK}:{api}",
                            "secret": SECRET, "rules": ["MATCH,DIRECT"],
                        }
                        hop = running_service(reference, json.dumps(config), first)
                        client["proxies"].append({"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True})
                    with (
                        hop,
                        running_service(server_binary, json.dumps(server), mixed),
                        running_service(client_binary, json.dumps(client), proxy),
                        udp_socket(timeout=3) as sender, udp_socket(timeout=3) as target,
                    ):
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        results[prefix + "tcp"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
                        addr = socks_address(*target.getsockname())
                        peer = wait_for_udp(sender, proxy, target, addr)
                        results[prefix + "udp"] = round_trip(sender, proxy, target, addr, addr, b"mkcp") == peer
                        if mode == "socks":
                            def uses_hop(state):
                                return any(
                                    item["metadata"]["network"] == "udp"
                                    and item["metadata"]["destinationPort"] == str(port)
                                    for item in state["connections"] or []
                                )
                            wait_snapshot(api, uses_hop)
                            results[prefix + "uses-hop"] = True
    return results


def fault_cases(binary, reference, running_service):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        for mode, options in (("plain", {}), ("seed", {"seed": "key", "header": "dtls", "mtu": 960})):
            for direction, client_binary, server_binary in (("out", binary, reference), ("in", reference, binary)):
                prefix = f"mkcp-fault-{mode}-{direction}-"
                port, proxy, mixed = available_ports(3)
                listener = {
                    "name": "Entry", "listen": LOOPBACK, "port": port, "type": "vmess", "users": USERS,
                    "mkcp-config": {"enable": True} | options,
                }
                server = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
                with (
                    running_service(server_binary, json.dumps(server), mixed),
                    disturbed_link(port) as (relay, stats),
                ):
                    node = VMESS | {
                        "name": "Relay", "server": LOOPBACK, "port": relay, "uuid": UUID,
                        "network": "mkcp", "mkcp-opts": options,
                    }
                    client = {"mixed-port": proxy, "proxies": [node],
                              "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"]}
                    with running_service(client_binary, json.dumps(client), proxy):
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        with socket.socket() as tcp:
                            tcp.settimeout(1)
                            results[prefix + "tcp-bound"] = tcp.connect_ex((LOOPBACK, port)) == 0
                        results[prefix + "echo"] = stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD * 2, timeout=8)
                        results[prefix + "both"] = min(stats["counts"]) >= 3
                        results[prefix + "maximum"] = list(stats["sizes"])
    return results


@contextmanager
def disturbed_link(port):
    """One stream. Drop, reorder and duplicate full-sized packets in both directions."""
    remote = (LOOPBACK, port)
    counts, sizes = [0, 0], [0, 0]
    stop = Event()
    with udp_socket(timeout=0.04) as sock:
        def loop():
            client = None
            held = [None, None]
            while not stop.is_set():
                try:
                    data, source = sock.recvfrom(65535)
                except TimeoutError:
                    continue
                side = int(source == remote)
                if not side:
                    client = source
                target = client if side else remote
                sizes[side] = max(sizes[side], len(data))
                if len(data) > 700:
                    counts[side] += 1
                    if counts[side] == 1:
                        continue
                    if counts[side] == 2:
                        held[side] = data
                        continue
                    if counts[side] == 3:
                        sock.sendto(data, target)
                        sock.sendto(held[side], target)
                sock.sendto(data, target)
        worker = Thread(target=loop, daemon=True)
        worker.start()
        try:
            yield sock.getsockname()[1], {"counts": counts, "sizes": sizes}
        finally:
            stop.set()
            worker.join()


def session_cases(binary, reference, running_service):
    results = {}
    for direction, client_binary, server_binary in (("out", binary, reference), ("in", reference, binary)):
        prefix = f"mkcp-session-{direction}-"
        port, proxy, mixed = available_ports(3)
        observed = Event()

        class Unexpected(StreamingOrigin):
            def handle(self):
                observed.set()
                super().handle()

        with stream_origin() as ready, stream_origin() as origin, stream_origin(handler=Unexpected) as denied:
            opts = {"seed": "loopback", "header": "srtp", "tti": 20}
            listener = {
                "name": "Entry", "listen": LOOPBACK, "port": port, "type": "vmess", "users": USERS,
                "mkcp-config": {"enable": True} | opts,
            }
            server = {"mixed-port": mixed, "listeners": [listener], "rules": ["MATCH,DIRECT"]}
            node = VMESS | {
                "name": "Relay", "server": LOOPBACK, "port": port, "uuid": UUID,
                "network": "mkcp", "mkcp-opts": opts,
            }
            wrong = node | {"name": "Wrong", "mkcp-opts": opts | {"seed": "incorrect"}}
            client = {
                "mixed-port": proxy, "proxies": [node, wrong],
                "rules": [f"DST-PORT,{ready},DIRECT", f"DST-PORT,{denied},Wrong", "MATCH,Relay"],
            }
            with (
                running_service(server_binary, json.dumps(server), mixed),
                running_service(client_binary, json.dumps(client), proxy),
                ThreadPoolExecutor(max_workers=4) as workers,
            ):
                wait_for_stream(mixed, ready)
                wait_for_stream(proxy, ready)
                try:
                    reply = stream_probe(proxy, LOOPBACK, denied, b"wrong-key", timeout=0.6)
                except (ConnectionError, TimeoutError):
                    reply = False
                tasks = [
                    workers.submit(stream_probe, proxy, LOOPBACK, origin, bytes([i]) * (65536 + i))
                    for i in range(4)
                ]
                results[prefix + "parallel"] = [task.result() for task in tasks]
                results[prefix + "wrong-seed"] = not reply and not observed.is_set()
    return results


def exercise_mkcp(binary, reference, running_service, check_config, socks_address):
    return (
        config_cases(binary, check_config)
        | wire_cases(binary, reference, running_service, socks_address)
        | fault_cases(binary, reference, running_service)
        | session_cases(binary, reference, running_service)
    )
