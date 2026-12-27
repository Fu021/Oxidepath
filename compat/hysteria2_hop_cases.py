from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
import socket
import tempfile
from threading import Event, Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from hysteria2_cases import PASSWORD
from hysteria2_obfs_cases import OBFS_PASSWORD
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


@contextmanager
def port_relay(host, *, preserve_client_port=True, max_payload=None, single_port=False):
    with ExitStack() as resources:
        aliases = [resources.enter_context(udp_socket(host)) for _ in range(1 if single_port else 20)]
        upstream, ready, proxy = available_ports(3, udp=True, dualstack=host != LOOPBACK)
        upstream_address = (host, upstream)
        selector = resources.enter_context(DefaultSelector())
        for endpoint in aliases:
            selector.register(endpoint, EVENT_READ)
        first_peer = None
        backends = {}
        routes = {}
        changed = Event()
        source_changed = Event()
        received = Event()
        stopped = Event()

        def forward():
            nonlocal first_peer
            while not stopped.is_set():
                for event, _ in selector.select(0.05):
                    endpoint = event.fileobj
                    payload, peer = endpoint.recvfrom(65536)
                    if max_payload is not None and len(payload) > max_payload:
                        continue
                    if endpoint in routes:
                        if peer[:2] == upstream_address:
                            alias, client = routes[endpoint]
                            alias.sendto(payload, client)
                        continue
                    if first_peer is None:
                        first_peer = endpoint, peer
                    received.set()
                    same_client = peer == first_peer[1]
                    if not same_client:
                        source_changed.set()
                    if endpoint is not first_peer[0] and (same_client or not preserve_client_port):
                        changed.set()
                    # 跳端口时让服务端始终看见同一对端。单端口转发则隔离不同的
                    # 来源，避免 TUIC 的 TCP 和 UDP 会话之间互相截走对方的回包。
                    key = peer if single_port else None
                    if key not in backends:
                        backend = resources.enter_context(udp_socket(host))
                        selector.register(backend, EVENT_READ)
                        backends[key] = backend
                    backend = backends[key]
                    routes[backend] = endpoint, peer
                    backend.sendto(payload, upstream_address)

        worker = Thread(target=forward, daemon=True)
        worker.start()
        try:
            ports = [alias.getsockname()[1] for alias in aliases]
            yield upstream, ready, proxy, ports, changed, source_changed, received
        finally:
            stopped.set()
            worker.join()


def exercise_hysteria2_hop(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {"type": "hysteria2", "name": "Relay", "server": LOOPBACK, "password": PASSWORD}
    for label, options in (
        ("missing-ports", {}),
        ("only-port", {"port": 443}),
        ("only-ports", {"ports": 443}),
        ("mixed-ranges", {"ports": "443,8443-8445/9443"}),
        ("reverse-range", {"ports": "[8445-8443]"}),
        ("wildcard", {"ports": "*"}),
        ("wildcard-with-port", {"port": 443, "ports": "*"}),
        ("invalid-ports", {"ports": "not-a-port"}),
        ("hop-range", {"ports": 443, "hop-interval": "15-30"}),
        ("short-hop", {"ports": "443", "hop-interval": 1}),
        ("invalid-hop", {"ports": 443, "hop-interval": "5,6"}),
        ("unused-hop", {"port": 443, "hop-interval": "invalid"}),
    ):
        results[f"hysteria2-hop-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | options]}),
        )
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as origin,
        stream_origin() as ready_origin,
    ):
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "hysteria2-hop",
            "subjectAltName=DNS:hysteria2-hop.test\nextendedKeyUsage=serverAuth\n",
        )
        for mode, host in (("plain", LOOPBACK), ("salamander", LOOPBACK), ("gecko", "::1")):
            obfs = {"obfs": mode, "obfs-password": OBFS_PASSWORD} if mode != "plain" else {}
            with port_relay(host) as (upstream, ready, proxy, ports, changed, _, _):
                server = {
                    "mixed-port": ready,
                    "listeners": [{
                        "type": "hysteria2", "name": "Upstream", "listen": host,
                        "port": upstream, "users": {"fixture": PASSWORD},
                        "certificate": certificate.read_text(), "private-key": key.read_text(),
                    } | obfs],
                    "rules": ["MATCH,DIRECT"],
                }
                node = base | {
                    "server": host, "sni": "hysteria2-hop.test",
                    "skip-cert-verify": True, "hop-interval": "1-2",
                    "ports": ",".join(map(str, ports)),
                } | obfs
                if mode != "plain":
                    node["port"] = proxy
                config = {
                    "mixed-port": proxy, "proxies": [node],
                    "rules": [f"DST-PORT,{ready_origin},DIRECT", "MATCH,Relay"],
                }
                with (
                    running_service(reference, json.dumps(server), ready),
                    running_service(binary, json.dumps(config), proxy),
                    udp_socket(timeout=TIMEOUT) as client_udp,
                    udp_socket(timeout=TIMEOUT) as origin_udp,
                ):
                    # Wait on the separate control path. Never retry the measured UDP packet.
                    wait_for_stream(ready, ready_origin)
                    wait_for_stream(proxy, ready_origin)
                    prefix = f"hysteria2-hop-{mode}"
                    address = socks_address(*origin_udp.getsockname())
                    peer = round_trip(client_udp, proxy, origin_udp, address, address)
                    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client:
                        results |= probe_hop(client, origin, changed, prefix)
                    results[f"{prefix}-udp"] = round_trip(
                        client_udp, proxy, origin_udp, address, address, b"same UDP association",
                    ) == peer
    return results


def probe_hop(client, origin, changed, prefix, *, wait=32):
    target = f"{LOOPBACK}:{origin}"
    with client.makefile("rb") as stream:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        status = stream.readline().split()[1:2]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        deadline = time.monotonic() + wait
        payload = b"same TCP stream"
        stable = status == [b"200"]
        while stable:
            client.sendall(payload)
            stable = stream.read(len(payload)) == payload
            if changed.is_set() or time.monotonic() >= deadline:
                break
            changed.wait(0.1)
        return {f"{prefix}-changed-port": changed.is_set(), f"{prefix}-tcp": stable}
