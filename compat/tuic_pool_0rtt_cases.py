from collections import deque
import json
from pathlib import Path
import select
import socket
import tempfile
from threading import Event, Lock, Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket

UUID = "20c69ac0-c42a-405d-b78e-4733c4341950"
PASSWORD = "tuic-pool-0rtt-password"
V4_TOKEN = "tuic-pool-0rtt-token"


class UdpQuicTap:
    """Forwards UDP datagrams between clients and a QUIC server while counting distinct
    client source ports (QUIC connections)."""

    def __init__(self, upstream_port, *, rtt_ms=0):
        self._delay = rtt_ms / 2000
        self.upstream = (LOOPBACK, upstream_port)
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind((LOOPBACK, 0))
        self.front.setblocking(False)
        self.port = self.front.getsockname()[1]
        self._stop = Event()
        self._lock = Lock()
        self._clients = {}
        self._backends = {}
        self.client_ports = set()
        self._thread = Thread(target=self._run, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *args):
        self._stop.set()
        self._thread.join(timeout=2)
        self.front.close()
        with self._lock:
            for sock in self._backends:
                sock.close()

    def connection_count(self):
        with self._lock:
            return len(self.client_ports)

    def _run(self):
        # 两个方向的延迟相同，按收包顺序送达。保留每个客户端各自的中继端口。
        pending = deque()

        def send(sock, data, addr):
            try:
                sock.sendto(data, addr)
            except OSError:
                pass

        while not self._stop.is_set():
            with self._lock:
                sockets = [self.front, *self._backends.keys()]
            while pending and pending[0][0] <= time.monotonic():
                _, sock, data, addr = pending.popleft()
                send(sock, data, addr)
            wait = max(0, pending[0][0] - time.monotonic()) if pending else 0.05
            readable, _, _ = select.select(sockets, [], [], min(0.05, wait))
            for sock in readable:
                try:
                    data, addr = sock.recvfrom(65535)
                except OSError:
                    continue
                if sock is self.front:
                    with self._lock:
                        self.client_ports.add(addr[1])
                        backend = self._clients.get(addr)
                        if backend is None:
                            backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            backend.bind((LOOPBACK, 0))
                            backend.setblocking(False)
                            self._clients[addr] = backend
                            self._backends[backend] = addr
                    target, peer = backend, self.upstream
                else:
                    with self._lock:
                        client = self._backends.get(sock)
                    if client is None:
                        continue
                    target, peer = self.front, client
                if self._delay:
                    pending.append((time.monotonic() + self._delay, target, data, peer))
                else:
                    send(target, data, peer)


def open_connect_tunnel(proxy_port, host, port, payload):
    sock = socket.create_connection((LOOPBACK, proxy_port), TIMEOUT)
    sock.settimeout(TIMEOUT)
    req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
    sock.sendall(req)
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise ConnectionError("CONNECT closed before headers")
        resp += chunk
    if b" 200 " not in resp.split(b"\r\n", 1)[0]:
        sock.close()
        raise ConnectionError(f"CONNECT failed: {resp!r}")
    sock.sendall(payload)
    received = b""
    while len(received) < len(payload):
        chunk = sock.recv(len(payload) - len(received))
        if not chunk:
            sock.close()
            raise ConnectionError("tunnel closed before echo")
        received += chunk
    if received != payload:
        sock.close()
        raise ConnectionError("echo mismatch")
    return sock


def _run_pool_and_0rtt_direction(
    label, client_bin, server_bin, running_service, socks_address, ca, cert, key, ready, origin, udp_echo
):
    results = {}
    trust = {"SSL_CERT_FILE": str(ca[0])}
    upstream_port, srv_ready, proxy_port = available_ports(3, udp=True)
    server_cfg = {
        "mixed-port": srv_ready,
        "listeners": [{
            "name": "tuic-srv",
            "type": "tuic",
            "listen": LOOPBACK,
            "port": upstream_port,
            "users": {UUID: PASSWORD},
            "token": [V4_TOKEN],
            "certificate": cert.read_text(),
            "private-key": key.read_text(),
        }],
        "hosts": {
            "v5-pool.test": LOOPBACK,
            "v5-single.test": LOOPBACK,
            "v4-pool.test": LOOPBACK,
            "v5-quic-udp.test": LOOPBACK,
        },
        "rules": ["MATCH,DIRECT"],
    }

    with (
        UdpQuicTap(upstream_port) as tap_v5_pool,
        UdpQuicTap(upstream_port) as tap_v5_single,
        UdpQuicTap(upstream_port) as tap_v4_pool,
    ):
        base_v5 = {
            "type": "tuic",
            "server": "tuic.test",
            "ip": LOOPBACK,
            "uuid": UUID,
            "password": PASSWORD,
            "udp-relay-mode": "native",
        }
        base_v4 = {
            "type": "tuic",
            "server": "tuic.test",
            "ip": LOOPBACK,
            "token": V4_TOKEN,
            "udp-relay-mode": "native",
        }
        client_cfg = {
            "mixed-port": proxy_port,
            "proxies": [
                base_v5 | {"name": "V5Pool", "port": tap_v5_pool.port, "reduce-rtt": True, "max-open-streams": 2},
                base_v5 | {"name": "V5Single", "port": tap_v5_single.port, "max-open-streams": 100},
                base_v5 | {"name": "V5QuicUdp", "port": upstream_port, "reduce-rtt": True, "udp-relay-mode": "quic"},
                base_v4 | {"name": "V4Pool", "port": tap_v4_pool.port, "reduce-rtt": True, "max-open-streams": 2, "fast-open": True},
            ],
            "rules": [
                f"DST-PORT,{ready},DIRECT",
                "DOMAIN,v5-pool.test,V5Pool",
                "DOMAIN,v5-single.test,V5Single",
                "DOMAIN,v4-pool.test,V4Pool",
                "MATCH,V5Pool",
            ],
        }
        with (
            running_service(client_bin, json.dumps(client_cfg), proxy_port, environment=trust),
            udp_socket(timeout=TIMEOUT) as sender,
        ):
            wait_for_stream(proxy_port, ready)
            with running_service(server_bin, json.dumps(server_cfg), srv_ready):
                # 1. V5Single with max-open-streams: 100 -> 3 concurrent TCP tunnels share 1 QUIC conn
                s_conns = []
                try:
                    for i in range(3):
                        s_conns.append(open_connect_tunnel(proxy_port, "v5-single.test", origin, f"single-{i}".encode()))
                    single_ports = tap_v5_single.connection_count()
                finally:
                    for s in s_conns:
                        s.close()

                # 2. V5Pool with max-open-streams: 2 + reduce-rtt: true -> expands to >= 2 QUIC conns
                p_conns = []
                try:
                    p_conns.append(open_connect_tunnel(proxy_port, "v5-pool.test", origin, b"v5-pool-0"))
                    time.sleep(0.1)
                    p_conns.append(open_connect_tunnel(proxy_port, "v5-pool.test", origin, b"v5-pool-1"))
                    p_conns.append(open_connect_tunnel(proxy_port, "v5-pool.test", origin, b"v5-pool-2"))
                    v5_ports = tap_v5_pool.connection_count()
                finally:
                    for s in p_conns:
                        s.close()

                # 3. V4Pool with max-open-streams: 2 + reduce-rtt: true + fast-open: true -> expands to >= 2 QUIC conns
                v4_conns = []
                try:
                    v4_conns.append(open_connect_tunnel(proxy_port, "v4-pool.test", origin, b"v4-pool-0"))
                    time.sleep(0.1)
                    v4_conns.append(open_connect_tunnel(proxy_port, "v4-pool.test", origin, b"v4-pool-1"))
                    v4_conns.append(open_connect_tunnel(proxy_port, "v4-pool.test", origin, b"v4-pool-2"))
                    v4_ports = tap_v4_pool.connection_count()
                finally:
                    for s in v4_conns:
                        s.close()

                # 4. UDP over V5Pool (reduce-rtt enabled)
                addr = socks_address(*udp_echo.getsockname())
                peer = round_trip(sender, proxy_port, udp_echo, addr, addr, b"tuic-0rtt-udp-1")
                udp_ok = round_trip(sender, proxy_port, udp_echo, addr, addr, b"tuic-0rtt-udp-2") == peer

            # 5. Restart server on the same port and verify reduce-rtt clients reconnect cleanly
            with running_service(server_bin, json.dumps(server_cfg), srv_ready):
                v5_reconnect = stream_probe(proxy_port, "v5-pool.test", origin, b"v5-after-restart")
                v4_reconnect = stream_probe(proxy_port, "v4-pool.test", origin, b"v4-after-restart")

            results[f"{label}-v5-single-conns"] = single_ports == 1
            results[f"{label}-v5-pool-expand"] = v5_ports >= 2
            results[f"{label}-v4-pool-expand"] = v4_ports >= 2
            results[f"{label}-v5-0rtt-udp"] = udp_ok
            results[f"{label}-reconnect"] = [v5_reconnect, v4_reconnect]

    return results


def exercise_tuic_pool_0rtt(binary, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as ready,
        stream_origin() as origin,
        udp_socket(timeout=TIMEOUT) as udp_echo,
    ):
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, "tuic-pool-0rtt",
            "subjectAltName=DNS:tuic.test\nextendedKeyUsage=serverAuth\n",
        )
        results.update(_run_pool_and_0rtt_direction(
            "tuic-pool-out", binary, reference, running_service, socks_address, ca, cert, key, ready, origin, udp_echo
        ))
        results.update(_run_pool_and_0rtt_direction(
            "tuic-pool-in", reference, binary, running_service, socks_address, ca, cert, key, ready, origin, udp_echo
        ))
    return results
