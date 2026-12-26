"""Observe WireGuard/AmneziaWG outer-bind outage recovery, multi-hop switching, and peer roaming."""

from contextlib import contextmanager
import json
import math
import queue
import select
import socket
import threading
import time

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from connection_cases import snapshot
from controller_cases import SECRET, TIMEOUT, request as controller_request
from reload_cases import wait_for_controller
from wireguard_cases import (
    FIXTURE_PRIVATE, IPV4, IPV6, LOOPBACK, PUBLIC, SECOND_PRIVATE, SECOND_PUBLIC,
    available_ports, b64, probe_udp, udp_socket, wait_for_wireguard, wireguard_echo,
)
from wireguard_refresh_cases import open_echo


def make_node(endpoints, options=None, dialer='Relay', multiple=False):
    node = dict(LEGACY_NODE)
    if dialer:
        node['dialer-proxy'] = dialer
    if multiple:
        for key in ('server', 'port', 'public-key'):
            del node[key]
        node['peers'] = [
            {'server': host, 'port': port, 'public-key': b64(key), 'allowed-ips': [prefix]}
            for (host, port), key, prefix in zip(
                endpoints, (PUBLIC, SECOND_PUBLIC), (IPV4 + '/32', IPV6 + '/128')
            )
        ]
    else:
        node['server'] = endpoints[0][0]
        node['port'] = endpoints[0][1]
    if options is not None:
        node['amnezia-wg-option'] = options
    return node


class ControlledSocks:
    """Minimal SOCKS5 server supporting TCP CONNECT and UDP ASSOCIATE with outage control."""

    def __init__(self, relay_sock, reject_until=0.0):
        self.relay_sock = relay_sock
        self.reject_until = reject_until
        self.reject_count = 0
        self.assoc_count = 0
        self.connect_count = 0
        self.controls = queue.Queue()
        self.active_controls = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((LOOPBACK, 0))
        self.server.listen(32)
        self.server.settimeout(0.05)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _recv_exact(self, conn, size):
        buf = bytearray()
        while len(buf) < size:
            chunk = conn.recv(size - len(buf))
            if not chunk:
                raise EOFError()
            buf.extend(chunk)
        return bytes(buf)

    def _handle(self, conn):
        conn.settimeout(2)
        try:
            with self.lock:
                if time.monotonic() < self.reject_until:
                    self.reject_count += 1
                    conn.close()
                    return
            header = self._recv_exact(conn, 2)
            if header[0] != 5:
                return
            self._recv_exact(conn, header[1])
            conn.sendall(b'\x05\x00')
            request = self._recv_exact(conn, 4)
            cmd, atyp = request[1], request[3]
            if atyp == 1:
                host = socket.inet_ntoa(self._recv_exact(conn, 4))
            elif atyp == 3:
                length = self._recv_exact(conn, 1)[0]
                host = self._recv_exact(conn, length).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(conn, 16))
            else:
                return
            port = int.from_bytes(self._recv_exact(conn, 2), 'big')
            if cmd == 1:
                with self.lock:
                    self.connect_count += 1
                upstream = socket.create_connection((host, port), timeout=2)
                bind_addr = upstream.getsockname()
                conn.sendall(b'\x05\x00\x00\x01' + socket.inet_aton(LOOPBACK) + bind_addr[1].to_bytes(2, 'big'))
                self._pipe(conn, upstream)
            elif cmd == 3:
                with self.lock:
                    if time.monotonic() < self.reject_until:
                        self.reject_count += 1
                        conn.sendall(b'\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00')
                        return
                    self.assoc_count += 1
                    relay_port = self.relay_sock.getsockname()[1]
                    self.active_controls.append(conn)
                conn.sendall(b'\x05\x00\x00\x01' + socket.inet_aton(LOOPBACK) + relay_port.to_bytes(2, 'big'))
                self.controls.put(conn)
                conn.settimeout(None)
                while conn.recv(1):
                    pass
            else:
                conn.sendall(b'\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00')
        except (OSError, EOFError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _pipe(self, left, right):
        left.settimeout(None)
        right.settimeout(None)

        def copy(src, dst):
            try:
                while data := src.recv(16384):
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        worker = threading.Thread(target=copy, args=(left, right), daemon=True)
        worker.start()
        copy(right, left)
        worker.join(1)
        right.close()

    def close_all_controls(self):
        with self.lock:
            conns = list(self.active_controls)
            self.active_controls.clear()
        for conn in conns:
            for op in (lambda c=conn: c.shutdown(socket.SHUT_RDWR), conn.close):
                try:
                    op()
                except OSError:
                    pass

    def close(self):
        self.stop.set()
        self.close_all_controls()
        try:
            self.server.close()
        except OSError:
            pass
        self.thread.join(2)


@contextmanager
def socks_udp_bridge(relay_sockets, targets, socks_address):
    endpoints = [(LOOPBACK, port) for port in targets]
    headers = [bytes(3) + socks_address(*addr) for addr in endpoints]
    upstreams = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in targets]
    for sock, port in zip(upstreams, targets):
        sock.connect((LOOPBACK, port))
    state = {'active': set(relay_sockets), 'clients': [None] * len(targets), 'seen': {s: 0 for s in relay_sockets}}
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            for sock in select.select(list(relay_sockets) + upstreams, [], [], 0.05)[0]:
                try:
                    packet, source = sock.recvfrom(65535)
                except OSError:
                    continue
                if sock in upstreams:
                    index = upstreams.index(sock)
                    client = state['clients'][index]
                    if client is not None and client[1] in state['active']:
                        client[1].sendto(headers[index] + packet, client[0])
                elif sock in state['active']:
                    state['seen'][sock] = state['seen'].get(sock, 0) + 1
                    for index, header in enumerate(headers):
                        if packet.startswith(header):
                            state['clients'][index] = (source, sock)
                            upstreams[index].send(packet[len(header):])
                            break

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield endpoints, state
    finally:
        stop.set()
        thread.join(2)
        for sock in upstreams:
            sock.close()


def initial_fail_probe(binary, fixture, running_service, socks_address, multiple):
    with (
        wireguard_echo(fixture, private=FIXTURE_PRIVATE) as (first, echo4),
        wireguard_echo(fixture, private=SECOND_PRIVATE) as (second, echo6),
        udp_socket() as relay_sock,
        socks_udp_bridge([relay_sock], [first, second], socks_address) as (endpoints, _),
        udp_socket(timeout=2) as check,
    ):
        socks = ControlledSocks(relay_sock, reject_until=math.inf)
        try:
            proxy, = available_ports(1, udp=True)
            node = make_node(endpoints, multiple=multiple)
            dialer = {'name': 'Relay', 'type': 'socks5', 'server': LOOPBACK, 'port': socks.port, 'udp': True}
            cfg = {'mixed-port': proxy, 'proxies': [node, dialer], 'rules': ['MATCH,Amnezia']}
            with running_service(binary, json.dumps(cfg), proxy):
                destination = socks_address(IPV6, echo6) if multiple else socks_address(IPV4, echo4)
                # 固定版开始监听时可能还没进入运行状态，此时到达的数据报会被丢弃。
                with udp_socket(timeout=.2) as opener:
                    for _ in range(25):
                        if probe_udp(opener, proxy, destination, b'first-dial') == 'ok' or socks.reject_count:
                            break
                # 整个探测期间都拒绝关联。先前在 2 秒接收超时前 0.5 秒
                # 就放行了重拨，排队的数据报有时会在故障恢复后回来。
                early = probe_udp(check, proxy, destination, b'during-fail')
                with socks.lock:
                    socks.reject_until = 0.0
                recovered_tcp = False
                deadline = time.monotonic() + 6.0
                while time.monotonic() < deadline:
                    try:
                        with open_echo(proxy, echo4) as existing:
                            recovered_tcp = existing(b'after-initial-fail')
                            break
                    except Exception:
                        time.sleep(0.2)
                recovered_udp = None
                with udp_socket(timeout=2) as fresh:
                    for _ in range(3):
                        recovered_udp = probe_udp(fresh, proxy, destination, b'udp-after-fail')
                        if recovered_udp == 'ok':
                            break
                return {
                    'early': early,
                    'rejected': socks.reject_count > 0,
                    'recovered_tcp': recovered_tcp,
                    'recovered_udp': recovered_udp,
                    'assoc': socks.assoc_count > 0,
                }
        finally:
            socks.close()


def long_outage_probe(binary, fixture, running_service, socks_address, multiple):
    with (
        wireguard_echo(fixture, private=FIXTURE_PRIVATE) as (first, echo4),
        wireguard_echo(fixture, private=SECOND_PRIVATE) as (second, echo6),
        udp_socket() as relay1,
        udp_socket() as relay2,
        socks_udp_bridge([relay1, relay2], [first, second], socks_address) as (endpoints, state),
        udp_socket(timeout=2) as check,
    ):
        socks = ControlledSocks(relay1)
        try:
            proxy, = available_ports(1, udp=True)
            node = make_node(endpoints, multiple=multiple)
            dialer = {'name': 'Relay', 'type': 'socks5', 'server': LOOPBACK, 'port': socks.port, 'udp': True}
            cfg = {'mixed-port': proxy, 'proxies': [node, dialer], 'rules': ['MATCH,Amnezia']}
            with running_service(binary, json.dumps(cfg), proxy):
                wait_for_wireguard(proxy, echo4)
                destination = socks_address(IPV6, echo6) if multiple else socks_address(IPV4, echo4)
                assert probe_udp(check, proxy, destination, b'before-outage') == 'ok'
                with open_echo(proxy, echo4) as existing:
                    assert existing(b'tcp-before')
                    socks.reject_until = time.monotonic() + 11.2
                    state['active'].discard(relay1)
                    socks.relay_sock = relay2
                    socks.close_all_controls()
                    while not socks.controls.empty():
                        socks.controls.get_nowait()
                    time.sleep(11.5)
                    redialed = False
                    try:
                        socks.controls.get(timeout=4.0)
                        redialed = True
                    except queue.Empty:
                        pass
                    udp_after = probe_udp(check, proxy, destination, b'udp-after-11s')
                    tcp_after = existing(b'tcp-after-11s')
                    return {
                        'rejected_during_outage': socks.reject_count > 0,
                        'redialed_before_traffic': redialed,
                        'udp_after': udp_after,
                        'tcp_after': tcp_after,
                        'used_relay2': state['seen'][relay2] > 0,
                    }
        finally:
            socks.close()


def select_switch_probe(binary, fixture, running_service, socks_address, multiple, trigger):
    with (
        wireguard_echo(fixture, private=FIXTURE_PRIVATE) as (first, echo4),
        wireguard_echo(fixture, private=SECOND_PRIVATE) as (second, echo6),
        udp_socket() as relay_a,
        udp_socket() as relay_b,
        socks_udp_bridge([relay_a, relay_b], [first, second], socks_address) as (endpoints, state),
        udp_socket(timeout=2) as check,
    ):
        socks_a = ControlledSocks(relay_a)
        socks_b = ControlledSocks(relay_b)
        try:
            proxy, controller = available_ports(2, udp=True)
            node = make_node(endpoints, dialer='Gate', multiple=multiple)
            proxies = [
                node,
                {'name': 'RelayA', 'type': 'socks5', 'server': LOOPBACK, 'port': socks_a.port, 'udp': True},
                {'name': 'RelayB', 'type': 'socks5', 'server': LOOPBACK, 'port': socks_b.port, 'udp': True},
            ]
            groups = [{'name': 'Gate', 'type': 'select', 'proxies': ['RelayA', 'RelayB']}]
            cfg = {
                'mixed-port': proxy,
                'external-controller': f'{LOOPBACK}:{controller}',
                'secret': SECRET,
                'proxies': proxies,
                'proxy-groups': groups,
                'rules': ['MATCH,Amnezia'],
            }
            with running_service(binary, json.dumps(cfg), proxy):
                wait_for_controller(controller)
                wait_for_wireguard(proxy, echo4)
                destination = socks_address(IPV6, echo6) if multiple else socks_address(IPV4, echo4)
                assert probe_udp(check, proxy, destination, b'via-a') == 'ok'
                with open_echo(proxy, echo4) as existing:
                    assert existing(b'tcp-via-a')
                    resp = controller_request(controller, '/proxies/Gate', 'PUT', value={'name': 'RelayB'})
                    assert resp['status'] == 204
                    if trigger == 'close-control':
                        state['active'].discard(relay_a)
                        socks_a.close_all_controls()
                    else:
                        rows = snapshot(controller)['connections'] or []
                        for row in rows:
                            if 'RelayA' in row.get('chains', []):
                                deleted = controller_request(controller, f"/connections/{row['id']}", 'DELETE')
                                assert deleted['status'] == 204
                        state['active'].discard(relay_a)
                    switched = False
                    try:
                        socks_b.controls.get(timeout=4.0)
                        switched = True
                    except queue.Empty:
                        pass
                    udp_after = probe_udp(check, proxy, destination, b'via-b')
                    tcp_after = existing(b'tcp-via-b')
                    return {
                        'switched_before_traffic': switched,
                        'udp_after': udp_after,
                        'tcp_after': tcp_after,
                        'b_assoc': socks_b.assoc_count,
                        'b_packets': state['seen'][relay_b] > 0,
                    }
        finally:
            socks_a.close()
            socks_b.close()


def chained_socks_probe(binary, fixture, running_service, socks_address, multiple):
    with (
        wireguard_echo(fixture, private=FIXTURE_PRIVATE) as (first, echo4),
        wireguard_echo(fixture, private=SECOND_PRIVATE) as (second, echo6),
        udp_socket() as inner_udp,
        udp_socket() as outer_udp,
        udp_socket(timeout=2) as check,
    ):
        endpoints = [(LOOPBACK, first), (LOOPBACK, second)]
        inner_headers = [bytes(3) + socks_address(*addr) for addr in endpoints]
        outer_header = bytes(3) + socks_address(LOOPBACK, inner_udp.getsockname()[1])
        upstreams = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in (first, second)]
        for sock, port in zip(upstreams, (first, second)):
            sock.connect((LOOPBACK, port))
        stop = threading.Event()
        outer_client = [None]
        inner_clients = [None, None]
        counts = {'outer_udp': 0, 'inner_udp': 0}

        def bridge():
            while not stop.is_set():
                for sock in select.select([outer_udp, inner_udp] + upstreams, [], [], 0.05)[0]:
                    try:
                        packet, source = sock.recvfrom(65535)
                    except OSError:
                        continue
                    if sock is outer_udp:
                        counts['outer_udp'] += 1
                        if packet.startswith(outer_header):
                            outer_client[0] = source
                            outer_udp.sendto(packet[len(outer_header):], inner_udp.getsockname())
                    elif sock is inner_udp:
                        counts['inner_udp'] += 1
                        for index, header in enumerate(inner_headers):
                            if packet.startswith(header):
                                inner_clients[index] = source
                                upstreams[index].send(packet[len(header):])
                                break
                    else:
                        index = upstreams.index(sock)
                        client = inner_clients[index]
                        if client is not None:
                            reply = inner_headers[index] + packet
                            if client == outer_udp.getsockname() and outer_client[0] is not None:
                                outer_udp.sendto(outer_header + reply, outer_client[0])
                            else:
                                inner_udp.sendto(reply, client)

        thread = threading.Thread(target=bridge, daemon=True)
        thread.start()
        outer_socks = ControlledSocks(outer_udp)
        inner_socks = ControlledSocks(inner_udp)
        try:
            proxy, = available_ports(1, udp=True)
            node = make_node(endpoints, dialer='RelayInner', multiple=multiple)
            proxies = [
                node,
                {'name': 'RelayInner', 'type': 'socks5', 'server': LOOPBACK, 'port': inner_socks.port,
                 'udp': True, 'dialer-proxy': 'RelayOuter'},
                {'name': 'RelayOuter', 'type': 'socks5', 'server': LOOPBACK, 'port': outer_socks.port, 'udp': True},
            ]
            cfg = {'mixed-port': proxy, 'proxies': proxies, 'rules': ['MATCH,Amnezia']}
            with running_service(binary, json.dumps(cfg), proxy):
                wait_for_wireguard(proxy, echo4)
                with open_echo(proxy, echo4) as existing:
                    tcp_ok = existing(b'chained-tcp')
                destination = socks_address(IPV6, echo6) if multiple else socks_address(IPV4, echo4)
                udp_ok = probe_udp(check, proxy, destination, b'chained-udp')
                return {
                    'tcp': tcp_ok,
                    'udp': udp_ok,
                    'outer_connect': outer_socks.connect_count,
                    'outer_assoc': outer_socks.assoc_count,
                    'inner_assoc': inner_socks.assoc_count,
                    'outer_udp_pkts': counts['outer_udp'] > 0,
                    'inner_udp_pkts': counts['inner_udp'] > 0,
                }
        finally:
            stop.set()
            thread.join(2)
            outer_socks.close()
            inner_socks.close()
            for sock in upstreams:
                sock.close()


def roam_multi_probe(binary, fixture, running_service, socks_address, options, use_socks):
    """Verify multi-peer roaming across NAT port change and immunity to spoofed packets."""
    def echo(private):
        if options is None:
            return wireguard_echo(fixture, private=private)
        return amnezia_echo(fixture, options, private=private)

    with (
        echo(FIXTURE_PRIVATE) as (first, echo4),
        echo(SECOND_PRIVATE) as (second, echo6),
        udp_socket() as ep1,
        udp_socket() as ep2,
        udp_socket() as ep2_roamed,
        udp_socket() as ep2_spoof,
        udp_socket() as relay_sock,
        udp_socket(timeout=2) as check,
    ):
        up1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up1.connect((LOOPBACK, first))
        up2.connect((LOOPBACK, second))
        init_eps = [ep1.getsockname()[:2], ep2.getsockname()[:2]]
        roam_ep = ep2_roamed.getsockname()[:2]
        spoof_ep = ep2_spoof.getsockname()[:2]
        socks_srv = ControlledSocks(relay_sock) if use_socks else None
        phase = [0]
        clients = [None, None]
        seen = {'old': 0, 'roam': 0, 'spoof': 0}
        stop = threading.Event()

        def hdr(addr):
            return bytes(3) + socks_address(*addr)

        h1, h2, h_roam, h_spoof = hdr(init_eps[0]), hdr(init_eps[1]), hdr(roam_ep), hdr(spoof_ep)

        def send_spoof():
            client = clients[1]
            if client is None:
                return
            junk = b'\x04\x00\x00\x00' + b'\xaa' * 60
            if use_socks:
                relay_sock.sendto(h_spoof + junk, client)
            else:
                ep2_spoof.sendto(junk, client)

        def loop():
            listeners = [relay_sock] if use_socks else [ep1, ep2, ep2_roamed, ep2_spoof]
            while not stop.is_set():
                for sock in select.select(listeners + [up1, up2], [], [], 0.05)[0]:
                    try:
                        packet, source = sock.recvfrom(65535)
                    except OSError:
                        continue
                    if sock in (up1, up2):
                        index = 0 if sock is up1 else 1
                        client = clients[index]
                        if client is None:
                            continue
                        if use_socks:
                            header = h1 if index == 0 else (h_roam if phase[0] >= 1 else h2)
                            relay_sock.sendto(header + packet, client)
                        else:
                            out_sock = ep1 if index == 0 else (ep2_roamed if phase[0] >= 1 else ep2)
                            out_sock.sendto(packet, client)
                    elif use_socks:
                        if packet.startswith(h1):
                            clients[0] = source
                            up1.send(packet[len(h1):])
                        elif packet.startswith(h2):
                            seen['old'] += 1
                            if phase[0] < 2:
                                clients[1] = source
                                up2.send(packet[len(h2):])
                        elif packet.startswith(h_roam):
                            seen['roam'] += 1
                            clients[1] = source
                            up2.send(packet[len(h_roam):])
                        elif packet.startswith(h_spoof):
                            seen['spoof'] += 1
                    elif sock is ep1:
                        clients[0] = source
                        up1.send(packet)
                    elif sock is ep2:
                        seen['old'] += 1
                        if phase[0] < 2:
                            clients[1] = source
                            up2.send(packet)
                    elif sock is ep2_roamed:
                        seen['roam'] += 1
                        clients[1] = source
                        up2.send(packet)
                    elif sock is ep2_spoof:
                        seen['spoof'] += 1

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        try:
            proxy, = available_ports(1, udp=True)
            node = make_node(init_eps, options=options, dialer=('Relay' if use_socks else ''), multiple=True)
            proxies = [node]
            if use_socks:
                proxies.append({'name': 'Relay', 'type': 'socks5', 'server': LOOPBACK, 'port': socks_srv.port, 'udp': True})
            cfg = {'mixed-port': proxy, 'proxies': proxies, 'rules': ['MATCH,Amnezia']}
            with running_service(binary, json.dumps(cfg), proxy):
                wait_for_wireguard(proxy, echo4)
                destination = socks_address(IPV6, echo6)
                assert probe_udp(check, proxy, destination, b'pre-roam') == 'ok'
                with open_echo(proxy, echo4) as existing:
                    assert existing(b'tcp-pre')
                    send_spoof()
                    time.sleep(0.1)
                    after_spoof = probe_udp(check, proxy, destination, b'after-spoof')
                    phase[0] = 1
                    trigger = probe_udp(check, proxy, destination, b'trigger-roam')
                    phase[0] = 2
                    roamed_only = probe_udp(check, proxy, destination, b'roamed-only')
                    send_spoof()
                    time.sleep(0.1)
                    after_roam_spoof = probe_udp(check, proxy, destination, b'after-roam-spoof')
                    tcp_ok = existing(b'tcp-post')
                    return {
                        'after_spoof': after_spoof,
                        'trigger': trigger,
                        'roamed_only': roamed_only,
                        'after_roam_spoof': after_roam_spoof,
                        'tcp_ok': tcp_ok,
                        'used_roamed': seen['roam'] > 0,
                        'sent_to_spoof': seen['spoof'] > 0,
                    }
        finally:
            stop.set()
            thread.join(2)
            if socks_srv:
                socks_srv.close()
            up1.close()
            up2.close()


def roam_single_probe(binary, fixture, running_service, socks_address, use_socks):
    """Compare single-peer direct vs SOCKS5 behavior when peer replies arrive from a new port."""
    with (
        wireguard_echo(fixture, private=FIXTURE_PRIVATE) as (first, echo4),
        udp_socket() as ep1,
        udp_socket() as ep1_roamed,
        udp_socket() as relay_sock,
        udp_socket(timeout=2) as check,
    ):
        up1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up1.connect((LOOPBACK, first))
        init_ep = ep1.getsockname()[:2]
        roam_ep = ep1_roamed.getsockname()[:2]
        socks_srv = ControlledSocks(relay_sock) if use_socks else None
        roamed = threading.Event()
        client_addr = [None]
        seen_roam = [0]
        stop = threading.Event()
        h_init = bytes(3) + socks_address(*init_ep)
        h_roam = bytes(3) + socks_address(*roam_ep)

        def loop():
            listeners = [relay_sock] if use_socks else [ep1, ep1_roamed]
            while not stop.is_set():
                for sock in select.select(listeners + [up1], [], [], 0.05)[0]:
                    try:
                        packet, source = sock.recvfrom(65535)
                    except OSError:
                        continue
                    if sock is up1:
                        if client_addr[0] is None:
                            continue
                        if use_socks:
                            relay_sock.sendto((h_roam if roamed.is_set() else h_init) + packet, client_addr[0])
                        else:
                            (ep1_roamed if roamed.is_set() else ep1).sendto(packet, client_addr[0])
                    elif use_socks:
                        if packet.startswith(h_init):
                            client_addr[0] = source
                            up1.send(packet[len(h_init):])
                        elif packet.startswith(h_roam):
                            seen_roam[0] += 1
                            client_addr[0] = source
                            up1.send(packet[len(h_roam):])
                    elif sock is ep1:
                        client_addr[0] = source
                        up1.send(packet)
                    else:
                        seen_roam[0] += 1
                        client_addr[0] = source
                        up1.send(packet)

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        try:
            proxy, = available_ports(1, udp=True)
            node = make_node([init_ep], dialer=('Relay' if use_socks else ''), multiple=False)
            proxies = [node]
            if use_socks:
                proxies.append({'name': 'Relay', 'type': 'socks5', 'server': LOOPBACK, 'port': socks_srv.port, 'udp': True})
            cfg = {'mixed-port': proxy, 'proxies': proxies, 'rules': ['MATCH,Amnezia']}
            with running_service(binary, json.dumps(cfg), proxy):
                wait_for_wireguard(proxy, echo4)
                destination = socks_address(IPV4, echo4)
                assert probe_udp(check, proxy, destination, b'pre-roam') == 'ok'
                with open_echo(proxy, echo4) as existing:
                    assert existing(b'tcp-pre')
                    roamed.set()
                    first_after = probe_udp(check, proxy, destination, b'trigger-roam')
                    second_after = probe_udp(check, proxy, destination, b'post-roam')
                    tcp_after = existing(b'tcp-post')
                    return {
                        'first_after': first_after,
                        'second_after': second_after,
                        'tcp_after': tcp_after,
                        'sent_to_roamed': seen_roam[0] > 0,
                    }
        finally:
            stop.set()
            thread.join(2)
            if socks_srv:
                socks_srv.close()
            up1.close()


def exercise_wireguard_resilience(binary, fixture, running_service, socks_address):
    results = {}
    for multiple in (False, True):
        tag = 'multi' if multiple else 'single'
        results[f'wireguard-resilience-initial-fail-{tag}'] = initial_fail_probe(
            binary, fixture, running_service, socks_address, multiple
        )
        results[f'wireguard-resilience-long-outage-{tag}'] = long_outage_probe(
            binary, fixture, running_service, socks_address, multiple
        )
        results[f'wireguard-resilience-select-close-{tag}'] = select_switch_probe(
            binary, fixture, running_service, socks_address, multiple, 'close-control'
        )
        results[f'wireguard-resilience-select-delete-{tag}'] = select_switch_probe(
            binary, fixture, running_service, socks_address, multiple, 'delete-conn'
        )
        results[f'wireguard-resilience-chained-socks-{tag}'] = chained_socks_probe(
            binary, fixture, running_service, socks_address, multiple
        )
    for name, options in [('plain', None), ('legacy', {'s1': 13, 'h1': 31000000}), ('v3', BASE)]:
        for use_socks in (False, True):
            tag = 'socks' if use_socks else 'direct'
            results[f'wireguard-roam-{name}-{tag}-multi'] = roam_multi_probe(
                binary, fixture, running_service, socks_address, options, use_socks
            )
    for use_socks in (False, True):
        tag = 'socks' if use_socks else 'direct'
        results[f'wireguard-roam-plain-{tag}-single'] = roam_single_probe(
            binary, fixture, running_service, socks_address, use_socks
        )
    return results
