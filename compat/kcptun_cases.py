"""Shadowsocks KcpTun 双向互通和监听器验证。"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import select
import socket
from threading import Event, Thread
import time

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET
from mkcp_cases import disturbed_link
from jls_cases import SS, SS2022
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from udp_cases import round_trip, udp_socket

CRYPT = ("aes", "aes-128", "aes-192", "aes-128-gcm", "cast5", "blowfish", "twofish",
         "3des", "tea", "xtea", "salsa20", "xor", "none", "null", "unknown")


def listener(port, fields, opts):
    return {
        "name": "Entry", "type": "shadowsocks", "listen": LOOPBACK, "port": port,
        "udp": False, "kcp-tun": {"enable": True} | opts,
    } | fields


def outbound(port, fields, opts):
    return {
        "name": "Relay", "type": "ss", "server": LOOPBACK, "port": port,
        "plugin": "kcptun", "plugin-opts": opts, "udp": True, "udp-over-tcp": True,
    } | fields


def config_cases(binary, check_config):
    results = {}
    for name, opts in (
        ("default", {}), ("custom", {"key": "test", "mode": "custom", "interval": 17, "nc": 1}),
        ("bad-mtu", {"mtu": "bad"}), ("small-mtu", {"mtu": 80}), ("large-mtu", {"mtu": 2000}),
        ("smux-v3", {"smuxver": 3}), ("negative-window", {"sndwnd": -1}),
        ("zero-conn", {"conn": 0}), ("bad-nocomp", {"nocomp": "bad"}),
        ("bad-key", {"key": 1324}), ("bad-frame", {"framesize": 65536}),
        ("udp", {"datashard": 8, "parityshard": 4, "dscp": 46, "acknodelay": True}),
        *((name, {"crypt": name}) for name in CRYPT),
    ):
        for key, config in (
            ("out", {"proxies": [outbound(1234, SS, opts)]}),
            ("in", {"listeners": [listener(1234, SS, opts)]}),
        ):
            results[f"kcptun-{key}-config-{name}"] = check_config(binary, json.dumps(config))
    for name, opts in (("no-enable", {}), ("disabled", {"enable": False})):
        entry = listener(1234, SS, {}) | {"kcp-tun": opts}
        results[f"kcptun-in-config-{name}"] = check_config(binary, json.dumps({"listeners": [entry]}))
    return results


def tcp(proxy, origin, payload):
    try:
        return stream_probe(proxy, LOOPBACK, origin, payload, timeout=4)
    except (ConnectionError, TimeoutError):
        return False


def udp(proxy, socks_address):
    with udp_socket(timeout=3) as src, udp_socket(timeout=3) as dst:
        addr = socks_address(*dst.getsockname())
        try:
            peer = round_trip(src, proxy, dst, addr, addr)
            return round_trip(src, proxy, dst, addr, addr, b"again") == peer
        except (ConnectionError, TimeoutError):
            return False


def cases():
    yield "default", SS, {}
    for name in CRYPT:
        yield name, SS, {"key": "shared-key", "crypt": name, "mode": "fast2"}
    yield "ss2022", SS2022, {}
    yield "smux2", SS, {"smuxver": 2, "framesize": 2048}
    yield "smux3", SS, {"smuxver": 3, "mtu": 1260}
    yield "plain", SS, {"crypt": "null", "nocomp": True, "mode": "normal"}
    yield "custom", SS, {
        "datashard": 6, "parityshard": 2, "mtu": 1200, "conn": 2, "nocomp": True,
        "mode": "manual", "interval": 20, "nodelay": 1, "resend": 2, "nc": 1,
        "acknodelay": True, "sndwnd": 256, "rcvwnd": 256, "sockbuf": 1048576,
        "smuxbuf": 1048576, "streambuf": 262144, "keepalive": 3, "smuxver": 2,
    }


def interop(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        for name, fields, opts in cases():
            for direction, client_bin, server_bin in (("out", binary, reference), ("in", reference, binary)):
                port, mixed, proxy = available_ports(3, udp=True)
                entry = listener(port, fields, opts)
                server = {"mixed-port": mixed, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
                client = {
                    "mixed-port": proxy, "proxies": [outbound(port, fields, opts)],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with (
                    running_service(server_bin, json.dumps(server), mixed),
                    running_service(client_bin, json.dumps(client), proxy),
                ):
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    prefix = f"kcptun-{direction}-{name}"
                    with socket.socket() as sock:
                        sock.settimeout(0.4)
                        results[prefix + "-listens-tcp"] = sock.connect_ex((LOOPBACK, port)) == 0
                    results[prefix + "-tcp"] = tcp(proxy, origin, STREAM_PAYLOAD)
                    results[prefix + "-reuse"] = tcp(proxy, origin, b"reuse" * 511)
                    results[prefix + "-uot"] = udp(proxy, socks_address)
    return results


def fault_cases(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        for name, settings, client_options in (
            ("loss", {"nocomp": True, "crypt": "aes-128-gcm", "mode": "fast3", "mtu": 1250}, {}),
            ("parallel", {"smuxver": 2, "mode": "fast3"}, {"udp-over-tcp-version": 2}),
            ("dialer", {"mode": "fast"}, {"dialer-proxy": "DIRECT"}),
            ("wrong-key", {"key": "one"}, {"plugin-opts": {"key": "two"}}),
        ):
            for direction, client_bin, server_bin in (("out", binary, reference), ("in", reference, binary)):
                prefix = f"kcptun-{direction}-{name}"
                port, mixed, proxy = available_ports(3, udp=True)
                entry = listener(port, SS, settings)
                server = {"mixed-port": mixed, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
                with disturbed_link(port) as (forwarded, capture):
                    remote = forwarded if name == "loss" else port
                    client = {
                        "mixed-port": proxy, "proxies": [outbound(remote, SS, settings) | client_options],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    with (
                        running_service(server_bin, json.dumps(server), mixed),
                        running_service(client_bin, json.dumps(client), proxy),
                    ):
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        if name == "parallel":
                            with ThreadPoolExecutor(max_workers=4) as workers:
                                probes = [workers.submit(tcp, proxy, origin, bytes([i]) * 120000) for i in range(4)]
                                results[prefix + "-tcp"] = [p.result() for p in probes]
                        else:
                            results[prefix + "-tcp"] = tcp(proxy, origin, STREAM_PAYLOAD)
                        if name == "loss":
                            results[prefix + "-mtu"] = capture["sizes"]
                            results[prefix + "-disturbed"] = min(capture["counts"]) >= 3
                        if name != "wrong-key":
                            results[prefix + "-uot"] = udp(proxy, socks_address)
    return results


def pool_cases(binary, reference, running_service):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        for label, settings in (
            ("single", {}), ("two", {"conn": 2}), ("expire", {"autoexpire": 1, "scavengettl": 1}),
            ("dscp", {"dscp": 46}),
        ):
            upstream, mixed, proxy = available_ports(3, udp=True)
            capture = label == "dscp"
            stop = Event()
            peers = {}
            with ExitStack() as stack:
                gateway = stack.enter_context(udp_socket())
                if capture:
                    gateway.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
                tos = [set(), set()]

                def forward():
                    owners = {}
                    while not stop.is_set():
                        for sock in select.select([gateway, *owners], [], [], 0.05)[0]:
                            if capture:
                                buf, anc, _, source = sock.recvmsg(65535, 256)
                                tos[int(sock != gateway)].update(
                                    data[0] for level, kind, data in anc
                                    if level == socket.IPPROTO_IP and kind == socket.IP_TOS
                                )
                            else:
                                buf, source = sock.recvfrom(65535)
                            if sock == gateway:
                                if source not in peers:
                                    outgoing = stack.enter_context(udp_socket())
                                    if capture:
                                        outgoing.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
                                    peers[source] = outgoing
                                    owners[outgoing] = source
                                peers[source].sendto(buf, (LOOPBACK, upstream))
                            else:
                                gateway.sendto(buf, owners[sock])

                worker = Thread(target=forward, daemon=True)
                worker.start()
                server = {
                    "mixed-port": mixed, "listeners": [listener(upstream, SS, settings if capture else {})], "rules": ["MATCH,DIRECT"],
                }
                node = outbound(gateway.getsockname()[1], SS, settings)
                client = {
                    "mixed-port": proxy, "proxies": [node],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                try:
                    with (
                        running_service(binary if capture else reference, json.dumps(server), mixed),
                        running_service(binary, json.dumps(client), proxy),
                    ):
                        wait_for_stream(mixed, ready)
                        wait_for_stream(proxy, ready)
                        observed = []
                        for i in range(3):
                            if i == 2 and label == "expire":
                                time.sleep(1.2)
                            echoed = tcp(proxy, origin, b"same destination")
                            observed.append([echoed, len(peers)])
                        if capture:
                            assert all(ok for ok, _ in observed)
                            results["kcptun-pool-dscp"] = [sorted(values) for values in tos]
                        else:
                            results[f"kcptun-pool-{label}"] = observed
                finally:
                    stop.set()
                    worker.join()
    return results


def edge_cases(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        for name, settings, payload in (
            ("native", {}, None), ("forced-uot", {}, None),
            ("burst", {"ratelimit": 1, "dscp": 46}, b"initial" * 1024),
            ("large", {"smuxver": 2, "streambuf": 32768, "smuxbuf": 65536,
                       "mode": "fast3", "nocomp": True}, STREAM_PAYLOAD * 15),
            ("bad-frame", {"framesize": 65536}, b"test"),
            ("bad-window", {"streambuf": 65536, "smuxbuf": 32768}, b"test"),
        ):
            for direction, client_bin, server_bin in (("out", binary, reference), ("in", reference, binary)):
                port, mixed, proxy = available_ports(3, udp=True)
                entry = listener(port, SS, settings)
                node = outbound(port, SS, settings)
                if name == "forced-uot":
                    node["udp-over-tcp"] = False
                if name.startswith("bad-"):
                    if direction == "in":
                        node["plugin-opts"] = {}
                    else:
                        entry["kcp-tun"] = {"enable": True}
                if name == "native":
                    if direction == "in":
                        continue
                    del entry["kcp-tun"]
                    entry["udp"] = True
                    node["udp-over-tcp"] = False
                server = {"mixed-port": mixed, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
                client = {
                    "mixed-port": proxy, "proxies": [node],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with (
                    running_service(server_bin, json.dumps(server), mixed),
                    running_service(client_bin, json.dumps(client), proxy),
                ):
                    wait_for_stream(mixed, ready)
                    wait_for_stream(proxy, ready)
                    key = f"kcptun-{direction}-{name}"
                    results[key] = udp(proxy, socks_address) if payload is None else tcp(proxy, origin, payload)
    return results


def via_socks(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as ready, stream_origin() as origin:
        port, mixed, proxy, first, controller = available_ports(5, udp=True)
        entry = listener(port, SS, {})
        node = outbound(port, SS, {}) | {"dialer-proxy": "First"}
        server = {"mixed-port": mixed, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
        relay = {
            "mixed-port": first, "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET, "rules": ["MATCH,DIRECT"],
        }
        client = {
            "mixed-port": proxy, "proxies": [
                {"name": "First", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True},
                node,
            ],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
        }
        with (
            running_service(reference, json.dumps(server), mixed),
            running_service(reference, json.dumps(relay), first),
            running_service(binary, json.dumps(client), proxy),
        ):
            wait_for_controller(controller)
            for p in (mixed, first, proxy):
                wait_for_stream(p, ready)
            results["kcptun-socks-tcp"] = tcp(proxy, origin, STREAM_PAYLOAD)
            results["kcptun-socks-uot"] = udp(proxy, socks_address)

            def relayed(state):
                return any(
                    conn["metadata"]["network"] == "udp"
                    and conn["metadata"]["destinationPort"] == str(port)
                    for conn in state["connections"] or []
                )

            wait_snapshot(controller, relayed)
            results["kcptun-socks-relayed"] = True
    return results


def exercise_kcptun(binary, reference, running_service, check_config, socks_address):
    pair = (binary, reference, running_service, socks_address)
    return (
        config_cases(binary, check_config) | interop(*pair) | fault_cases(*pair)
        | pool_cases(binary, reference, running_service) | edge_cases(*pair) | via_socks(*pair)
    )
