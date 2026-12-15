import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import select
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from dialer_proxy_cases import wait_snapshot
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket, wait_for_udp


IPV4 = "10.88.0.1"
IPV6 = "fd88::1"
PRIVATE = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
PUBLIC = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
PRESHARED = bytes(range(1, 33))
FIXTURE_PRIVATE = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
SECOND_PRIVATE = bytes(range(32, 64))
SECOND_PUBLIC = bytes.fromhex("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254")
RESERVED = bytes((1, 2, 17))
DNS_PORT = 15353
DOT_PORT = 15443
DOH_PORT = 18443
DOQ_PORT = 17443
DOH3_PORT = 19443


def b64(data):
    return base64.b64encode(data).decode("ascii")


@contextmanager
def wireguard_echo(
    fixture, preshared=b"", *, private=FIXTURE_PRIVATE, reserved=bytes(3), dns_tls=(), udp_trace=None, dns_log=None,
):
    echo, = available_ports(1)
    while echo in (DNS_PORT, DOT_PORT, DOH_PORT, DOQ_PORT, DOH3_PORT):
        echo, = available_ports(1)
    command = [fixture, str(echo), private.hex(), preshared.hex(), reserved.hex(), *dns_tls]
    with wireguard_process(command, udp_trace=udp_trace, dns_log=dns_log) as port:
        yield port, echo


@contextmanager
def wireguard_process(command, *, udp_trace=None, dns_log=None):
    environment = {}
    if udp_trace is not None:
        environment["OXIDEPATH_FIXTURE_UDP_TRACE"] = "1"
    if dns_log is not None:
        environment["OXIDEPATH_FIXTURE_DNS_LOG"] = str(dns_log)
    with TemporaryDirectory() as temp:
        log = Path(temp) / "wireguard.log"
        with log.open("w") as output:
            process = subprocess.Popen(
                command,
                env={**os.environ, **environment} if environment else None,
                stdout=output, stderr=output, stdin=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + TIMEOUT
                while True:
                    lines = log.read_text().splitlines(keepends=True)
                    endpoint = next((line for line in lines if line.startswith("ready ") and line.endswith("\n")), None)
                    if endpoint is not None:
                        break
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("WireGuard loopback listener did not start")
                    time.sleep(0.02)
                yield int(endpoint.split()[1])
            except Exception as error:
                error.add_note(log.read_text())
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=TIMEOUT)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                if udp_trace is not None:
                    udp_trace.extend(line for line in log.read_text().splitlines() if line.startswith("udp-"))


@contextmanager
def capture_datagrams(endpoint, host=LOOPBACK):
    family = socket.AF_INET6 if host == '::1' else socket.AF_INET
    with (
        socket.socket(family, socket.SOCK_DGRAM) as inbound,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outbound,
    ):
        inbound.bind((host, 0))
        outbound.connect((LOOPBACK, endpoint))
        trace = []
        stopped = Event()

        def relay_packets():
            peer = None
            while not stopped.is_set():
                sockets, _, _ = select.select([inbound, outbound], [], [], 0.05)
                for sock in sockets:
                    if sock is inbound:
                        packet, peer = inbound.recvfrom(65535)
                        trace.append(('out', packet))
                        outbound.send(packet)
                    elif peer is not None:
                        packet = outbound.recv(65535)
                        trace.append(('in', packet))
                        inbound.sendto(packet, peer)

        worker = Thread(target=relay_packets, daemon=True)
        worker.start()
        try:
            yield inbound.getsockname()[1], trace
        finally:
            stopped.set()
            worker.join()


def wait_for_wireguard(proxy, port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if stream_probe(proxy, IPV4, port, b"wireguard-ready", timeout=0.5):
                return
        except (ConnectionError, TimeoutError):
            pass
    raise RuntimeError("WireGuard tunnel did not become ready")


def udp_sources(trace):
    sources = []
    for line in trace:
        if line.startswith("udp-read "):
            host, port = line.split()[1].rsplit(":", 1)
            sources.append((host.strip("[]"), int(port)))
    return sources


def shared_udp_port(sources):
    hosts = {host for host, _ in sources}
    return hosts == {"10.88.0.2", "fd88::2"} and len({port for _, port in sources}) == 1


def probe_udp(sender, proxy, address, payload):
    packet = b"\0\0\0" + address + payload
    sender.sendto(packet, (LOOPBACK, proxy))
    try:
        reply, source = sender.recvfrom(65535)
    except TimeoutError:
        return "timeout"
    if source != (LOOPBACK, proxy):
        return "unexpected source"
    if reply != packet:
        return "unexpected datagram"
    return "ok"


def echo_udp(sender, proxy, address, payload):
    return probe_udp(sender, proxy, address, payload) == "ok"


def exercise_udp_ports(binary, fixture, running_service, socks_address, basic):
    results = {}
    count = 16
    for mode, first in (("auto", 49152), ("mips", 49152), ("gvisor", 16000)):
        trace = []
        with wireguard_echo(fixture, udp_trace=trace) as (port, echo), ExitStack() as clients:
            proxy, = available_ports(1, udp=True)
            node = basic | {"port": port, "ip-stack": {"mode": mode}}
            config = {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,Relay"]}
            with running_service(binary, json.dumps(config), proxy):
                wait_for_wireguard(proxy, echo)
                senders = [clients.enter_context(udp_socket(timeout=3)) for _ in range(count)]
                for turn in range(2):
                    for index, sender in enumerate(senders):
                        host = (IPV4, IPV6)[(index + turn) % 2]
                        payload = b"session-" + bytes([index, turn])
                        status = probe_udp(sender, proxy, socks_address(host, echo), payload)
                        if status != "ok":
                            raise AssertionError(f"WireGuard {mode} UDP {index=} {turn=}: {status}")
        sources = udp_sources(trace)
        prefix = f"wireguard-stack-{mode}-udp"
        results[f"{prefix}-shared-port"] = len(sources) == count * 2 and all(
            shared_udp_port(pair) for pair in zip(sources[:count], sources[count:])
        )
        ports = {port for _, port in sources}
        results[f"{prefix}-isolated"] = len(ports) == count
        results[f"{prefix}-range"] = bool(ports) and min(ports) >= first
    return results


def exercise_wireguard(binary, reference, fixture, running_service, check_config, socks_address):
    basic = {
        "name": "Relay", "type": "wireguard", "server": LOOPBACK, "port": 51820,
        "private-key": b64(PRIVATE), "public-key": b64(PUBLIC),
        "ip": "10.88.0.2", "ipv6": "fd88::2", "udp": True,
    }
    results = {}
    for label, options in (
        ("basic", {}), ("private-bad", {"private-key": "bad!"}),
        ("public-bad", {"public-key": "bad!"}),
        ("preshared-bad", {"pre-shared-key": "bad!"}),
        ("private-empty", {"private-key": ""}), ("public-empty", {"public-key": ""}),
        ("reserved-short", {"reserved": [1]}), ("reserved-valid", {"reserved": [1, 2, 3]}),
        ("reserved-overflow", {"reserved": [1, 2, 257]}),
        ("no-address", {"ip": "", "ipv6": ""}), ("invalid-address", {"ip": "bad"}),
        ("ipv6-only", {"ip": "", "ipv6": "fd88::2/120"}),
        ("allowed-invalid", {"allowed-ips": ["bad"]}), ("mtu-default", {"mtu": 0}),
        ("mtu-negative", {"mtu": -1}), ("stack-mips", {"ip-stack": {"mode": "mips"}}),
        ("stack-invalid", {"ip-stack": {"mode": "bad"}}),
        ("stack-gvisor", {"ip-stack": {"mode": "gvisor"}}),
        ("stack-bbr3", {"ip-stack": {"congestion-controller": "bbr3"}}),
        ("stack-invalid-cc", {"ip-stack": {"congestion-controller": "bad"}}),
        ("peer-invalid-allowed", {"peers": [{"public-key": b64(PUBLIC), "allowed-ips": ["bad"]}]}),
        ("peer-missing-allowed", {"peers": [{"public-key": b64(PUBLIC)}]}),
    ):
        results[f"wireguard-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [basic | options]}),
        )

    with stream_origin() as ready:
        for label, preshared, peers in (
            ("default", b"", False),
            ("preshared", PRESHARED, False),
            ("peers", PRESHARED, True),
            ("reserved", b"", False),
        ):
            prefix = f"wireguard-{label}"
            reserved = RESERVED if label == "reserved" else bytes(3)
            trace = []
            with (
                wireguard_echo(fixture, preshared, reserved=reserved, udp_trace=trace) as (port, echo),
                udp_socket(timeout=3) as sender,
            ):
                proxy, controller = available_ports(2)
                node = basic | {"port": port, "persistent-keepalive": 3, "mtu": 1380}
                if preshared:
                    node["pre-shared-key"] = b64(preshared)
                if label == "reserved":
                    node["reserved"] = list(reserved)
                if peers:
                    peer = {key: node.pop(key) for key in ("server", "port", "public-key", "pre-shared-key")}
                    node["peers"] = [peer | {"allowed-ips": [IPV4 + "/32", IPV6 + "/128"]}]
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET, "hosts": {"wireguard-target.invalid": IPV4},
                    "proxies": [node, node | {"name": "NoUdp", "udp": False}],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    inventory = request(controller, "/proxies/Relay")["body"]
                    results[f"{prefix}-inventory"] = {key: inventory[key] for key in ("name", "type", "udp", "uot")}
                    no_udp = request(controller, "/proxies/NoUdp")["body"]
                    results[f"{prefix}-udp-disabled-option"] = no_udp["udp"]
                    try:
                        results[f"{prefix}-tcp-ipv4"] = stream_probe(proxy, IPV4, echo, b"wireguard-ipv4")
                    except OSError as error:
                        error.add_note(f"{prefix}-tcp-ipv4: proxy={proxy}, endpoint={port}, echo={echo}")
                        raise
                    results[f"{prefix}-tcp-ipv6"] = stream_probe(proxy, IPV6, echo, b"wireguard-ipv6")
                    results[f"{prefix}-tcp-domain"] = stream_probe(proxy, "wireguard-target.invalid", echo, b"wireguard-domain")
                    results[f"{prefix}-tcp-half-close"] = stream_probe(
                        proxy, IPV4, echo, b"wireguard-half-close", half_close=True,
                    )
                    if label == "default":
                        with ThreadPoolExecutor(max_workers=3) as pool:
                            tests = [pool.submit(stream_probe, proxy, IPV4, echo, bytes([n])*8192) for n in range(3)]
                            results[f"{prefix}-tcp-concurrent"] = all(test.result() for test in tests)
                    for version, host in ((4, IPV4), (6, IPV6)):
                        address = socks_address(host, echo)
                        results[f"{prefix}-udp-ipv{version}"] = echo_udp(sender, proxy, address, b"wireguard-udp")
                        results[f"{prefix}-udp-empty-ipv{version}"] = echo_udp(sender, proxy, address, b"")
                    if label == "default":
                        with udp_socket(timeout=3) as alternate:
                            for version, host in ((6, IPV6), (4, IPV4)):
                                results[f"{prefix}-udp-second-ipv{version}"] = echo_udp(
                                    alternate, proxy, socks_address(host, echo), b"other client"
                                )
            sources = udp_sources(trace)
            if not sources and results[f"{prefix}-udp-ipv4"]:
                raise AssertionError("Rebuild wireguard_fixture to record tunnel UDP source ports")
            results[f"{prefix}-udp-shared-port"] = shared_udp_port(sources[:4])
            if label == "default":
                results[f"{prefix}-udp-reverse-shared-port"] = shared_udp_port(sources[4:])
                results[f"{prefix}-udp-isolated"] = (
                    len(sources) == 6 and sources[0][1] != sources[4][1]
                )

        trace = []
        with (
            wireguard_echo(fixture, udp_trace=trace) as (first, echo4),
            wireguard_echo(fixture, private=SECOND_PRIVATE, udp_trace=trace) as (second, echo6),
            udp_socket(timeout=3) as sender,
        ):
            proxy, = available_ports(1, udp=True)
            node = {
                "name": "Relay", "type": "wireguard", "private-key": b64(PRIVATE),
                "ip": "10.88.0.2/32", "ipv6": "fd88::2/128", "udp": True,
                "peers": [
                    {"server": LOOPBACK, "port": second, "public-key": b64(SECOND_PUBLIC),
                     "allowed-ips": ["0.0.0.0/0", "::/0"]},
                    {"server": LOOPBACK, "port": first, "public-key": b64(PUBLIC),
                     "allowed-ips": [IPV4 + "/32"]},
                ],
            }
            config = {
                "mixed-port": proxy, "proxies": [node],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
            }
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                for version, host, port in ((4, IPV4, echo4), (6, IPV6, echo6)):
                    try:
                        results[f"wireguard-multi-peer-tcp-ipv{version}"] = stream_probe(proxy, host, port, b"wg-peer")
                    except OSError as error:
                        error.add_note(f"WireGuard multi-peer {host}:{port}")
                        raise
                    results[f"wireguard-multi-peer-udp-ipv{version}"] = echo_udp(sender, proxy, socks_address(host, port), b"wg-peer")

        results["wireguard-multi-peer-udp-shared-port"] = shared_udp_port(udp_sources(trace))

        with (
            wireguard_echo(fixture) as (server, echo),
            udp_socket(timeout=3) as sender,
            udp_socket(timeout=1) as ready_sender,
            udp_socket(timeout=1) as dialer_ready,
        ):
            proxy, first, controller = available_ports(3, udp=True)
            first_config = {
                "mixed-port": first, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET, "rules": ["MATCH,DIRECT"],
            }
            config = {
                "mixed-port": proxy, "hosts": {"wireguard-endpoint.invalid": LOOPBACK},
                "proxies": [
                    basic | {"server": "wireguard-endpoint.invalid", "port": server, "dialer-proxy": "First"},
                    {"name": "First", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True},
                ],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
            }
            with (
                running_service(reference, json.dumps(first_config), first),
                running_service(binary, json.dumps(config), proxy),
            ):
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                wait_for_udp(ready_sender, first, dialer_ready, socks_address(*dialer_ready.getsockname()))
                results["wireguard-dialer-tcp"] = stream_probe(proxy, IPV4, echo, b"wg-dialer")
                results["wireguard-dialer-udp"] = echo_udp(sender, proxy, socks_address(IPV6, echo), b"wg-dialer")

                def relayed(state):
                    return any(
                        entry["metadata"]["network"] == "udp" and entry["metadata"]["destinationPort"] == str(server)
                        for entry in state["connections"] or []
                    )

                wait_snapshot(controller, relayed)
                results["wireguard-dialer-relayed"] = True
    results.update(exercise_udp_ports(binary, fixture, running_service, socks_address, basic))
    return results
