"""Caching and address families of DNS answers resolved through tunnel nameservers."""

import json
import socket
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, request
from hysteria2_cases import rejects
from masque_l4_cases import key_material
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from trusttunnel_wire_cases import collect, recorder
from udp_cases import udp_socket
from wireguard_cases import DNS_PORT, IPV4, IPV6, PRIVATE, PUBLIC, b64, wait_for_wireguard, wireguard_echo
from wireguard_resilience_cases import ControlledSocks, socks_udp_bridge


def domain(label):
    return f"{label}.masque.invalid"


class Queries:
    def __init__(self, records):
        self.records = records
        self.seen = []

    def count(self, label, wait=0.3):
        self.seen.extend(item for item in collect(self.records, wait) if "dns" in item)
        name = domain(label) + "."
        return sorted(
            f"{item['transport']}/{item['type']}" for item in self.seen if item["dns"] == name
        )


def exercise_masque_dns_cache(binary, masque_ip_fixture, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        cert, key, private, public, _, _ = key_material(Path(temp))

        def node(name, port, **options):
            return {
                "name": name, "type": "masque", "network": "h2", "server": LOOPBACK, "port": port,
                "ip": "192.0.2.1/24", "private-key": private, "public-key": public, "udp": True,
                "remote-dns-resolve": True, "ip-version": "ipv4", "dns": ["udp://192.0.2.2:15353"],
            } | options

        def tcp(proxy, label):
            return stream_probe(proxy, domain(label), 8766, b"cache", greeting=b"connect-ip")

        with (
            recorder(masque_ip_fixture, cert, key, "192.0.2.2/24") as (upstream, records),
            udp_socket(timeout=3) as sender,
        ):
            proxy, api, second = available_ports(3, udp=True)
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                "proxies": [node("IP", upstream), node("Dual", upstream, **{"ip-version": "dual"})],
                "listeners": [{"name": "dual-in", "type": "mixed", "port": second, "proxy": "Dual"}],
                "dns": {"enable": True, "ipv6": True, "nameserver": ["rcode://name_error"]},
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,IP"],
            }
            queries = Queries(records)
            prefix = "masque-dns-cache-"
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                for index in range(3):
                    results[f"{prefix}repeat-tcp{index}"] = [tcp(proxy, "resolve"), queries.count("resolve")]
                payload = b"cached-udp"
                sender.sendto(b"\0\0\0" + socks_address(domain("resolve"), 8767) + payload, (LOOPBACK, proxy))
                try:
                    echoed = sender.recvfrom(65535)[0].endswith(b"echo" + payload)
                except TimeoutError:
                    echoed = False
                results[f"{prefix}repeat-udp"] = [echoed, queries.count("resolve")]
                results[f"{prefix}other-proxy"] = [tcp(second, "resolve"), queries.count("resolve")]
                for index in range(2):
                    results[f"{prefix}dual{index}"] = [tcp(second, "dual"), queries.count("dual")]
                for label in ("truncated", "ttl0"):
                    for index in range(2):
                        results[f"{prefix}{label}{index}"] = [tcp(proxy, label), queries.count(label)]
                for label in ("missing", "negative"):
                    for index in range(2):
                        rejected = rejects(proxy, domain(label), 8766)
                        results[f"{prefix}{label}{index}"] = [rejected, queries.count(label)]
                results[f"{prefix}ttl3-first"] = [tcp(proxy, "ttl3"), queries.count("ttl3")]
                results[f"{prefix}ttl3-fresh"] = [tcp(proxy, "ttl3"), queries.count("ttl3")]
                time.sleep(3.2)
                results[f"{prefix}ttl3-expired"] = [tcp(proxy, "ttl3"), queries.count("ttl3", 0.5)]
                results[f"{prefix}ttl3-refreshed"] = [tcp(proxy, "ttl3"), queries.count("ttl3")]
                flushed = request(api, "/cache/dns/flush", "POST")["status"]
                results[f"{prefix}flush"] = [flushed, tcp(proxy, "resolve"), queries.count("resolve")]
                reloaded = request(api, "/configs?force=true", "PUT", value={"payload": json.dumps(config)})["status"]
                time.sleep(0.5)
                results[f"{prefix}reload"] = [reloaded, tcp(proxy, "resolve"), queries.count("resolve")]
    return results


def exercise_wireguard_dns_cache(binary, fixture, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        log = Path(temp) / "dns.log"

        def types(name):
            lines = log.read_text().splitlines() if log.exists() else []
            return [line.split()[1] for line in lines if line.split()[0] == name + "."]

        def count(name, wait=0.3):
            time.sleep(wait)
            return sorted(types(name))

        with wireguard_echo(fixture, dns_log=log) as (endpoint, echo), udp_socket(timeout=3) as sender:
            proxy, api = available_ports(2, udp=True)
            node = {
                "name": "Relay", "type": "wireguard", "server": LOOPBACK, "port": endpoint,
                "private-key": b64(PRIVATE), "public-key": b64(PUBLIC), "ip": "10.88.0.2", "udp": True,
                "persistent-keepalive": 3, "remote-dns-resolve": True, "dns": [f"udp://{IPV4}:{DNS_PORT}"],
            }
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
                "proxies": [node], "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
            }
            prefix = "wireguard-dns-cache-"

            def tcp(name):
                return stream_probe(proxy, name, echo, b"wireguard-cache")

            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                wait_for_wireguard(proxy, echo)
                name = "wireguard-dns4.invalid"
                for index in range(2):
                    results[f"{prefix}repeat-tcp{index}"] = [tcp(name), count(name)]
                payload = b"wireguard-cache-udp"
                sender.sendto(b"\0\0\0" + socks_address(name, echo) + payload, (LOOPBACK, proxy))
                try:
                    echoed = sender.recvfrom(65535)[0].endswith(payload)
                except TimeoutError:
                    echoed = False
                results[f"{prefix}repeat-udp"] = [echoed, count(name)]
                for label in ("ttl0", "missing"):
                    name = f"wireguard-{label}.invalid" if label == "ttl0" else "wireguard-dns-missing.invalid"
                    for index in range(2):
                        outcome = tcp(name) if label == "ttl0" else rejects(proxy, name, echo)
                        results[f"{prefix}{label}{index}"] = [outcome, count(name)]
                name = "wireguard-ttl3.invalid"
                results[f"{prefix}ttl3-first"] = [tcp(name), count(name)]
                results[f"{prefix}ttl3-fresh"] = [tcp(name), count(name)]
                time.sleep(3.2)
                results[f"{prefix}ttl3-expired"] = [tcp(name), count(name, 0.5)]
                results[f"{prefix}ttl3-refreshed"] = [tcp(name), count(name)]
                name = "wireguard-dns4.invalid"
                flushed = request(api, "/cache/dns/flush", "POST")["status"]
                results[f"{prefix}flush"] = [flushed, tcp(name), count(name)]
        # Queried families and dialed targets follow ip-version and the global ipv6 switch.
        name = "wireguard-ttl0.invalid"
        for label, general, options in (
            ("global-ipv6-off", {"ipv6": False}, {}),
            ("ipv4-only", {}, {"ip-version": "ipv4"}),
            ("ipv6-only", {}, {"ip-version": "ipv6"}),
            ("ipv4-only-local-dns", {}, {"ip-version": "ipv4", "remote-dns-resolve": False}),
        ):
            log = Path(temp) / f"{label}.log"
            with wireguard_echo(fixture, dns_log=log) as (endpoint, echo), udp_socket(timeout=2) as client:
                proxy, = available_ports(1, udp=True)
                variant = config | general | {
                    "mixed-port": proxy, "proxies": [node | {"port": endpoint, "ipv6": "fd88::2"} | options],
                }
                variant.pop("external-controller")
                with running_service(binary, json.dumps(variant), proxy):
                    wait_for_stream(proxy, ready)
                    if label != "ipv6-only":
                        wait_for_wireguard(proxy, echo)
                    outcomes = []
                    for host in (name, IPV4, IPV6):
                        if host == name and label.endswith("local-dns"):
                            continue
                        try:
                            outcomes.append(stream_probe(proxy, host, echo, b"family", timeout=2))
                        except (ConnectionError, TimeoutError):
                            outcomes.append(False)
                    payload = b"family-udp"
                    client.sendto(b"\0\0\0" + socks_address(IPV6, echo) + payload, (LOOPBACK, proxy))
                    try:
                        outcomes.append(client.recvfrom(65535)[0].endswith(payload))
                    except TimeoutError:
                        outcomes.append(False)
                    results[f"{prefix}families-{label}"] = [*outcomes, count(name)]

        # Tunnel DNS cache across outer SOCKS5 outage and reconnect.
        log = Path(temp) / "reconnect-dns.log"
        with wireguard_echo(fixture, dns_log=log) as (endpoint, echo):
            relay_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            relay_sock.bind((LOOPBACK, 0))
            socks = ControlledSocks(relay_sock)
            try:
                with socks_udp_bridge([relay_sock], [endpoint], socks_address) as (_, state):
                    proxy, = available_ports(1, udp=True)
                    rconfig = {
                        "mixed-port": proxy,
                        "proxies": [
                            {"name": "Socks", "type": "socks5", "server": LOOPBACK, "port": socks.port, "udp": True},
                            node | {
                                "port": endpoint,
                                "dialer-proxy": "Socks",
                                "persistent-keepalive": 2,
                                "ip-version": "ipv4",
                            },
                        ],
                        "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
                    }
                    with running_service(binary, json.dumps(rconfig), proxy):
                        wait_for_stream(proxy, ready)
                        wait_for_wireguard(proxy, echo)
                        results[f"{prefix}reconnect-warm-ttl60"] = [
                            stream_probe(proxy, "wireguard-dns4.invalid", echo, b"w1"),
                            count("wireguard-dns4.invalid"),
                        ]
                        results[f"{prefix}reconnect-warm-ttl3"] = [
                            stream_probe(proxy, "wireguard-ttl3.invalid", echo, b"w2"),
                            count("wireguard-ttl3.invalid"),
                        ]
                        state["active"].clear()
                        socks.reject_until = time.monotonic() + 4.5
                        socks.close_all_controls()
                        time.sleep(3.5)
                        outage_probe_at = time.monotonic()
                        try:
                            outage_ok = stream_probe(proxy, "wireguard-ttl3.invalid", echo, b"o1", timeout=0.8)
                        except (ConnectionError, TimeoutError):
                            outage_ok = False
                        results[f"{prefix}reconnect-outage-ttl3"] = [outage_ok, count("wireguard-ttl3.invalid", 0.2)]
                        time.sleep(1.3)
                        state["active"].add(relay_sock)
                        reconnected = False
                        for _ in range(30):
                            try:
                                if stream_probe(proxy, IPV4, echo, b"ping", timeout=1):
                                    reconnected = True
                                    break
                            except (ConnectionError, TimeoutError):
                                time.sleep(0.3)
                        results[f"{prefix}reconnect-recovered"] = reconnected
                        # Wait past the 5s background DNS timeout triggered during the outage.
                        remaining = 5.4 - (time.monotonic() - outage_probe_at)
                        if remaining > 0:
                            time.sleep(remaining)
                        results[f"{prefix}reconnect-after-ttl60"] = [
                            stream_probe(proxy, "wireguard-dns4.invalid", echo, b"a1"),
                            count("wireguard-dns4.invalid"),
                        ]
                        results[f"{prefix}reconnect-after-ttl0"] = [
                            stream_probe(proxy, "wireguard-ttl0.invalid", echo, b"a2"),
                            count("wireguard-ttl0.invalid"),
                        ]
                        results[f"{prefix}reconnect-after-ttl3-refresh"] = [
                            stream_probe(proxy, "wireguard-ttl3.invalid", echo, b"a3"),
                            count("wireguard-ttl3.invalid", 0.6),
                        ]
                        results[f"{prefix}reconnect-after-ttl3-cached"] = [
                            stream_probe(proxy, "wireguard-ttl3.invalid", echo, b"a4"),
                            count("wireguard-ttl3.invalid", 0.4),
                        ]
            finally:
                socks.close()
                relay_sock.close()
    return results


def exercise_masque_dns_families(binary, masque_ip_fixture, running_service, socks_address):
    """IP targets follow ip-version and the global ipv6 switch only when TCP goes through tunnel DNS."""
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        cert, key, private, public, _, _ = key_material(Path(temp))
        v6 = {"network": "h3", "ip": "", "ipv6": "2001:db8::1/64"}
        for label, remote, prefix, local, general, options in (
            ("ipv6-off-remote", "2001:db8::2", 64, v6, {"ipv6": False}, {"remote-dns-resolve": True}),
            ("ipv6-off-local", "2001:db8::2", 64, v6, {"ipv6": False}, {"remote-dns-resolve": False}),
            ("ipv4-only-remote", "2001:db8::2", 64, v6, {}, {"remote-dns-resolve": True, "ip-version": "ipv4"}),
            ("ipv4-only-local", "2001:db8::2", 64, v6, {}, {"remote-dns-resolve": False, "ip-version": "ipv4"}),
            ("ipv6-only-ipv4-server", "192.0.2.2", 24, {"network": "h2", "ip": "192.0.2.1/24"}, {},
             {"remote-dns-resolve": True, "ip-version": "ipv6"}),
        ):
            nameserver = f"udp://[{remote}]:15353" if ":" in remote else f"udp://{remote}:15353"
            with (
                recorder(masque_ip_fixture, cert, key, f"{remote}/{prefix}") as (upstream, _),
                udp_socket(timeout=2) as sender,
            ):
                proxy, = available_ports(1, udp=True)
                node = {
                    "name": "IP", "type": "masque", "server": LOOPBACK, "port": upstream,
                    "private-key": private, "public-key": public, "udp": True, "dns": [nameserver],
                } | local | options
                config = {
                    "mixed-port": proxy, "ipv6": True, "proxies": [node],
                    "dns": {"enable": True, "ipv6": True, "nameserver": ["rcode://name_error"]},
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,IP"],
                } | general
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    outcomes = []
                    for host in (remote, domain("resolve")):
                        try:
                            outcomes.append(stream_probe(proxy, host, 8766, b"family", greeting=b"connect-ip", timeout=3))
                        except (ConnectionError, TimeoutError):
                            outcomes.append(False)
                    payload = b"family-udp"
                    sender.sendto(b"\0\0\0" + socks_address(remote, 8767) + payload, (LOOPBACK, proxy))
                    try:
                        outcomes.append(sender.recvfrom(65535)[0].endswith(b"echo" + payload))
                    except TimeoutError:
                        outcomes.append(False)
                    results[f"masque-dns-family-{label}"] = outcomes
    return results
