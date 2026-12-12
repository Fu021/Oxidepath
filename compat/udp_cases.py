from contextlib import contextmanager
import socket
import struct
import time

from dns_cases import dns_config, dns_query, dns_upstream, upstream_config


LOOPBACK = "127.0.0.1"
UDP_WAIT = 0.35
START_TIMEOUT = 5
PAYLOAD = b"\xffoxidepath\x00UDP"


@contextmanager
def udp_socket(host=LOOPBACK, *, timeout=UDP_WAIT):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.bind((host, 0))
        client.settimeout(timeout)
        yield client


def round_trip(client, proxy, origin, address, expected_source, payload=PAYLOAD, options=b"\0\0\0", *, origin_seen=None):
    client.sendto(options + address + payload, (LOOPBACK, proxy))
    received, peer = origin.recvfrom(65535)
    if origin_seen is not None:
        origin_seen.set()
    assert received == payload
    reply = b"echo\x00" + received
    origin.sendto(reply, peer)
    datagram, sender = client.recvfrom(65535)
    assert sender == (LOOPBACK, proxy)
    assert datagram == b"\0\0\0" + expected_source + reply, datagram.hex()
    return peer


def wait_for_udp(client, proxy, origin, address):
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        try:
            return round_trip(client, proxy, origin, address, address)
        except TimeoutError:
            pass
    raise RuntimeError("SOCKS UDP relay did not finish starting")


def dropped(client, proxy, origin, datagram):
    client.sendto(datagram, (LOOPBACK, proxy))
    try:
        origin.recvfrom(65535)
    except TimeoutError:
        return True
    return False


def exercise_udp(binary, running_proxy, open_local, socks_request, socks_address):
    results = {}
    for listener in ("mixed-port", "socks-port"):
        with udp_socket() as origin, udp_socket() as client, udp_socket() as alternate:
            port = origin.getsockname()[1]
            address = socks_address(LOOPBACK, port)
            with running_proxy(binary, ["MATCH,DIRECT"], listener) as proxy:
                control = open_local(proxy)
                try:
                    with control.makefile("rb") as stream:
                        results[f"udp-{listener}-associate"] = socks_request(
                            control, stream, 3, "0.0.0.0", 0
                        )
                    first_peer = wait_for_udp(client, proxy, origin, address)
                    second_peer = round_trip(client, proxy, origin, address, address, payload=b"")
                    other_peer = round_trip(alternate, proxy, origin, address, address)
                    results[f"udp-{listener}-direct"] = {
                        "stable-peer": first_peer == second_peer,
                        "independent-client": first_peer != other_peer,
                    }
                finally:
                    control.close()
                results[f"udp-{listener}-after-close"] = {
                    "stable-peer": round_trip(client, proxy, origin, address, address) == first_peer
                }

    hosts = "hosts: {'udp.test': 127.0.0.1}\n"
    with udp_socket() as first, udp_socket() as second, udp_socket() as origin, udp_socket() as client:
        first_addr = socks_address(LOOPBACK, first.getsockname()[1])
        second_addr = socks_address(LOOPBACK, second.getsockname()[1])
        origin_addr = socks_address(LOOPBACK, origin.getsockname()[1])
        domain_addr = socks_address("udp.test", origin.getsockname()[1])
        rules = [
            f"DST-PORT,{first.getsockname()[1]},DIRECT",
            f"DST-PORT,{second.getsockname()[1]},DIRECT",
            "DOMAIN,udp.test,DIRECT",
            "MATCH,REJECT",
        ]
        with running_proxy(binary, rules, "mixed-port", hosts) as proxy:
            first_peer = wait_for_udp(client, proxy, first, first_addr)
            second_peer = round_trip(client, proxy, second, second_addr, second_addr)
            results["udp-multiple-targets"] = {"shared-peer": first_peer == second_peer}
            results["udp-malformed"] = {
                "fragment": dropped(client, proxy, first, b"\0\0\1" + first_addr + PAYLOAD),
                "reserved": dropped(client, proxy, first, b"\0\1\0" + first_addr + PAYLOAD),
                "missing-type": dropped(client, proxy, first, b"\0\0\0"),
                "short-address": dropped(client, proxy, first, b"\0\0\0\x01\x7f"),
            }
            with udp_socket() as rejected, udp_socket() as by_name:
                results["udp-reject"] = dropped(rejected, proxy, origin, b"\0\0\0" + origin_addr + PAYLOAD)
                round_trip(by_name, proxy, origin, domain_addr, origin_addr)
                round_trip(by_name, proxy, origin, domain_addr, origin_addr, payload=b"cached host")
                results["udp-domain"] = {"replied-with-ip": True}
            round_trip(client, proxy, first, first_addr, first_addr)
            results["udp-after-malformed"] = {"forwarded": True}
            round_trip(client, proxy, origin, origin_addr, origin_addr)
            results["udp-first-policy-reused"] = {"forwarded": True}

    with udp_socket("::1") as origin, udp_socket() as client:
        address = socks_address("::1", origin.getsockname()[1])
        with running_proxy(binary, ["MATCH,DIRECT"], "mixed-port") as proxy:
            wait_for_udp(client, proxy, origin, address)
            results["udp-ipv6"] = {"forwarded": True}

    with dns_upstream() as upstream, udp_socket() as origin, udp_socket() as ready:
        settings = "  enhanced-mode: fake-ip\n  fake-ip-filter: []\n"
        with dns_config(upstream, False, settings=settings) as (dns, dns_port):
            origin_port = origin.getsockname()[1]
            ready_addr = socks_address(LOOPBACK, ready.getsockname()[1])
            rules = [f"DST-PORT,{ready.getsockname()[1]},DIRECT", "DOMAIN,dial.test,DIRECT", "MATCH,REJECT"]
            with running_proxy(binary, rules, "mixed-port", dns) as proxy:
                with udp_socket() as ready_client, udp_socket() as client:
                    wait_for_udp(ready_client, proxy, ready, ready_addr)
                    fake_host = dns_query(dns_port, "dial.test.", "A")["answers"][0][-1]
                    fake_addr = socks_address(fake_host, origin_port)
                    round_trip(client, proxy, origin, fake_addr, fake_addr)
                    round_trip(client, proxy, origin, fake_addr, fake_addr, payload=b"cached fake-ip")
                    results["udp-fake-ip"] = {"restored-source": True}
                    with udp_socket() as missing:
                        unknown = socks_address("198.18.0.200", origin_port)
                        results["udp-fake-ip-missing"] = dropped(
                            missing, proxy, origin, b"\0\0\0" + unknown + PAYLOAD
                        )

    with dns_upstream() as upstream, udp_socket() as origin, udp_socket() as ready, udp_socket() as client:
        dns = "dns:\n  enable: true\n  use-system-hosts: false\n" + upstream_config(upstream)
        origin_addr = socks_address(LOOPBACK, origin.getsockname()[1])
        domain_addr = socks_address("dial.test", origin.getsockname()[1])
        ready_addr = socks_address(LOOPBACK, ready.getsockname()[1])
        rules = [f"DST-PORT,{ready.getsockname()[1]},DIRECT", "DOMAIN,dial.test,DIRECT", "MATCH,REJECT"]
        with running_proxy(binary, rules, "mixed-port", dns) as proxy:
            with udp_socket() as ready_client:
                wait_for_udp(ready_client, proxy, ready, ready_addr)
            round_trip(client, proxy, origin, domain_addr, origin_addr)
            round_trip(client, proxy, origin, domain_addr, origin_addr, payload=b"cached DNS")
            results["udp-domain-dns"] = {
                "forwarded": True,
                "queried-a": upstream.queries[("udp", "dial.test.", 1)] > 0,
            }
    return results
