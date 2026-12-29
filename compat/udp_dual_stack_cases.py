from functools import partial
import json
import select
import socket

from controller_cases import LOOPBACK
from dns_cases import dns_config, dns_upstream, upstream_response
from reload_cases import available_ports
from udp_cases import round_trip, udp_socket, wait_for_udp


def exercise_udp_dual_stack(binary, running_service, socks_address):
    """mihomo's DIRECT binds one dual-stack socket per UDP session."""
    (proxy,) = available_ports(1, udp=True)
    with (
        running_service(binary, json.dumps({"mixed-port": proxy, "rules": ["MATCH,DIRECT"]}), proxy),
        udp_socket(timeout=3) as first, udp_socket("::1", timeout=3) as second, udp_socket(timeout=3) as sender,
    ):
        to_first = socks_address(*first.getsockname())
        to_second = socks_address(*second.getsockname()[:2])
        wait_for_udp(sender, proxy, first, to_first)
        peer = round_trip(sender, proxy, first, to_first, to_first)
        ipv6 = round_trip(sender, proxy, second, to_second, to_second, b"ipv6")
        results = {
            "udp-direct-dual-stack-port": ipv6[1] == peer[1],
            "udp-direct-dual-stack-return": round_trip(sender, proxy, first, to_first, to_first, b"again") == peer,
        }
    results.update(domain_cases(binary, running_service, socks_address))
    return results


def domain_cases(binary, running_service, socks_address):
    # 同一客户端依次访问几个双栈域名，再回到首个目的地。优先模式还要能回退到另一地址族。
    dual = ("a.test", "b.test", "c.test")
    answers = {
        (name + ".", qtype): (address, 300)
        for name in dual for qtype, address in ((1, LOOPBACK), (28, "::1"))
    }
    answers["v4.test.", 1] = (LOOPBACK, 300)
    answers["v6.test.", 28] = ("::1", 300)
    results = {}
    port, = available_ports(1, dualstack=True)
    with (
        dns_upstream(partial(upstream_response, answers=answers)) as upstream,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ipv4,
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as ipv6,
        udp_socket() as ready,
    ):
        ipv4.bind((LOOPBACK, port))
        ipv6.bind(("::1", port))
        ready_addr = socks_address(*ready.getsockname())
        for version, fallback in (
            ("ipv4", ()), ("ipv6", ()), ("ipv4-prefer", ("v6.test",)), ("ipv6-prefer", ("v4.test",)),
        ):
            proxy, = available_ports(1)
            node = {"name": "Route", "type": "direct", "udp": True, "ip-version": version}
            with dns_config(upstream, True) as (dns, _):
                config = (
                    f"{dns}ipv6: true\nmixed-port: {proxy}\nproxies: {json.dumps([node])}\n"
                    f"rules: ['DST-PORT,{ready.getsockname()[1]},DIRECT', 'MATCH,Route']\n"
                )
                with running_service(binary, config, proxy), udp_socket() as check, udp_socket(timeout=3) as client:
                    wait_for_udp(check, proxy, ready, ready_addr)
                    families = []
                    for name in (*dual, dual[0], *fallback):
                        payload = name.encode()
                        client.sendto(b"\0\0\0" + socks_address(name, port) + payload, (LOOPBACK, proxy))
                        readable, _, _ = select.select([ipv4, ipv6], [], [], 3)
                        assert readable, (version, name)
                        origin = readable[0]
                        received, peer = origin.recvfrom(512)
                        assert received == payload
                        origin.sendto(payload, peer)
                        source = socks_address(*origin.getsockname()[:2])
                        assert client.recv(512) == b"\0\0\0" + source + payload
                        families.append(4 if origin is ipv4 else 6)
                    results[f"udp-direct-domain-{version}"] = families
    return results
