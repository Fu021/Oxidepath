import json

from controller_cases import LOOPBACK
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
        return {
            "udp-direct-dual-stack-port": ipv6[1] == peer[1],
            "udp-direct-dual-stack-return": round_trip(sender, proxy, first, to_first, to_first, b"again") == peer,
        }
