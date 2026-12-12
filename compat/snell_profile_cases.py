import json

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, wait_for_stream
from snell_cases import SnellOrigin, snell_probe
from udp_cases import START_TIMEOUT, round_trip, udp_socket


PASSWORDS = (
    "oxidepath-profile-zero",
    "oxidepath-profile-one",
    "oxidepath-profile-two",
    "oxidepath-profile-three",
    "oxidepath-profile-four",
    "oxidepath-profile-five",
    "oxidepath-profile-six",
    "oxidepath-profile-seven",
    "oxidepath-profile-eight",
    "oxidepath-profile-nine",
    "oxidepath-profile-ten",
    "oxidepath-profile-eleven",
)


def exercise_snell_profiles(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin(handler=SnellOrigin) as origin, stream_origin() as ready:
        for index, psk in enumerate(PASSWORDS):
            upstream, proxy, mixed = available_ports(3, udp=True)
            server = {
                "mixed-port": mixed,
                "listeners": [{
                    "type": "snell", "name": "Server", "listen": LOOPBACK, "port": upstream,
                    "version": 6, "udp": True, "psk": psk,
                }],
                "rules": ["MATCH,DIRECT"],
            }
            node = {
                "type": "snell", "name": "Relay", "server": LOOPBACK, "port": upstream,
                "version": 6, "udp": True, "psk": psk,
            }
            config = {
                "mixed-port": proxy, "proxies": [node],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
            }
            with (
                running_service(reference, json.dumps(server), mixed),
                running_service(binary, json.dumps(config), proxy),
                udp_socket(timeout=START_TIMEOUT) as sender,
                udp_socket(timeout=START_TIMEOUT) as destination,
            ):
                # Check forwarding separately to leave the first Snell handshake untouched.
                wait_for_stream(mixed, ready)
                wait_for_stream(proxy, ready)
                prefix = f"snell-v6-profile-{index}"
                results[f"{prefix}-tcp"] = snell_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD)
                address = socks_address(*destination.getsockname())
                peer = round_trip(sender, proxy, destination, address, address)
                results[f"{prefix}-udp"] = round_trip(
                    sender, proxy, destination, address, address, b"profile udp",
                ) == peer
    return results
