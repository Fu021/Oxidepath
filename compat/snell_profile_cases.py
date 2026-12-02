import json
import socket

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import STREAM_PAYLOAD, StreamingOrigin, stream_origin, wait_for_stream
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
GREETING = b"snell profile ready"


class ProfileOrigin(StreamingOrigin):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            self.request.sendall(GREETING)
        except (ConnectionError, TimeoutError):
            return
        super().handle()


def probe_profile_stream(proxy, port):
    target = f"{LOOPBACK}:{port}"
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        status = stream.readline().split()[1:2]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        if status != [b"200"] or stream.read(len(GREETING)) != GREETING:
            return False
        client.sendall(STREAM_PAYLOAD)
        return stream.read(len(STREAM_PAYLOAD)) == STREAM_PAYLOAD


def exercise_snell_profiles(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin(handler=ProfileOrigin) as origin, stream_origin() as ready:
        for index, psk in enumerate(PASSWORDS):
            upstream, proxy = available_ports(2, udp=True)
            server = {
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
                running_service(reference, json.dumps(server), upstream),
                running_service(binary, json.dumps(config), proxy),
                udp_socket(timeout=START_TIMEOUT) as sender,
                udp_socket(timeout=START_TIMEOUT) as destination,
            ):
                wait_for_stream(proxy, ready)
                prefix = f"snell-v6-profile-{index}"
                results[f"{prefix}-tcp"] = probe_profile_stream(proxy, origin)
                address = socks_address(*destination.getsockname())
                peer = round_trip(sender, proxy, destination, address, address)
                results[f"{prefix}-udp"] = round_trip(
                    sender, proxy, destination, address, address, b"profile udp",
                ) == peer
    return results
