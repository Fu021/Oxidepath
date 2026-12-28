"""EasyTier UDP underlay through `dialer-proxy`.

The pinned mihomo cannot bind these sockets: its adapters resolve the empty destination that
`BindUDP` hands them and fail ("host take_udp_bind failed with code -4"). There is no reference
behaviour to record, so this script checks that Oxidepath reaches a real peer and that the
underlay shows up as UDP associations without a destination, as `/connections` prints them.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from controller_cases import LOOPBACK, SECRET, request
from easytier_cases import (
    NETWORK, SELF_IP, SUBNET_IP, echo_servers, install_peer, peer_archive, peer_process, prepare_links,
    tcp_echo, udp_echo,
)
from reload_cases import available_ports, wait_for_controller

WARMUP = 40
SHARED = ("udp", "0.0.0.0", "0", "via")
UNDERLAY = {
    "none": [],
    "direct": [],
    "socks5": [SHARED],
    "shadowsocks": [SHARED],
    "uot": [SHARED],
    "socks5-over-shadowsocks": [
        ("tcp", LOOPBACK, "<relay>", "next"), SHARED, ("udp", LOOPBACK, "<relay>", "next"),
    ],
    # The switch only affects traffic routed to the node itself.
    "udp-disabled": [SHARED],
}


def observe(binary, label):
    import run

    prepare_links()
    with tempfile.TemporaryDirectory() as temporary, echo_servers() as echo:
        directory = Path(temporary)
        peer = install_peer(directory)
        listen, socks, shadowsocks, mixed, controller = available_ports(5)
        secret = {"cipher": "aes-128-gcm", "password": "underlay"}
        # One process serving both would refuse the chain as a loop to itself.
        servers = [json.dumps({
            "listeners": [{"name": "in", "listen": LOOPBACK, "udp": True, **listener}], "rules": ["MATCH,DIRECT"],
        }) for listener in (
            {"type": "socks", "port": socks}, {"type": "shadowsocks", "port": shadowsocks, **secret},
        )]
        via_socks = {"name": "via", "type": "socks5", "server": LOOPBACK, "port": socks, "udp": True}
        via_ss = {"name": "via", "type": "ss", "server": LOOPBACK, "port": shadowsocks, "udp": True, **secret}
        dialers = {
            "none": [],
            "direct": [{"name": "via", "type": "direct", "udp": True}],
            "socks5": [via_socks],
            "shadowsocks": [via_ss],
            "uot": [via_ss | {"udp-over-tcp": True}],
            "socks5-over-shadowsocks": [via_socks | {"dialer-proxy": "next"}, via_ss | {"name": "next"}],
            "udp-disabled": [via_socks | {"udp": False}],
        }[label]
        config = {
            "mixed-port": mixed,
            "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET,
            "proxies": [
                {"name": "et", "type": "easytier", **NETWORK, "ipv4": f"{SELF_IP}/24", "hostname": "me",
                 "peers": [f"udp://127.0.0.1:{listen}"], "udp": True}
                | ({"dialer-proxy": "via"} if dialers else {}),
                *dialers,
            ],
            "rules": ["MATCH,et"],
        }
        with peer_process(peer, directory, listen), run.running_service(binary, servers[0], socks), \
                run.running_service(binary, servers[1], shadowsocks), \
                run.running_service(binary, json.dumps(config), mixed):
            wait_for_controller(controller)
            deadline = time.monotonic() + WARMUP
            while not (tcp := tcp_echo(mixed, SUBNET_IP, echo)).get("echo") and time.monotonic() < deadline:
                time.sleep(0.5)
            udp = {"echo": False}
            for _ in range(5 if tcp.get("echo") else 0):
                udp = udp_echo(mixed, SUBNET_IP, echo)
                if udp["echo"]:
                    break
            connections = request(controller, "/connections").get("body", {}).get("connections") or []
            keys = ("network", "type", "destinationIP", "destinationPort", "host")
            underlay = sorted({
                json.dumps([entry["metadata"][key] for key in keys] + [entry["chains"]])
                for entry in connections if entry["metadata"]["type"] == "Inner"
            })
            return {"tcp": bool(tcp.get("echo")), "udp": udp,
                    "underlay": [entry.replace(f'"{socks}"', '"<relay>"') for entry in underlay]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--dialer", choices=UNDERLAY, help=argparse.SUPPRESS)
    args = parser.parse_args()
    binary = args.candidate.resolve()
    if args.dialer:
        print(json.dumps(observe(binary, args.dialer)))
        return
    # The namespaces have no route to the release download.
    peer_archive()

    def isolated(label):
        command = ["unshare", "-rn", sys.executable, "-B", __file__, "--candidate", str(binary), "--dialer", label]
        return subprocess.run(command, capture_output=True, text=True, timeout=180)

    failures = 0
    with ThreadPoolExecutor(4) as pool:
        for label, completed in zip(UNDERLAY, pool.map(isolated, UNDERLAY)):
            if completed.returncode:
                failures += 1
                print(f"{label}: {completed.stdout}\n{completed.stderr}", file=sys.stderr)
                continue
            actual = json.loads(completed.stdout)
            print(label, json.dumps(actual))
            failures += actual != expected(label)
    if failures:
        raise SystemExit(f"{failures} EasyTier dialers differ")


def expected(label):
    udp = {"echo": True, "source": SUBNET_IP}
    underlay = [json.dumps([network, "Inner", address, port, "", [name]])
                for network, address, port, name in UNDERLAY[label]]
    return {"tcp": True, "udp": udp, "underlay": underlay}


if __name__ == "__main__":
    main()
