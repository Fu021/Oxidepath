import json
import socket
import subprocess
import sys
import time
from pathlib import Path

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, update, wait_for_controller
import run
from tun_cases import (
    CLIENT, CLIENT6, DOWN, ORIGIN, ORIGIN6, PROXY, UP, command, exchange_dns,
)


def wait_for_device(device, present=True):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        link = subprocess.run(
            ["ip", "-j", "link", "show", "dev", device], capture_output=True, text=True,
        )
        exists = link.returncode == 0 and bool(json.loads(link.stdout))
        if exists == present:
            return True
        time.sleep(0.05)
    return False


def global_addresses(device):
    info = json.loads(
        subprocess.check_output(["ip", "-j", "addr", "show", "dev", device], text=True)
    )[0]["addr_info"]
    return sorted(
        [entry["family"], entry["local"], entry["prefixlen"]]
        for entry in info
        if entry.get("scope") != "link"
    )


def setup_network():
    command("ip", "link", "set", "lo", "up")
    command("ip", "link", "add", "d0", "type", "dummy")
    command("ip", "link", "set", "d0", "up")
    for address in (PROXY, CLIENT, ORIGIN):
        command("ip", "addr", "add", f"{address}/24", "dev", "d0")
    command("ip", "rule", "add", "pref", "100", "lookup", "local")
    command("ip", "rule", "del", "pref", "0", "lookup", "local")
    command("ip", "rule", "add", "pref", "90", "from", f"{CLIENT}/32", "lookup", "101")
    for address in (CLIENT6, ORIGIN6):
        command("ip", "-6", "addr", "add", f"{address}/64", "dev", "d0", "nodad")
    command("ip", "-6", "rule", "add", "pref", "100", "lookup", "local")
    command("ip", "-6", "rule", "del", "pref", "0", "lookup", "local")
    command("ip", "-6", "rule", "add", "pref", "90", "from", f"{CLIENT6}/128", "lookup", "101")


def tcp_and_meta(controller, family, client_ip, origin_ip, target_ip):
    with socket.create_server((origin_ip, 0), family=family) as origin:
        origin.settimeout(5)
        port = origin.getsockname()[1]
        with socket.socket(family) as client:
            client.bind((client_ip, 0))
            client.settimeout(5)
            client.connect((target_ip, port))
            with origin.accept()[0] as peer:
                peer.settimeout(5)
                client.sendall(UP)
                payload = peer.recv(len(UP), socket.MSG_WAITALL)
                conns = request(controller, "/connections")["body"]["connections"] or []
                meta = [
                    {
                        key: conn["metadata"].get(key)
                        for key in ("network", "type", "inboundName", "specialProxy", "specialRules")
                    }
                    for conn in conns
                    if conn["metadata"].get("destinationPort") == str(port)
                ]
                peer.sendall(DOWN)
                reply = client.recv(len(DOWN), socket.MSG_WAITALL)
    return {"origin": payload == UP, "reply": reply == DOWN, "meta": meta}


def udp_echo(family, client_ip, origin_ip, target_ip, payload):
    with (
        socket.socket(family, socket.SOCK_DGRAM) as origin,
        socket.socket(family, socket.SOCK_DGRAM) as client,
    ):
        origin.settimeout(5)
        origin.bind((origin_ip, 0))
        port = origin.getsockname()[1]
        client.settimeout(5)
        client.bind((client_ip, 0))
        client.sendto(payload, (target_ip, port))
        received, peer = origin.recvfrom(65535)
        origin.sendto(DOWN, peer)
        reply, source = client.recvfrom(65535)
        return {
            "origin": received == payload,
            "reply": reply == DOWN,
            "reply-from-target": source[:2] == (target_ip, port),
        }


def run_cases(binary):
    binary = Path(binary)
    results = {}

    for label, listeners, extra in (
        ("minimal", [{"name": "t1", "type": "tun"}], {}),
        ("addrs", [{
            "name": "t1", "type": "tun", "device": "ntun0", "stack": "gvisor", "mtu": 1500,
            "inet4-address": ["198.19.0.1/30"], "inet6-address": ["fdfe:dcba:9877::1/126"],
        }], {}),
        ("proxy-rule", [{"name": "t1", "type": "tun", "proxy": "DIRECT", "rule": "sub1"}], {"sub-rules": {"sub1": ["MATCH,DIRECT"]}}),
        ("inet-routes", [{
            "name": "t1", "type": "tun",
            "inet4-route-address": ["10.0.0.0/8"], "inet6-route-exclude-address": ["fd00::/8"],
        }], {}),
        ("enable-ignored", [{"name": "t1", "type": "tun", "enable": False}], {}),
        ("no-name", [{"type": "tun"}], {}),
        ("duplicate-name", [{"name": "t1", "type": "tun"}, {"name": "t1", "type": "tun"}], {}),
        ("bad-stack", [{"name": "t1", "type": "tun", "stack": "bogus"}], {}),
        ("bad-inet4", [{"name": "t1", "type": "tun", "inet4-address": ["not-a-cidr"]}], {}),
        ("bad-inet6", [{"name": "t1", "type": "tun", "inet6-address": ["not-a-cidr"]}], {}),
        ("bad-dns-mode", [{"name": "t1", "type": "tun", "dns-mode": "bogus"}], {}),
        ("bad-mtu-low", [{"name": "t1", "type": "tun", "mtu": 100}], {}),
    ):
        results[f"tun-named-config-{label}"] = run.check_config(
            binary, json.dumps({"listeners": listeners} | extra),
        )

    setup_network()
    mixed, controller = available_ports(2)
    base_config = {
        "mixed-port": mixed,
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "ipv6": True,
        "dns": {
            "enable": True,
            "ipv6": True,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-range6": "fd00::1/120",
            "nameserver": ["rcode://refused"],
        },
        "hosts": {"tun-origin.test": ORIGIN, "tun-origin6.test": ORIGIN6},
        "listeners": [
            {
                "name": "tun-a",
                "type": "tun",
                "device": "ntun0",
                "stack": "gvisor",
                "inet4-address": ["198.19.0.1/30"],
                "inet6-address": ["fdfe:dcba:9877::1/126"],
                "dns-hijack": ["any:53"],
                "rule": "sub-tun",
            },
            {
                "name": "tun-bare",
                "type": "tun",
                "device": "ntun-bare",
                "stack": "gvisor",
            },
            {
                "name": "tun-invalid-dns-mode",
                "type": "tun",
                "device": "ntun-bad",
                "stack": "gvisor",
                "dns-mode": "bogus",
            },
        ],
        "sub-rules": {
            "sub-tun": ["AND,((IN-NAME,tun-a),(IN-TYPE,TUN)),DIRECT", "MATCH,REJECT"],
        },
        "rules": ["MATCH,REJECT"],
    }

    with run.running_service(binary, json.dumps(base_config), mixed):
        wait_for_controller(controller)
        results["tun-named-initial-up"] = wait_for_device("ntun0", True)
        results["tun-named-bare-up"] = wait_for_device("ntun-bare", True)
        results["tun-named-invalid-dns-mode-up"] = wait_for_device("ntun-bad", True)
        results["tun-named-bare-addrs"] = global_addresses("ntun-bare")
        results["tun-named-a-addrs"] = global_addresses("ntun0")
        results["tun-named-top-level-disabled"] = (
            request(controller, "/configs")["body"].get("tun", {}).get("enable")
        )

        for route in (f"{ORIGIN}/32", "198.18.0.0/16", "198.19.0.2/32", "192.0.2.53/32"):
            command("ip", "route", "replace", route, "dev", "ntun0", "table", "101")
        for route in (f"{ORIGIN6}/128", "fd00::/120", "fdfe:dcba:9877::2/128"):
            command("ip", "-6", "route", "replace", route, "dev", "ntun0", "table", "101")

        dns_v4 = exchange_dns(CLIENT, ("198.19.0.2", 53), "A", "udp")
        dns_v6 = exchange_dns(CLIENT6, ("fdfe:dcba:9877::2", 53), "AAAA", "udp")
        dns_any_tcp = exchange_dns(CLIENT, ("192.0.2.53", 53), "A", "tcp")
        fake_v4 = dns_v4["response"]["answers"][0][-1]
        fake_v6 = dns_v6["response"]["answers"][0][-1]
        results["tun-named-dns-implicit-v4"] = dns_v4
        results["tun-named-dns-implicit-v6"] = dns_v6
        results["tun-named-dns-any-tcp"] = dns_any_tcp

        results["tun-named-subrule-tcp-v4"] = tcp_and_meta(
            controller, socket.AF_INET, CLIENT, ORIGIN, fake_v4,
        )
        results["tun-named-subrule-tcp-v6"] = tcp_and_meta(
            controller, socket.AF_INET6, CLIENT6, ORIGIN6, fake_v6,
        )
        results["tun-named-subrule-udp-v4"] = udp_echo(
            socket.AF_INET, CLIENT, ORIGIN, fake_v4, UP,
        )
        results["tun-named-subrule-udp-empty"] = udp_echo(
            socket.AF_INET, CLIENT, ORIGIN, ORIGIN, b"",
        )
        results["tun-named-subrule-udp-v6"] = udp_echo(
            socket.AF_INET6, CLIENT6, ORIGIN6, fake_v6, UP,
        )

        reloaded = base_config | {
            "listeners": [
                {
                    "name": "tun-a",
                    "type": "tun",
                    "device": "ntun0",
                    "stack": "gvisor",
                    "inet4-address": ["198.19.0.1/30"],
                    "inet6-address": ["fdfe:dcba:9877::1/126"],
                    "dns-hijack": ["any:53"],
                    "proxy": "DIRECT",
                },
                {
                    "name": "tun-b",
                    "type": "tun",
                    "device": "ntun1",
                    "stack": "gvisor",
                    "inet4-address": ["198.19.1.1/30"],
                },
            ],
            "rules": ["IN-NAME,tun-b,DIRECT", "MATCH,REJECT"],
        }
        results["tun-named-reload"] = update(controller, payload=json.dumps(reloaded))
        results["tun-named-bare-removed"] = wait_for_device("ntun-bare", False)
        results["tun-named-a-reopened"] = wait_for_device("ntun0", True)
        results["tun-named-b-added"] = wait_for_device("ntun1", True)
        results["tun-named-b-addrs"] = global_addresses("ntun1")

        command("ip", "route", "replace", f"{ORIGIN}/32", "dev", "ntun0", "table", "101")
        results["tun-named-proxy-tcp-v4"] = tcp_and_meta(
            controller, socket.AF_INET, CLIENT, ORIGIN, ORIGIN,
        )
        command("ip", "route", "replace", f"{ORIGIN}/32", "dev", "ntun1", "table", "101")
        results["tun-named-b-tcp-v4"] = tcp_and_meta(
            controller, socket.AF_INET, CLIENT, ORIGIN, ORIGIN,
        )

    results["tun-named-a-cleaned"] = wait_for_device("ntun0", False)
    results["tun-named-b-cleaned"] = wait_for_device("ntun1", False)
    return results


if __name__ == "__main__":
    print(json.dumps(run_cases(sys.argv[1])))
