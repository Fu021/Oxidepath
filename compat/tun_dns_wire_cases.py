"""Replay the DNS listener wire cases through TUN DNS hijacking in an isolated netns."""

import json
import socket
import struct
import sys
import time

from controller_cases import LOOPBACK
from dns_wire_cases import CASES, FLAKY, Upstream, _ttl_shape, parse, q
from reload_cases import available_ports
from tun_cases import CLIENT, DEVICE, ORIGIN, PROXY, command, wait_for_device

HIJACK = ("192.0.2.53", 53)
TIMEOUT = 1.0


def send_udp(packet):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((CLIENT, 0))
        client.settimeout(TIMEOUT)
        client.connect(HIJACK)
        client.send(packet)
        try:
            return client.recv(65535)
        except (TimeoutError, ConnectionRefusedError):
            return None


def send_tcp(packet):
    try:
        with socket.socket() as client:
            client.bind((CLIENT, 0))
            client.settimeout(TIMEOUT)
            client.connect(HIJACK)
            client.sendall(struct.pack("!H", len(packet)) + packet)
            with client.makefile("rb") as stream:
                header = stream.read(2)
                if len(header) < 2:
                    return None
                return stream.read(struct.unpack("!H", header)[0])
    except OSError:
        return None


def run_cases(binary):
    import run

    for arguments in (
        ("ip", "link", "set", "lo", "up"),
        ("ip", "link", "add", "d0", "type", "dummy"),
        ("ip", "link", "set", "d0", "up"),
        *(("ip", "addr", "add", f"{address}/24", "dev", "d0") for address in (PROXY, CLIENT, ORIGIN)),
        ("ip", "route", "add", "default", "dev", "d0"),
        ("ip", "rule", "add", "from", f"{CLIENT}/32", "lookup", "101"),
    ):
        command(*arguments)
    results = {}
    for mode in ("redir-host", "fake-ip"):
        FLAKY.clear()
        upstream = Upstream()
        try:
            mixed, = available_ports(1)
            config = {
                "mixed-port": mixed,
                "log-level": "silent",
                "hosts": {"h.test": "1.2.3.4"},
                "tun": {
                    "enable": True, "device": DEVICE, "stack": "gvisor", "auto-route": False,
                    "auto-detect-interface": False, "dns-hijack": ["any:53"],
                },
                "dns": {
                    "enable": True, "ipv6": True, "enhanced-mode": mode,
                    "nameserver": [f"udp://{LOOPBACK}:{upstream.port}"],
                },
                "rules": ["MATCH,DIRECT"],
            }
            with run.running_service(binary, json.dumps(config), mixed):
                wait_for_device()
                command("ip", "route", "replace", "192.0.2.0/24", "dev", DEVICE, "table", "101")
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and not send_udp(q("warm.test", 1)):
                    pass
                for name in ("fake1.test", "fake2.test", "fake3.test"):
                    send_udp(q(name, 1))
                for label, make in CASES:
                    packet = make()
                    for protocol, send in (("udp", send_udp), ("tcp", send_tcp)):
                        upstream.log.clear()
                        response = send(packet)
                        # 仅重发未收到应答且上游也未见的首次反查。保留两次发送的全部上游记录。
                        if protocol == "udp" and label in ("ptr", "ptr6") and response is None and not upstream.log:
                            print(f"{binary}: {mode} {label} UDP unanswered, retrying once", file=sys.stderr)
                            response = send(packet)
                        time.sleep(0.3 if label.startswith("flaky") else 0.05)
                        results[f"tun-dns-wire-{mode}-{label}/{protocol}"] = {
                            "response": _ttl_shape(parse(response)),
                            "upstream": list(upstream.log),
                        }
        finally:
            upstream.close()
    return results


if __name__ == "__main__":
    print(json.dumps(run_cases(sys.argv[1])))
