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


def send_udp(packet, timeout=TIMEOUT):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((CLIENT, 0))
        client.settimeout(timeout)
        client.connect(HIJACK)
        client.send(packet)
        try:
            return client.recv(65535)
        except (TimeoutError, ConnectionRefusedError):
            return None


def send_tcp(packet, timeout=TIMEOUT, *, source_port=0):
    try:
        with socket.socket() as client:
            client.bind((CLIENT, source_port))
            client.settimeout(timeout)
            client.connect(HIJACK)
            client.sendall(struct.pack("!H", len(packet)) + packet)
            with client.makefile("rb") as stream:
                header = stream.read(2)
                if len(header) < 2:
                    if source_port and header:
                        raise EOFError("incomplete DNS/TCP length prefix")
                    return None
                return stream.read(struct.unpack("!H", header)[0])
    except OSError as error:
        if source_port:
            error.add_note(f"DNS/TCP source port reuse: {source_port}")
            raise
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
            reuse_port = 0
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
                    if label == "q-badptr":
                        reuse_port, = available_ports(1, udp=False)
                    for protocol, send in (("udp", send_udp), ("tcp", send_tcp)):
                        upstream.log.clear()
                        # q-badptr 由服务端先关闭。同一源端口应能在旧连接的 TIME_WAIT 内重新建连。
                        if protocol == "tcp" and reuse_port and label in ("q-badptr", "https-ad"):
                            response = send_tcp(packet, source_port=reuse_port)
                        else:
                            # 首次反查可能延迟数秒才到上游，等待同一请求，避免将记录算到下一项。
                            response = send(packet, timeout=7 if label in ("ptr", "ptr6") else TIMEOUT)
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
