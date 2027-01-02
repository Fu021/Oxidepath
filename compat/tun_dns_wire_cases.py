"""Replay the DNS listener wire cases through TUN DNS hijacking in an isolated netns."""

import json
import socket
import struct
import sys
import time

from controller_cases import LOOPBACK
from dns_wire_cases import CASES, FLAKY, Upstream, _ttl_shape, padded_query, parse, q
from reload_cases import available_ports
from tun_cases import CLIENT, CLIENT6, DEVICE, ORIGIN, ORIGIN6, PROXY, command, wait_for_device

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


def setup_network():
    for arguments in (
        ("ip", "link", "set", "lo", "up"),
        ("ip", "link", "add", "d0", "type", "dummy"),
        ("ip", "link", "set", "d0", "up"),
        *(("ip", "addr", "add", f"{address}/24", "dev", "d0") for address in (PROXY, CLIENT, ORIGIN)),
        ("ip", "route", "add", "default", "dev", "d0"),
        ("ip", "rule", "add", "from", f"{CLIENT}/32", "lookup", "101"),
    ):
        command(*arguments)


def large_messages(binary):
    """让本机内核按 1500 MTU 分片，验证 TUN 重组、DNS 帧上限和后续小报文。"""
    import run

    for address in (CLIENT6, ORIGIN6):
        command("ip", "-6", "addr", "add", f"{address}/64", "dev", "d0", "nodad")
    for version, address in (("-4", CLIENT), ("-6", CLIENT6)):
        command("ip", version, "rule", "add", "pref", "100", "lookup", "local")
        command("ip", version, "rule", "del", "pref", "0", "lookup", "local")
        command("ip", version, "rule", "add", "pref", "90", "from", address, "lookup", "101")

    def tcp_query(family, source, target, packet):
        with socket.socket(family) as client:
            client.bind((source, 0))
            client.settimeout(3)
            client.connect((target, 53))
            try:
                client.sendall(struct.pack("!H", len(packet)) + packet)
                with client.makefile("rb") as stream:
                    size = stream.read(2)
                    return stream.read(struct.unpack("!H", size)[0]) if size else None
            except (BrokenPipeError, ConnectionResetError):
                return None

    def answer(data):
        if data is None:
            return None
        response = parse(data)
        return [struct.unpack_from("!H", data)[0], response["flags"], response["len"],
                response["counts"], [row[5] for row in response["rr"] if row[0] == "an"]]

    results = {}
    upstream = Upstream()
    try:
        mixed, = available_ports(1, udp=True)
        config = {
            "mixed-port": mixed, "ipv6": True, "log-level": "silent",
            "tun": {"enable": True, "device": DEVICE, "stack": "gvisor", "mtu": 1500,
                    "auto-route": False, "auto-detect-interface": False, "dns-hijack": ["any:53"],
                    "inet6-address": ["fdfe:dcba:9876::1/126"]},
            "dns": {"enable": True, "ipv6": True, "nameserver": [f"tcp://{LOOPBACK}:{upstream.port}"]},
            "rules": ["MATCH,DIRECT"],
        }
        with run.running_service(binary, json.dumps(config), mixed):
            wait_for_device()
            for family, source, target, host, version in (
                (socket.AF_INET, CLIENT, HIJACK[0], ORIGIN, 4),
                (socket.AF_INET6, CLIENT6, "2001:db8::53", ORIGIN6, 6),
            ):
                for addr in (target, host):
                    command("ip", f"-{version}", "route", "replace", addr, "dev", DEVICE, "table", "101")
                prefix = f"tun-large-v{version}"
                with socket.socket(family, socket.SOCK_DGRAM) as client:
                    client.settimeout(3)
                    client.bind((source, 0))
                    client.connect((target, 53))
                    for size in (512, 4096, 16384, 16385, 20000, 513):
                        packet = padded_query(size)
                        results[f"{prefix}-tcp-{size}"] = answer(tcp_query(family, source, target, packet))
                        client.send(packet)
                        results[f"{prefix}-udp-{size}"] = answer(client.recv(65535))
                with socket.socket(family, socket.SOCK_DGRAM) as client, \
                        socket.socket(family, socket.SOCK_DGRAM) as origin:
                    client.settimeout(3)
                    origin.settimeout(3)
                    origin.bind((host, 0))
                    client.bind((source, 0))
                    client.connect(origin.getsockname())
                    for size in (1452, 1628, 8192, 16384, 20000, 512):
                        sent = bytes(i % 251 for i in range(size))
                        client.send(sent)
                        data, peer = origin.recvfrom(65535)
                        assert peer[:2] != client.getsockname()[:2], "bypassed TUN"
                        # 固定版的直连回包缓冲上限是 16 KiB。上行单独核对超过它的报文。
                        origin.sendto(data[:16384], peer)
                        results[f"{prefix}-direct-{size}"] = (
                            data == sent and client.recv(65535) == sent[:16384]
                        )
    finally:
        upstream.close()
    return results


def run_cases(binary):
    import run

    setup_network()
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
    results.update(large_messages(binary))
    return results


if __name__ == "__main__":
    print(json.dumps(run_cases(sys.argv[1])))
