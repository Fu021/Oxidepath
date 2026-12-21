"""`dhcp://网卡` DNS 上游：经 DHCPv4 DISCOVER 获取 DNS 服务器后再查询。

脚本在 `unshare -rn` 中运行。被测程序所在命名空间的 `dhcpc` 通过 veth 连到另一个
网络命名空间的 `dhcps`，后者运行 DHCP 与 DNS 夹具。每个场景重新启动被测程序。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

EXPECTED = Path(__file__).resolve().parent / "dhcp_expected.json"
SERVER, CLIENT, SPARE = "10.77.0.1", "10.77.0.2", "10.77.0.9"
ANSWER = "192.0.2.77"
MAGIC = b"\x63\x82\x53\x63"
SCENARIOS = {
    "single": {"dns": [SERVER]},
    "multiple": {"dns": [SPARE, SERVER]},
    "no-dns-option": {"dns": None},
    "noise": {"dns": [SERVER], "noise": True},
    "silent": {"silent": True},
}


def dhcp_options(payload):
    options, offset = {}, 0
    while offset < len(payload):
        code = payload[offset]
        if code == 255:
            break
        if code == 0:
            offset += 1
            continue
        size = payload[offset + 1]
        options[code] = payload[offset + 2:offset + 2 + size]
        offset += 2 + size
    return options


def offer(request, message_type, dns, *, xid=None):
    header = bytearray(request[:236])
    header[0] = 2
    if xid is not None:
        header[4:8] = xid
    header[16:20] = socket.inet_aton(CLIENT)
    header[20:24] = socket.inet_aton(SERVER)
    options = bytes([53, 1, message_type]) + bytes([54, 4]) + socket.inet_aton(SERVER)
    options += bytes([1, 4]) + socket.inet_aton("255.255.255.0") + bytes([51, 4]) + struct.pack("!I", 3600)
    if dns:
        options += bytes([6, 4 * len(dns)]) + b"".join(map(socket.inet_aton, dns))
    return bytes(header) + MAGIC + options + b"\xff"


def run_fixture(settings, log):
    """在服务端命名空间运行 DHCP 和 DNS 夹具，把观测写入 JSON 行日志。"""
    lock = threading.Lock()

    def record(entry):
        with lock, open(log, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry) + "\n")

    def serve_dns():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((SERVER, 53))
        while True:
            packet, peer = sock.recvfrom(65535)
            name, offset, labels = [], 12, packet[12:]
            while packet[offset]:
                name.append(packet[offset + 1:offset + 1 + packet[offset]].decode())
                offset += 1 + packet[offset]
            qtype, = struct.unpack_from("!H", packet, offset + 1)
            record({"dns": ".".join(name), "type": qtype, "source": peer[0]})
            question = packet[12:offset + 5]
            answer = b"" if qtype != 1 else b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ANSWER)
            header = packet[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1 if answer else 0, 0, 0)
            sock.sendto(header + question + answer, peer)
            del labels

    threading.Thread(target=serve_dns, daemon=True).start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"dhcps")
    sock.bind(("0.0.0.0", 67))
    record({"ready": True})
    while True:
        request, peer = sock.recvfrom(65535)
        if request[236:240] != MAGIC:
            continue
        options = dhcp_options(request[240:])
        record({
            "dhcp": {
                "op": request[0], "htype": request[1], "hlen": request[2],
                "broadcast": bool(struct.unpack_from("!H", request, 10)[0] & 0x8000),
                "chaddr": request[28:28 + request[2]].hex(),
                "ciaddr": socket.inet_ntoa(request[12:16]),
                "type": options.get(53, b"").hex(),
                "requested": sorted(options.get(55, b"")),
                "source": list(peer),
            }
        })
        if settings.get("silent"):
            continue
        target = ("255.255.255.255", 68)
        if settings.get("noise"):
            sock.sendto(offer(request, 2, [SPARE], xid=b"\0\0\0\0"), target)
            sock.sendto(offer(request, 5, [SPARE]), target)
        sock.sendto(offer(request, 2, settings.get("dns")), target)


def network():
    # 子进程不继承标准输出，避免异常退出时占住外层的捕获管道。
    holder = subprocess.Popen(
        ["unshare", "-n", "sleep", "infinity"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(0.2)
    pid = str(holder.pid)

    def ip(*arguments, inside=False):
        prefix = ["nsenter", "-t", pid, "-n"] if inside else []
        subprocess.run([*prefix, "ip", *arguments], check=True)

    ip("link", "set", "lo", "up")
    ip("link", "add", "dhcpc", "type", "veth", "peer", "name", "dhcps")
    ip("link", "add", "noaddr", "type", "dummy")
    ip("link", "set", "noaddr", "up")
    ip("link", "set", "dhcps", "netns", pid)
    ip("addr", "add", f"{CLIENT}/24", "dev", "dhcpc")
    ip("link", "set", "dhcpc", "up")
    # 固定版的广播套接字依赖路由表，主机通常有默认路由。
    ip("route", "add", "default", "via", SERVER, "dev", "dhcpc")
    ip("link", "set", "lo", "up", inside=True)
    ip("addr", "add", f"{SERVER}/24", "dev", "dhcps", inside=True)
    ip("link", "set", "dhcps", "up", inside=True)
    link = json.loads(subprocess.check_output(["ip", "-j", "link", "show", "dhcpc"]))
    return holder, pid, link[0]["address"].replace(":", "")


def start_fixture(pid, settings, log):
    fixture = subprocess.Popen([
        "nsenter", "-t", pid, "-n", sys.executable, "-B", str(Path(__file__).resolve()),
        "--fixture", json.dumps(settings), str(log),
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if log.exists() and "ready" in log.read_text(encoding="utf-8"):
            return fixture
        time.sleep(0.05)
    fixture.kill()
    raise RuntimeError("DHCP fixture did not start")


def entries(log, kind):
    return [entry[kind] if kind == "dhcp" else entry for entry in map(json.loads, log.read_text().splitlines()) if kind in entry]


def query(port, name, timeout):
    from dns_cases import dns_query

    started = time.monotonic()
    try:
        reply = dns_query(port, name, "A", timeout=timeout)
        outcome = {"flags": reply["flags"], "answers": [answer[-1] for answer in reply["answers"]]}
    except TimeoutError:
        outcome = {"timeout": True}
    outcome["seconds"] = round(time.monotonic() - started)
    return outcome


def observe_scenario(binary, pid, mac, name, settings, interface, directory):
    from reload_cases import available_ports
    from run import running_process

    mixed, dns_port = available_ports(2)
    log = directory / f"{name}.jsonl"
    fixture = start_fixture(pid, settings, log)
    contents = (
        "allow-lan: false\nmode: rule\nlog-level: debug\nipv6: false\n"
        f"mixed-port: {mixed}\n"
        f"dns:\n  enable: true\n  listen: 127.0.0.1:{dns_port}\n  ipv6: false\n"
        f"  nameserver: ['dhcp://{interface}']\n"
        "rules:\n  - MATCH,DIRECT\n"
    )
    try:
        with tempfile.TemporaryDirectory() as home, running_process(binary, contents, mixed, directory=Path(home)):
            timeout = 12 if settings.get("silent") else 6
            first = query(dns_port, "first.dhcp.test.", timeout)
            second = query(dns_port, "second.dhcp.test.", timeout)
            time.sleep(0.3)
    finally:
        fixture.kill()
        fixture.wait()
    discovers = entries(log, "dhcp")
    for discover in discovers:
        discover["chaddr-matches"] = discover.pop("chaddr") == mac
        discover["requests-dns"] = 6 in discover.pop("requested")
    return {
        "first": first,
        "second": second,
        "discovers": discovers,
        "dns": [[entry["dns"], entry["source"]] for entry in entries(log, "dns")],
    }


def observe_all(binary):
    from run import check_config

    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        holder, pid, mac = network()
        try:
            for name, settings in SCENARIOS.items():
                results[name] = observe_scenario(binary, pid, mac, name, settings, "dhcpc", directory)
            results["missing-interface"] = observe_scenario(
                binary, pid, mac, "missing-interface", {"dns": [SERVER]}, "absent0", directory
            )
            results["no-ipv4"] = observe_scenario(
                binary, pid, mac, "no-ipv4", {"dns": [SERVER]}, "noaddr", directory
            )
            results["config-check"] = check_config(
                binary, "dns:\n  enable: true\n  nameserver: ['dhcp://absent0', 'dhcp://dhcpc#DIRECT']\n"
            )
        finally:
            holder.kill()
    return results


def exercise(binary):
    """在新的用户和网络命名空间中运行全部场景。"""
    completed = subprocess.run(
        ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), "--inside", str(Path(binary).resolve())],
        capture_output=True, text=True, timeout=600,
    )
    if completed.returncode:
        raise RuntimeError(f"DHCP cases failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite dhcp_expected.json.")
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--fixture", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.fixture:
        run_fixture(json.loads(args.fixture[0]), Path(args.fixture[1]))
        return
    if args.inside:
        print(json.dumps(observe_all(args.inside)))
        return
    if args.observe or args.update:
        from run import install_reference

        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate)
        failures = [name for name, value in expected.items() if actual.get(name) != value]
        for name in failures:
            print(f"{name}: expected {expected[name]}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"dhcp: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
