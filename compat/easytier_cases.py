"""EasyTier outbound: option validation at load and an overlay reached through a real peer.

The peer is the official easytier-core release pinned in easytier_reference.json. It runs with
a TUN device inside `unshare -rn`, exposing its overlay address, hostname and a subnet proxy for
192.0.2.10 on a dummy link, so traffic never leaves the namespace.
"""

from contextlib import contextmanager
import json
from pathlib import Path
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

from assets import cached_archive, verify_archive
from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller

ROOT = Path(__file__).resolve().parent
NETWORK = {"network-name": "n1", "network-secret": "s1"}
PEER_IP = "10.144.0.1"
SELF_IP = "10.144.0.2"
SUBNET_IP = "192.0.2.10"
WARMUP = 60


def node(**options):
    return {"name": "et", "type": "easytier", **NETWORK, "peers": ["tcp://127.0.0.1:11010"]} | options


def config_text(proxy, extra=None):
    return json.dumps({"proxies": [proxy], "rules": ["MATCH,DIRECT"]} | (extra or {}))


def exercise_easytier_config(binary):
    import run

    peers = {
        "empty": "",
        "missing-scheme": ":x",
        "bad-port": "tcp://h:x",
        "unclosed-bracket": "tcp://[::1",
        "host-space": "tcp://a b:1",
        "host-low-escape": "tcp://h%41:1",
        "colon-segment": "a:b/c",
        "bare-host-port": "1.2.3.4:1",
        "bracket-ipv4": "tcp://[1.2.3.4]:1",
        "bracket-name": "tcp://[zz]:1",
        "inner-bracket": "tcp://a[b]:1",
        "bad-userinfo": "tcp://u^v@h:1",
        "bad-path-escape": "tcp://h:1/%zz",
        "bad-fragment": "tcp://h:1#%zz",
        "bad-key-escape": "tcp://h:1?peer-public-key=%zz",
        "bad-query-escape": "tcp://h:1?x=%zz",
        "opaque": "tcp:opaque",
        "relative": "h",
        "control": "tcp://h:1/\x7f",
        "ipv6": "udp://[::1]:1",
        "key-with-secure-mode": "tcp://h:1?peer-public-key=k",
    }
    cases = {f"peer-{label}": node(peers=[value]) for label, value in peers.items()}
    cases |= {
        "minimal": node(),
        "missing-network-name": node(**{"network-name": None}),
        "blank-network-name": node(**{"network-name": "  "}),
        "no-listener-with-listeners": node(**{"no-listener": True, "listeners": ["tcp://0.0.0.0:1"]}),
        "no-peers-no-listeners": node(peers=[]),
        "no-peers-default-listener": node(peers=[], **{"no-listener": False}),
        "no-peers-explicit-listener": node(peers=[], listeners=["tcp://127.0.0.1:1"]),
        "no-listener-null": node(**{"no-listener": None}),
        "public-key-only": node(**{"local-public-key": "k"}),
        "secure-off-with-private-key": node(**{"secure-mode": False, "local-private-key": "k"}),
        "secure-off-with-peer-key": node(**{"secure-mode": False}, peers=["tcp://h:1?peer_public_key=k"]),
        "secure-on-with-keys": node(**{"secure-mode": True, "local-private-key": "a", "local-public-key": "b"}),
        "state-dir-absolute": node(**{"state-dir": "/etc/easytier"}),
        "state-dir-parent": node(**{"state-dir": "../easytier"}),
        "state-dir-relative": node(**{"state-dir": "state/et"}),
        "name-escapes-home": node(name="../../et"),
        "mtu-text": node(mtu="1300"),
        "mtu-invalid": node(mtu="large"),
        "flag-text": node(**{"no-listener": "yes"}),
        "flag-integer": node(**{"enable-encryption": 0}),
        "ipv4-invalid": node(ipv4="not-an-address"),
        "dhcp-and-ipv4": node(dhcp=True, ipv4="10.144.0.9/24"),
        "unknown-option": node(**{"no-such-option": 1}),
    }
    results = {
        f"easytier-config-{label}": run.check_config(binary, config_text(proxy))
        for label, proxy in cases.items()
    }
    nameservers = {
        "dns-easytier": "easytier://et",
        "dns-et": "et://et",
        "dns-missing-name": "easytier://",
        "dns-unknown-proxy": "easytier://other",
    }
    for label, server in nameservers.items():
        dns = {"enable": True, "nameserver": [server]}
        results[f"easytier-config-{label}"] = run.check_config(binary, config_text(node(), {"dns": dns}))
    return results


def peer_archive():
    """The pinned EasyTier release archive, cached in .cache/easytier and verified."""
    lock = json.loads((ROOT / "easytier_reference.json").read_text(encoding="utf-8"))
    machine = f"{platform.system().lower()}-{platform.machine().lower()}"
    asset = lock["assets"].get(machine)
    if asset is None:
        raise ValueError(f"No locked EasyTier asset for {machine}")
    base = f"https://github.com/{lock['repository']}/releases/download/{lock['version']}"
    archive = cached_archive(ROOT.parent / ".cache" / "easytier", asset["name"], f"{base}/{asset['name']}", asset["sha256"])
    verify_archive(archive, asset["sha256"])
    return archive


def install_peer(directory):
    lock = json.loads((ROOT / "easytier_reference.json").read_text(encoding="utf-8"))
    archive = peer_archive()
    binary = directory / "easytier-core"
    with zipfile.ZipFile(archive) as bundle:
        member = next(name for name in bundle.namelist() if name.endswith("/easytier-core"))
        with bundle.open(member) as source, binary.open("wb") as target:
            shutil.copyfileobj(source, target)
    binary.chmod(0o700)
    version = subprocess.check_output([binary, "--version"], text=True, timeout=10).split()
    if version[:1] != ["easytier-core"] or not version[1].startswith(lock["core_version"]):
        raise ValueError(f"Unexpected EasyTier peer version: {' '.join(version)}")
    return binary


def exercise_easytier(binary):
    # 网络命名空间内无法下载，先在外部缓存发行包。
    peer_archive()
    command = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), str(Path(binary).resolve())]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=600)
    if completed.returncode:
        raise RuntimeError(f"EasyTier cases failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


@contextmanager
def echo_servers():
    tcp = socket.socket()
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("0.0.0.0", 0))
    tcp.listen()
    port = tcp.getsockname()[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", port))

    def serve_tcp():
        while True:
            try:
                client, _ = tcp.accept()
            except OSError:
                return

            def echo(client=client):
                with client:
                    while data := client.recv(4096):
                        client.sendall(data)

            threading.Thread(target=echo, daemon=True).start()

    def serve_udp():
        while True:
            try:
                data, peer = udp.recvfrom(65535)
            except OSError:
                return
            udp.sendto(b"echo:" + data, peer)

    threading.Thread(target=serve_tcp, daemon=True).start()
    threading.Thread(target=serve_udp, daemon=True).start()
    try:
        yield port
    finally:
        tcp.close()
        udp.close()


def socks_address(host, port):
    try:
        return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    except OSError:
        pass
    try:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port)
    except OSError:
        encoded = host.encode()
        return b"\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port)


def tcp_echo(proxy, host, port, timeout=8):
    """SOCKS5 CONNECT, then one echo round trip; `None` when no reply arrives."""
    with socket.create_connection((LOOPBACK, proxy), timeout=timeout) as client:
        client.sendall(b"\x05\x01\x00")
        if client.recv(2) != b"\x05\x00":
            return {"greeting": False}
        client.sendall(b"\x05\x01\x00" + socks_address(host, port))
        reply = client.recv(4)
        if len(reply) < 2:
            return {"reply": None, "echo": False}
        rest = {1: 6, 4: 18}.get(reply[3], 0) if len(reply) == 4 else 0
        client.recv(rest)
        if reply[1]:
            return {"reply": reply[1], "echo": False}
        try:
            client.sendall(b"overlay-ping")
            data = b""
            while len(data) < 12 and (chunk := client.recv(64)):
                data += chunk
        except OSError:
            data = b""
        return {"reply": reply[1], "echo": data == b"overlay-ping"}


def udp_echo(proxy, host, port, timeout=5):
    with socket.create_connection((LOOPBACK, proxy), timeout=timeout) as control, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        control.sendall(b"\x05\x01\x00")
        control.recv(2)
        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = control.recv(10)
        relay = (socket.inet_ntoa(reply[4:8]), struct.unpack("!H", reply[8:10])[0])
        client.bind((LOOPBACK, 0))
        client.settimeout(timeout)
        try:
            client.sendto(b"\x00\x00\x00" + socks_address(host, port) + b"datagram", relay)
            data, _ = client.recvfrom(65535)
        except OSError:
            return {"echo": False}
        header_length = {1: 10, 4: 22}.get(data[3], 7 + data[4] if len(data) > 4 else 0)
        source = data[3:header_length]
        source_ip = socket.inet_ntoa(source[1:5]) if source[:1] == b"\x01" else source.hex()
        return {"echo": data[header_length:] == b"echo:datagram", "source": source_ip}


def wire_name(name):
    return b"".join(bytes([len(part)]) + part.encode() for part in name.rstrip(".").split(".")) + b"\x00"


def read_name(packet, offset):
    labels = []
    while True:
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack_from("!H", packet, offset)[0] & 0x3FFF
            name, _ = read_name(packet, pointer)
            labels.append(name.rstrip("."))
            return ".".join(label for label in labels if label) + ".", offset + 2
        offset += 1
        if length == 0:
            return ".".join(labels) + ".", offset
        labels.append(packet[offset:offset + length].decode())
        offset += length


def dns_query(port, name, qtype, timeout=8):
    packet = struct.pack("!6H", 0x2468, 0x0100, 1, 0, 0, 0) + wire_name(name) + struct.pack("!HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.sendto(packet, (LOOPBACK, port))
        try:
            response = client.recv(65535)
        except TimeoutError:
            return {"timeout": True}
    _, flags, questions, answers, _, _ = struct.unpack_from("!6H", response)
    offset = 12
    for _ in range(questions):
        _, offset = read_name(response, offset)
        offset += 4
    records = []
    for _ in range(answers):
        owner, offset = read_name(response, offset)
        kind, klass, ttl, size = struct.unpack_from("!HHIH", response, offset)
        offset += 10
        if kind == 1:
            value = socket.inet_ntoa(response[offset:offset + size])
        elif kind == 12:
            value, _ = read_name(response, offset)
        else:
            value = response[offset:offset + size].hex()
        records.append([owner, kind, klass, ttl, value])
        offset += size
    return {
        "rcode": flags & 0xF,
        "aa": bool(flags & 0x0400),
        "ra": bool(flags & 0x0080),
        "answers": records,
    }


@contextmanager
def peer_process(peer, directory, port):
    log = (directory / "peer.log").open("w", encoding="utf-8")
    process = subprocess.Popen(
        [peer, "-i", f"{PEER_IP}/24", "--network-name", NETWORK["network-name"],
         "--network-secret", NETWORK["network-secret"], "-l", f"tcp://127.0.0.1:{port}",
         "-l", f"udp://127.0.0.1:{port}", "-n", f"{SUBNET_IP}/32", "--hostname", "peer-a", "--rpc-portal", "0"],
        cwd=directory, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
    )
    try:
        yield
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        log.close()


def prepare_links():
    for command in ("ip link set lo up", "ip link add d0 type dummy",
                    f"ip addr add {SUBNET_IP}/24 dev d0", "ip link set d0 up"):
        subprocess.run(command.split(), check=True)


def observe(binary):
    import run

    prepare_links()
    results = {}
    with tempfile.TemporaryDirectory() as temporary, echo_servers() as echo:
        directory = Path(temporary)
        peer = install_peer(directory)
        listen, mixed, dns, controller = available_ports(4)
        with peer_process(peer, directory, listen):
            config = {
                "mixed-port": mixed,
                "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "dns": {"enable": True, "listen": f"{LOOPBACK}:{dns}", "ipv6": False,
                        "default-nameserver": ["127.0.0.1:9"], "nameserver": ["easytier://et"]},
                "proxies": [{"name": "et", "type": "easytier", **NETWORK, "ipv4": f"{SELF_IP}/24",
                             "hostname": "me", "peers": [f"tcp://127.0.0.1:{listen}"], "udp": True}],
                "rules": ["MATCH,et"],
            }
            with run.running_service(binary, json.dumps(config), mixed):
                wait_for_controller(controller)
                deadline = time.monotonic() + WARMUP
                while not tcp_echo(mixed, SUBNET_IP, echo).get("echo"):
                    if time.monotonic() > deadline:
                        raise RuntimeError("EasyTier overlay did not come up")
                    time.sleep(0.5)
                deadline = time.monotonic() + WARMUP
                while not tcp_echo(mixed, "peer-a", echo).get("echo"):
                    if time.monotonic() > deadline:
                        raise RuntimeError("EasyTier peer route did not appear")
                    time.sleep(0.5)
                for label, host in {
                    "subnet": SUBNET_IP,
                    "overlay-ip": PEER_IP,
                    "hostname": "peer-a",
                    "zone-name": "peer-a.et.net",
                    "uppercase-fqdn": "PEER-A.ET.NET.",
                    "unknown-zone-name": "missing.et.net",
                    "ipv6-literal": "::1",
                    "unresolvable": "unresolvable.invalid",
                }.items():
                    results[f"easytier-tcp-{label}"] = tcp_echo(mixed, host, echo)
                for label, host in {"subnet": SUBNET_IP, "overlay-ip": PEER_IP, "hostname": "peer-a"}.items():
                    outcome = {"echo": False}
                    for _ in range(5):
                        outcome = udp_echo(mixed, host, echo)
                        if outcome["echo"]:
                            break
                    results[f"easytier-udp-{label}"] = outcome
                for label, (name, qtype) in {
                    "a-hostname": ("peer-a", 1),
                    "a-zone-name": ("Peer-A.et.net", 1),
                    "a-self": ("me.et.net", 1),
                    "a-unknown": ("missing.et.net", 1),
                    "a-outside-zone": ("example.com", 1),
                    "aaaa-hostname": ("peer-a.et.net", 28),
                    "txt-hostname": ("peer-a.et.net", 16),
                    "ptr-peer": ("1.0.144.10.in-addr.arpa", 12),
                    "ptr-self": ("2.0.144.10.in-addr.arpa", 12),
                    "ptr-unknown": ("9.0.144.10.in-addr.arpa", 12),
                    "ptr-malformed": ("0.144.10.in-addr.arpa", 12),
                }.items():
                    results[f"easytier-dns-{label}"] = dns_query(dns, name, qtype)
                view = request(controller, "/proxies/et")
                body = view.get("body", {})
                results["easytier-proxy-view"] = {
                    "status": view["status"],
                    "type": body.get("type"),
                    "udp": body.get("udp"),
                }
    return results


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    print(json.dumps(observe(sys.argv[1]), sort_keys=True))
