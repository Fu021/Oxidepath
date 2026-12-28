"""ZeroTier against real nodes: UDP ports, the TCP relay, direct paths, remote traces and network rules.

Every scenario runs in its own network namespace against the official zerotier-one, which acts as
root, controller and first member. The root owns a public address on a dummy link because neither
implementation relays packets for private or loopback endpoints.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import hmac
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

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from controller_cases import LOOPBACK, request
from easytier_cases import echo_servers
from reload_cases import available_ports, wait_for_controller
import zerotier_cases as base

PUBLIC_IP = "45.32.1.1"
SECOND_IP = "45.32.1.2"
DISTANT_IP = "45.32.1.3"
OTHER_IP, THIRD_IP = "10.147.20.3", "10.147.20.4"
IDENTITY = base.IDENTITY_A
ADDRESS = IDENTITY.split(":")[0]
SCENARIOS = ("ports", "relay-force", "relay-auto", "trace", "direct", "rules", "moon")


class Relay:
    """The public TCP relay: pseudo-TLS records on one side, plain UDP on the other."""

    def __init__(self, rewrite=None):
        self.rewrite = rewrite or (lambda address: address)
        self.hello, self.opened, self.closed, self.relayed = None, [], [], 0
        self.listener = socket.create_server((LOOPBACK, 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            self.opened.append(time.monotonic())
            threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    @staticmethod
    def read(reader, length):
        try:
            return reader.read(length)
        except OSError:
            return b""

    def serve(self, client):
        origins = {}
        with client, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, client.makefile("rb") as reader:
            udp.bind(("0.0.0.0", 0))

            def replies():
                while True:
                    try:
                        data, source = udp.recvfrom(65535)
                        source = origins.get(source, source)
                        body = b"\x04" + socket.inet_aton(source[0]) + struct.pack("!H", source[1]) + data
                        client.sendall(b"\x17\x03\x03" + struct.pack("!H", len(body)) + body)
                    except OSError:
                        return

            threading.Thread(target=replies, daemon=True).start()
            while len(header := self.read(reader, 5)) == 5:
                body = self.read(reader, struct.unpack("!H", header[3:])[0])
                if len(body) == 4:
                    self.hello = (header + body).hex()
                    continue
                target = (socket.inet_ntoa(body[1:5]), struct.unpack("!H", body[5:7])[0])
                origins[self.rewrite(target)] = target
                self.relayed += 1
                udp.sendto(body[7:], self.rewrite(target))
        self.closed.append(time.monotonic())


def udp_ports(process):
    """Wildcard UDP sockets of the tested program as (family, port)."""
    listing = subprocess.run(["ss", "-uanpH"], capture_output=True, text=True, check=True).stdout
    sockets = set()
    for line in listing.splitlines():
        fields = line.split()
        if f"pid={process.pid}," not in line or not fields[4].endswith(":*"):
            continue
        address, port = fields[3].rsplit(":", 1)
        sockets.add(("ipv6" if ":" in address or address == "*" else "ipv4", int(port)))
    return sockets


@contextmanager
def setting(binary, endpoint_port=9993, link="type dummy", endpoint_ip=PUBLIC_IP, **options):
    """Yields a running tested program together with its zerotier-one."""
    base.ROOT_IP = PUBLIC_IP
    for command in ("ip link set lo up", f"ip link add d0 {link}",
                    f"ip addr add {PUBLIC_IP}/24 dev d0", "ip link set d0 up"):
        subprocess.run(command.split(), check=True)
    with tempfile.TemporaryDirectory() as temporary, echo_servers() as echo:
        directory = Path(temporary)
        with base.zerotier_node(directory) as (controller, network, _):
            controller.authorize(network, ADDRESS, base.SELF_IP)
            public = (directory / "zt-home/identity.public").read_text().strip()
            planet = base.world(public, [(endpoint_ip, endpoint_port)])

            @contextmanager
            def program(service=None, **extra):
                import run

                mixed, api = available_ports(2)
                config = base.proxy_config(
                    mixed, api, network, **{"identity-secret": IDENTITY, "udp": True} | options | extra
                )
                config["dns"] = {"enable": False}
                with run.running_process(binary, json.dumps(config), mixed, files={"planet.bin": planet},
                                         directory=service) as (_, program.process):
                    wait_for_controller(api)
                    yield mixed

            yield program, controller, network, directory, echo


def reach(mixed, echo, timeout):
    deadline = time.monotonic() + timeout
    while not (result := base.http_connect(mixed, base.PEER_IP, echo, timeout=6)["echo"]):
        if time.monotonic() > deadline:
            break
        time.sleep(0.3)
    return result


def observe_ports(binary):
    results = {}
    with setting(binary) as (program, _, _, _, echo):
        primary, secondary = available_ports(2)
        labels = {0: "automatic", primary: "primary", secondary: "secondary"}
        for label, options in {
            "fixed": {"primary-port": primary, "secondary-port": secondary},
            "single": {"primary-port": primary, "secondary-port": -1},
            "automatic": {},
            "low-bandwidth": {"primary-port": primary, "low-bandwidth": True},
            "encrypted-hello": {"primary-port": primary, "encrypted-hello": True},
        }.items():
            with program(**options) as mixed:
                echoed = reach(mixed, echo, 40)
                sockets = udp_ports(program.process)
                results[label] = {"echo": echoed, "sockets": sorted(
                    [family, labels.get(port, "automatic")] for family, port in sockets if port != mixed)}
        # 主端口被占用时改用按地址建立的套接字，仍能连上。
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy, \
                socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as busy6:
            busy.bind(("0.0.0.0", primary))
            busy6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            busy6.bind(("::", primary))
            with program(**{"primary-port": primary, "secondary-port": -1}) as mixed:
                results["occupied"] = {"echo": reach(mixed, echo, 40)}
    return results


def observe_relay_force(binary):
    relay = Relay()
    options = {"tcp-fallback-mode": "force", "tcp-fallback-relay": f"{LOOPBACK}:{relay.port}"}
    with setting(binary, **options) as (program, _, _, _, echo), program() as mixed:
        echoed = reach(mixed, echo, 40)
        return {
            "echo": echoed, "hello": relay.hello, "relayed": relay.relayed > 0, "connections": len(relay.opened),
            "sockets": len([port for _, port in udp_ports(program.process) if port != mixed]),
        }


def observe_relay_auto(binary):
    """No UDP answers at the planet endpoint for a minute; the relay takes over until UDP recovers."""
    planet_port = 9994
    relay = Relay(lambda address: (address[0], 9993) if address[1] == planet_port else address)
    options = {"tcp-fallback-relay": f"{LOOPBACK}:{relay.port}"}
    with setting(binary, planet_port, **options) as (program, _, _, _, echo), program() as mixed:
        started = time.monotonic()
        base.http_connect(mixed, base.PEER_IP, echo, timeout=6)
        early = len(relay.opened)
        echoed = reach(mixed, echo, 90)
        delay = relay.opened[0] - started if relay.opened else None
        # 恢复 UDP：把 9994 转发到根节点的真实端口。
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as front, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as back:
            front.bind((PUBLIC_IP, planet_port))
            back.bind(("0.0.0.0", 0))
            client = []

            def forward():
                try:
                    while True:
                        data, source = front.recvfrom(65535)
                        client[:] = [source]
                        back.sendto(data, (PUBLIC_IP, 9993))
                except OSError:
                    pass

            def backward():
                try:
                    while True:
                        front.sendto(back.recv(65535), client[0])
                except OSError:
                    pass

            for target in (forward, backward):
                threading.Thread(target=target, daemon=True).start()
            deadline = time.monotonic() + 30
            while not relay.closed and time.monotonic() < deadline:
                base.http_connect(mixed, base.PEER_IP, echo, timeout=6)
                time.sleep(0.5)
            recovered = reach(mixed, echo, 10)
        return {
            "early": early, "echo": echoed, "after-a-minute": delay is not None and 55 <= delay <= 80,
            "closed-on-recovery": bool(relay.closed), "recovered": recovered,
        }


class Traces:
    """Decrypts the remote traces the tested node sends to the root, whose secret the test knows."""

    def __init__(self, secret, root):
        self.root, self.events = int(root, 16).to_bytes(5, "big"), []
        private = X25519PrivateKey.from_private_bytes(bytes.fromhex(secret.strip().split(":")[3])[:32])
        public = X25519PublicKey.from_public_bytes(bytes.fromhex(IDENTITY.split(":")[2])[:32])
        key = hashlib.sha512(private.exchange(public)).digest()[:48]
        self.key = hmac.digest(key, b"\0\0\0\0ZT1\0\0" + struct.pack("!I", 384), "sha384")[:32]
        self.capture = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
        self.capture.bind(("lo", 0))
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            data, link = self.capture.recvfrom(65535)
            if link[2] == socket.PACKET_OUTGOING or data[9] != socket.IPPROTO_UDP:
                continue
            packet = data[(data[0] & 15) * 4 + 8:]
            # 只看由被测节点发往根节点、用 AES-GMAC-SIV 加密的完整报文。
            if len(packet) < 28 or packet[8:18] != self.root + bytes.fromhex(ADDRESS) or packet[18] >> 3 & 7 != 3:
                continue
            counter = bytearray(packet[:8] + packet[19:27])
            counter[12] &= 0x7F
            plain = Cipher(algorithms.AES(self.key), modes.CTR(bytes(counter))).decryptor().update(packet[27:])
            if plain[0] & 0x1F == 0x15:
                body = expand(plain[1:]) if plain[0] & 0x80 else plain[1:]
                self.events.extend(dict(line.split("=", 1) for line in item.decode("latin-1").split("\n"))
                                   for item in body.split(b"\0") if item)


def expand(data):
    """LZ4 block decoding; the reference compresses packets, which is optional."""
    out, at = bytearray(), 0

    def length(value):
        nonlocal at
        while value >= 15:
            value += data[at]
            at += 1
            if data[at - 1] != 255:
                break
        return value

    while at < len(data):
        token = data[at]
        at += 1
        literals = length(token >> 4)
        out += data[at:at + literals]
        at += literals
        if at < len(data):
            offset = data[at] | data[at + 1] << 8
            at += 2
            for _ in range(length(token & 15) + 4):
                out.append(out[-offset])
    return bytes(out)


def member_mac(network, address):
    """The Ethernet address a member uses, which depends on the network ID."""
    network, first = int(network, 16), int(network, 16) & 0xFE | 0x02
    value = (0x32 if first == 0x52 else first) << 40 | int(address, 16)
    for index in range(5):
        value ^= (network >> 8 * (index + 1) & 0xFF) << 8 * (4 - index)
    return f"{value:x}"


def observe_trace(binary):
    """Which events reach the target at every level, and the fields they carry."""
    masked = {"packetId", "localSocket", "remotePhyAddr", "localPhyAddr", "frameData", "frameLength"}
    results = {}
    with setting(binary) as (program, controller, network, directory, echo):
        root = controller.call("GET", "/status")["address"]
        traces = Traces((directory / "zt-home/identity.secret").read_text(), root)
        labels = {root: "<root>", network: "<network>", member_mac(network, root): "<root-mac>",
                  member_mac(network, ADDRESS): "<mac>"}
        # 事件中的数值补足前导零，两边都去掉再对应。
        labels = {value.lstrip("0"): label for value, label in labels.items()}
        for level in (0, 10, 20):
            traces.events.clear()
            port = available_ports(1)[0]
            options = {"primary-port": port, "secondary-port": -1,
                       "remote-trace-target": root, "remote-trace-level": level}
            # 对端每 20 秒主动推送一次凭据，恰好推送过就不会拒绝首个数据帧，再连一次才有 2001。
            for _ in range(3):
                with program(**options) as mixed:
                    echoed = reach(mixed, echo, 40)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                        sender.bind((PUBLIC_IP, 0))
                        head = bytes(8) + bytes.fromhex(ADDRESS) + bytes.fromhex(root)
                        stranger = bytes(8) + bytes.fromhex(ADDRESS) + bytes.fromhex("1122334455")
                        # 认证失败、协议版本过旧、身份不完整和过短的报文。
                        for packet in (head + b"\x08" + bytes(40), stranger + bytes(9) + b"\x01\x03" + bytes(60),
                                       stranger + bytes(9) + b"\x01\x0c" + bytes(60), bytes(20)):
                            sender.sendto(packet, (PUBLIC_IP, port))
                    time.sleep(2)
                if not level or any(event["event"] == "2001" for event in traces.events):
                    break
            events = {}
            for event in traces.events:
                fields = {key: "*" if key in masked else labels.get(value.lstrip("0"), value)
                          for key, value in event.items() if key != "event"}
                if fields not in events.setdefault(event["event"], []):
                    events[event["event"]].append(fields)
            results[str(level)] = {"echo": echoed, "events": {
                code: sorted(found, key=json.dumps) for code, found in events.items()}}
    return results


def generate_identity(idtool, home):
    subprocess.run([idtool, "generate", home / "identity.secret", home / "identity.public"], check=True,
                   capture_output=True)
    return (home / "identity.public").read_text().strip()


@contextmanager
def member(namespace, directory, controller, network, ip, prepare=None):
    """Another official node in its own namespace, joined to the network and serving an echo port."""
    home, package = directory / namespace, directory / f"{namespace}-package"
    home.mkdir()
    package.mkdir()
    zerotier, idtool = base.install_node(package)
    address = generate_identity(idtool, home).split(":")[0]
    (home / "authtoken.secret").write_text(base.TOKEN)
    (home / "planet").write_bytes((directory / "zt-home/planet").read_bytes())
    (home / "local.conf").write_text(json.dumps({"settings": {
        "primaryPort": 9995, "portMappingEnabled": False, "allowTcpFallbackRelay": False}}))
    if prepare:
        prepare(idtool, home)
    controller.authorize(network, address, ip)
    process = subprocess.Popen(["ip", "netns", "exec", namespace, zerotier, "-U", home],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def call(path, method="GET", body=None):
        command = ["ip", "netns", "exec", namespace, "curl", "-s", "-X", method, "-H", f"X-ZT1-Auth: {base.TOKEN}",
                   "-d", json.dumps(body or {}), f"http://127.0.0.1:9995{path}"]
        return json.loads(subprocess.run(command, capture_output=True, text=True, timeout=5).stdout or "null")

    server = None
    try:
        base.wait_for(lambda: (call("/status") or {}).get("address"), 30, f"{namespace} node")
        call(f"/network/{network}", "POST")
        base.wait_for(lambda: call(f"/network/{network}").get("assignedAddresses"), 60, f"{namespace} member")
        server = subprocess.Popen(["ip", "netns", "exec", namespace, sys.executable, "-c",
                                   "import socket,threading\n"
                                   "s=socket.create_server(('0.0.0.0',7000))\n"
                                   "def e(c):\n"
                                   "    while d:=c.recv(4096): c.sendall(d)\n"
                                   "while 1: threading.Thread(target=e,args=(s.accept()[0],),daemon=True).start()"])
        yield call
    finally:
        for child in filter(None, (server, process)):
            child.kill()
            child.wait()


def reach_member(mixed, ip, timeout=60):
    deadline = time.monotonic() + timeout
    while not (echoed := base.http_connect(mixed, ip, 7000, timeout=6)["echo"]) and time.monotonic() < deadline:
        time.sleep(0.3)
    return echoed


def observe_direct(binary):
    """A second member in another namespace must end up with a direct path to the tested node."""
    subprocess.run(["ip", "netns", "add", "second"], check=True)
    link = "type veth peer name d1 netns second"
    with setting(binary, link=link) as (program, controller, network, directory, _):
        for command in ("link set lo up", f"addr add {SECOND_IP}/24 dev d1", "link set d1 up"):
            subprocess.run(["ip", "-n", "second", *command.split()], check=True)
        with member("second", directory, controller, network, OTHER_IP) as second:
            port = available_ports(1)[0]
            with program(**{"primary-port": port, "secondary-port": -1}) as mixed:
                echoed = reach_member(mixed, OTHER_IP)

                def direct():
                    base.http_connect(mixed, OTHER_IP, 7000, timeout=6)
                    peer = next((p for p in second("/peer") if p["address"] == ADDRESS), {})
                    return [p["address"] for p in peer.get("paths", []) if p["active"] and not p["expired"]]

                deadline = time.monotonic() + 30
                while not (paths := direct()) and time.monotonic() < deadline:
                    time.sleep(1)
            return {"echo": echoed, "paths": sorted({
                "node" if path == f"{PUBLIC_IP}/{port}" else path for path in paths})}


# 每个方向延迟 100 毫秒的 UDP 转发，使 planet 根明显远于 moon 根。
DISTANT = """
import asyncio, socket, sys
loop, clients = asyncio.new_event_loop(), {}
front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
front.bind((sys.argv[1], 9994))
front.setblocking(False)
def forward():
    data, source = front.recvfrom(65535)
    if source not in clients:
        back = clients[source] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        back.connect((sys.argv[2], 9993))
        loop.add_reader(back, lambda: loop.call_later(0.1, front.sendto, back.recv(65535), source))
    loop.call_later(0.1, clients[source].send, data)
loop.add_reader(front, forward)
loop.run_forever()
"""


class Relays:
    """Which addresses the tested node hands packets to when they are for a member it cannot reach."""

    def __init__(self, member, port):
        self.header, self.port, self.used = bytes.fromhex(member + ADDRESS), port, set()
        self.capture = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            data, _ = self.capture.recvfrom(65535)
            # planet 根再转发的报文端口不同，不算在内。
            if data[9] == socket.IPPROTO_UDP and data[36:46] == self.header \
                    and struct.unpack("!H", data[20:22])[0] == self.port:
                target = socket.inet_ntoa(data[16:20]), struct.unpack("!H", data[22:24])[0]
                # 其余是经根介绍后尝试的直连。
                if relay := {(SECOND_IP, 9995): "moon", (DISTANT_IP, 9994): "planet"}.get(target):
                    self.used.add(relay)


def observe_moon(binary):
    """Packets for a member without a direct path go through the closest root, which is the moon's.

    The moon comes from the cache in an outdated revision, and its seed does not exist: the
    current one must be learned from the root it lists. The pinned mihomo cannot start from
    a seed alone, because it forgets peers that have not sent anything yet.
    """
    for namespace in ("second", "third"):
        subprocess.run(["ip", "netns", "add", namespace], check=True)
    moons = []

    def moon_root(idtool, home):
        template = json.loads(subprocess.run([idtool, "initmoon", home / "identity.public"], check=True,
                                             capture_output=True, text=True).stdout)
        template["roots"][0]["stableEndpoints"] = [f"{SECOND_IP}/9995"]
        (home / "moon.json").write_text(json.dumps(template))
        # 同一签名密钥先后生成两个版本，时间戳不同。
        for _ in range(2):
            subprocess.run([idtool, "genmoon", "moon.json"], check=True, capture_output=True, cwd=home)
            generated = next(home.glob("*.moon"))
            moons.append(generated.read_bytes())
            generated.unlink()
            time.sleep(0.05)
        (home / "moons.d").mkdir()
        (home / "moons.d" / f"{moons[1][1:9].hex()}.moon").write_bytes(moons[1])

    distant = {"endpoint_port": 9994, "endpoint_ip": DISTANT_IP}
    with setting(binary, link="type veth peer name d1 netns second", **distant) as (
            program, controller, network, directory, echo):
        for command in (
            "-n second link set lo up", f"-n second addr add {SECOND_IP}/24 dev d1",
            f"-n second addr add {DISTANT_IP}/24 dev d1", "-n second link set d1 up",
            "-n second link add e0 type veth peer name e1 netns third",
            "-n second addr add 45.32.2.1/24 dev e0", "-n second link set e0 up", "-n third link set lo up",
            "-n third addr add 45.32.2.2/24 dev e1", "-n third link set e1 up",
            "-n third route add default via 45.32.2.1",
        ):
            subprocess.run(["ip", *command.split()], check=True)
        front = subprocess.Popen(["ip", "netns", "exec", "second", sys.executable, "-c", DISTANT,
                                  DISTANT_IP, PUBLIC_IP])

        def through_front(_, home):
            public = (directory / "zt-home/identity.public").read_text().strip()
            (home / "planet").write_bytes(base.world(public, [(DISTANT_IP, 9994)]))

        try:
            with member("second", directory, controller, network, OTHER_IP, moon_root) as second, \
                    member("third", directory, controller, network, THIRD_IP, through_front) as third:
                world, service = moons[1][1:9].hex(), directory / "service"
                service.mkdir()
                port = available_ports(1)[0]
                ports = {"primary-port": port, "secondary-port": -1}
                relays = Relays(third("/status")["address"], port)

                def used(mixed, settled=lambda: True):
                    echoed = reach(mixed, echo, 40)
                    base.wait_for(settled, 40, "current moon")
                    relays.used.clear()
                    deadline = time.monotonic() + 40
                    while not relays.used and time.monotonic() < deadline:
                        base.http_connect(mixed, THIRD_IP, 7000, timeout=6)
                    return {"echo": echoed, "relays": sorted(relays.used)}

                with program(service, **ports) as mixed:
                    without = used(mixed)
                cache = next((service / "zerotier").iterdir()) / "moons.d" / f"{world}.moon"
                cache.parent.mkdir()
                cache.write_bytes(moons[0])
                with program(service, orbit=[{"world": world, "seed": "1122334455"}], **ports) as mixed:
                    # 取得新版本说明已与 moon 的根通信，之后才统计中继。
                    orbiting = used(mixed, lambda: cache.read_bytes() == moons[1])
                    known = any(peer["address"] == ADDRESS for peer in second("/peer"))
                return {"without": without, "orbiting": orbiting | {"known": known}}
        finally:
            front.kill()
            front.wait()


INBOUND, IP_AUTHENTICATED = "8000000000000000", "1000000000000000"


def network_rules(ports):
    """One rule per port; every packet not matched by them is accepted."""
    def drop(port, *matches, direction="DEST", action="ACTION_DROP"):
        return [{"type": f"MATCH_IP_{direction}_PORT_RANGE", "start": ports[port], "end": ports[port]},
                *matches, {"type": action}]

    def characteristic(mask, **flags):
        return {"type": "MATCH_CHARACTERISTICS", "mask": mask, **flags}

    inbound, unauthenticated = characteristic(INBOUND), characteristic(IP_AUTHENTICATED, **{"not": True})
    return [
        # 只由发送方、只由接收方执行的规则分开，才能看出各自是否生效。
        *drop("blocked-outbound", characteristic(INBOUND, **{"not": True})),
        *drop("blocked-inbound", inbound, direction="SOURCE"),
        *drop("tags-differ", {"type": "MATCH_TAGS_DIFFERENCE", "id": 1, "value": 5, "not": True}),
        *drop("tags-close", {"type": "MATCH_TAGS_DIFFERENCE", "id": 2, "value": 5, "not": True}),
        *drop("tag-of-peer", inbound, {"type": "MATCH_TAG_SENDER", "id": 2, "value": 12, "not": True},
              direction="SOURCE"),
        *drop("capability", action="ACTION_BREAK"),
        *drop("no-capability", action="ACTION_BREAK"),
        *drop("owned-address", inbound, unauthenticated),
        *drop("owned-address-of-peer", inbound, unauthenticated, direction="SOURCE"),
        {"type": "ACTION_ACCEPT"},
    ]


def observe_rules(binary):
    names = ("open", "blocked-outbound", "blocked-inbound", "tags-differ", "tags-close", "tag-of-peer",
             "capability", "no-capability", "owned-address", "owned-address-of-peer")
    with setting(binary) as (program, controller, network, _, _):
        servers = [socket.create_server(("0.0.0.0", 0)) for _ in names]
        ports = {name: server.getsockname()[1] for name, server in zip(names, servers)}

        def serve(server):
            while True:
                client, _ = server.accept()
                threading.Thread(target=lambda: client.sendall(client.recv(4096)), daemon=True).start()

        for server in servers:
            threading.Thread(target=serve, args=(server,), daemon=True).start()
        root = controller.call("GET", "/status")["address"]
        for address, tags, capabilities in ((ADDRESS, [[1, 10], [2, 10]], [1]), (root, [[1, 20], [2, 12]], [])):
            controller.call("POST", f"/controller/network/{network}/member/{address}",
                            {"tags": tags, "capabilities": capabilities})
        # 成员的标签先于规则写入，之后签发的配置才不会带着默认标签。
        revision = controller.call("POST", f"/controller/network/{network}", {
            "rules": network_rules(ports),
            "tags": [{"id": 1, "default": 0}, {"id": 2, "default": 0}],
            "capabilities": [{"id": 1, "default": False, "rules": [
                {"type": "MATCH_IP_DEST_PORT_RANGE", "start": ports["capability"], "end": ports["capability"]},
                {"type": "ACTION_ACCEPT"},
            ]}],
        })["revision"]
        # 控制器与根节点同进程，已加入的成员不会立即拿到新标签，重新加入一次。
        controller.call("DELETE", f"/network/{network}")
        controller.call("POST", f"/network/{network}", {})

        def joined():
            state = controller.call("GET", f"/network/{network}")
            return state.get("assignedAddresses") and state["netconfRevision"] >= revision

        base.wait_for(joined, 60, "root member")

        with program() as mixed:
            reach(mixed, ports["open"], 40)

            def probe(name):
                return any(base.http_connect(mixed, base.PEER_IP, ports[name], timeout=4)["echo"] for _ in range(3))

            with ThreadPoolExecutor(len(names)) as pool:
                return dict(zip(names, pool.map(probe, names)))


def exercise_zerotier_transport(binary):
    base.node_package()

    def isolated(scenario):
        command = ["unshare", "-rnm", sys.executable, "-B", __file__, str(Path(binary).resolve()), scenario]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=300)
        if completed.returncode:
            raise RuntimeError(f"ZeroTier {scenario} failed:\n{completed.stdout}\n{completed.stderr}")
        return json.loads(completed.stdout)

    with ThreadPoolExecutor(len(SCENARIOS)) as pool:
        observed = dict(zip(SCENARIOS, pool.map(isolated, SCENARIOS)))
    return {f"zerotier-transport-{name}": result for name, result in observed.items()}


def main(binary, scenario):
    # `ip netns` 需要可写的 /run/netns。
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
    observe = {"ports": observe_ports, "relay-force": observe_relay_force, "relay-auto": observe_relay_auto,
               "trace": observe_trace, "direct": observe_direct, "rules": observe_rules,
               "moon": observe_moon}[scenario]
    print(json.dumps(observe(os.path.abspath(binary)), sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
