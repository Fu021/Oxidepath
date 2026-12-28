"""ZeroTier outbound: option validation at load and a network reached through a real node.

The node is the official zerotier-one package pinned in zerotier_reference.json. Inside
`unshare -rn` it is at once the only planet root, the network controller and a member with a
TUN device, so every packet stays in the namespace.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller

ROOT = Path(__file__).resolve().parent
NETWORK = "8056c2e21c000001"
# 由官方 zerotier-idtool 生成的两组身份。
IDENTITY_A = (
    "ce995ec362:0:0f1bc0a004435ad927c4e559f9a0e8cadc3137cb67b59190af427aaea9e09004058053aa08a4b15f263b557d673210286"
    "531b95e9253fc161976a8bf4ab07b51:231de77dd425860519b00a8e22a4ded13a7fb5db4595e56f4241e5ab9262cfb59760d8812b3cf974"
    "479f3e730fa29da7b51b698be1a5c2ac9afee3054fbdf92f"
)
IDENTITY_B = (
    "88216f49f5:0:6d6138d7332d423ddaccac85578ad2a86c2d1db47a240482b33f9cc904870917d63e64c6607d6fcccd7907cd5376967fa1"
    "c4dccd7ac49ac2f7e998d59323e923:3bb29535bbdfcaaae7b6259dfe822198c150104b466a3e4f05afba3e72bdbf771d4d22d198cc5e2b"
    "1354f4394146b5b190e07734fb00e274644c0485044d5042"
)
ROOT_IP = "10.77.0.1"
PEER_IP = "10.147.20.1"
SELF_IP = "10.147.20.2"
OTHER_IP = "10.147.20.3"
TOKEN = "compat-token"
WARMUP = 60
# 未给出 identity-secret 时，校验配置也会生成身份。尝试次数随机，在慢机器上未优化的构建可能超过默认时限。
IDENTITY_TIMEOUT = 60


def world(public, endpoints, *, kind=1, world_id=0x0C0FFEE, timestamp=1700000000000):
    """Planet or moon bytes; the parser never checks the signature, so it stays zero."""
    address, _, key = public.split(":")[:3]
    root = bytes.fromhex(address) + b"\x00" + bytes.fromhex(key) + b"\x00" + bytes([len(endpoints)])
    for ip, port in endpoints:
        root += b"\x04" + socket.inet_aton(ip) + struct.pack("!H", port)
    data = bytes([kind]) + struct.pack("!QQ", world_id, timestamp) + bytes(64) + bytes(96) + b"\x01" + root
    return data + (b"\x00\x00" if kind == 127 else b"")


def public_of(identity):
    return ":".join(identity.split(":")[:3])


def node(**options):
    return {"name": "zt", "type": "zerotier", "network": NETWORK} | options


def config_text(proxy, extra=None):
    return json.dumps({"proxies": [proxy], "rules": ["MATCH,DIRECT"]} | (extra or {}))


# 固定版拒绝时错误信息中的特征片段。
DIAGNOSTICS = {
    "missing-network": "invalid ZeroTier network ID",
    "network-short": "invalid ZeroTier network ID",
    "network-text": "invalid ZeroTier network ID: encoding/hex: invalid byte: U+007A 'z'",
    "network-zero": "invalid ZeroTier network ID",
    "network-reserved-controller": "invalid ZeroTier network ID",
    "identity-public-only": "ZeroTier identity-secret must contain private keys: ZeroTier identity has no private key",
    "identity-garbage": "parse ZeroTier identity-secret: invalid ZeroTier identity",
    "identity-wrong-address": "validate ZeroTier identity-secret: invalid ZeroTier identity",
    "identity-mismatched-private": "parse ZeroTier identity-secret: invalid ZeroTier identity",
    "identity-type": "parse ZeroTier identity-secret: invalid ZeroTier identity",
    "identity-short-key": "parse ZeroTier identity-secret: invalid ZeroTier identity",
    "identity-reserved-address": "parse ZeroTier identity-secret: invalid ZeroTier identity",
    "mtu-low": "ZeroTier MTU must be between 1280 and 10000",
    "mtu-high": "ZeroTier MTU must be between 1280 and 10000",
    "mtu-negative": "ZeroTier MTU must be between 1280 and 10000",
    "physical-mtu-low": "ZeroTier physical MTU must be between 510 and 10324",
    "physical-mtu-high": "ZeroTier physical MTU must be between 510 and 10324",
    "planet-missing": "read ZeroTier planet: open ",
    "planet-garbage": "parse ZeroTier planet: invalid ZeroTier world",
    "planet-trailing": "parse ZeroTier planet: invalid ZeroTier world",
    "planet-moon": "parse ZeroTier planet: invalid ZeroTier world",
    "planet-no-roots": "parse ZeroTier planet: invalid ZeroTier world",
    "planet-zero-port": "parse ZeroTier planet: invalid ZeroTier world",
    "planet-bad-root": "parse ZeroTier planet: invalid ZeroTier world",
    "planet-outside-home": "not subpath of home directory",
    "orbit-short-world": "ZeroTier orbit world must be a 16-digit hexadecimal ID",
    "orbit-zero-world": "invalid ZeroTier orbit world ID",
    "orbit-text-world": "invalid ZeroTier orbit world ID",
    "orbit-bad-seed": "ZeroTier orbit seed must be a 10-digit node ID",
    "orbit-duplicate": "duplicate ZeroTier orbit world 000000000c0ffee0",
    "fallback-uppercase": "; expected auto, force, or disable",
    "fallback-bogus": "; expected auto, force, or disable",
    "relay-no-port": "invalid ZeroTier TCP fallback relay: address relay.example: missing port in address",
    "relay-no-host": "invalid ZeroTier TCP fallback relay: relay host and port must be non-zero",
    "relay-zero-port": "invalid ZeroTier TCP fallback relay: relay host and port must be non-zero",
    "relay-text-port": "invalid ZeroTier TCP fallback relay: relay host and port must be non-zero",
    "primary-port-negative": "ZeroTier primary port must be between 0 and 65535",
    "primary-port-high": "ZeroTier primary port must be between 0 and 65535",
    "secondary-port-low": "ZeroTier secondary port must be between -1 and 65535",
    "secondary-port-high": "ZeroTier secondary port must be between -1 and 65535",
    "ports-equal": "ZeroTier primary and secondary ports must differ",
    "ip-stack-bogus": "; expected auto, gvisor, or mips",
    "ip-stack-bogus-congestion": "; expected cubic, reno, bbr, or bbr3",
    "trace-target-short": "ZeroTier remote trace target must be a 10-digit node ID",
    "trace-target-reserved": "ZeroTier remote trace target must be a 10-digit node ID",
    "trace-level-high": "ZeroTier remote trace level must be between 0 and 30",
    "dns-remote-invalid": "unsupport scheme: bogus",
    "state-dir-outside-home": "not subpath of home directory",
}


def exercise_zerotier_config(binary):
    import run

    address_a, _, public_a, private_a = IDENTITY_A.split(":")
    address_b, _, public_b, private_b = IDENTITY_B.split(":")
    planet = world(public_of(IDENTITY_A), [(ROOT_IP, 9993)])
    cases = {
        "minimal": (node(), {}),
        "missing-network": (node(network=None), {}),
        "network-short": (node(network="8056c2e21c00000"), {}),
        "network-text": (node(network="8056c2e21c00000z"), {}),
        "network-zero": (node(network="0000000000000000"), {}),
        "network-reserved-controller": (node(network="0000000000000001"), {}),
        "network-ff-controller": (node(network="ffffffffff000001"), {}),
        "network-adhoc": (node(network="ff00160016000000"), {}),
        "network-uppercase": (node(network=NETWORK.upper()), {}),
        "identity": (node(**{"identity-secret": IDENTITY_A}), {}),
        "identity-spaces": (node(**{"identity-secret": f"  {IDENTITY_A}\n"}), {}),
        "identity-public-only": (node(**{"identity-secret": public_of(IDENTITY_A)}), {}),
        "identity-garbage": (node(**{"identity-secret": "nonsense"}), {}),
        "identity-wrong-address": (node(**{"identity-secret": f"{address_b}:0:{public_a}:{private_a}"}), {}),
        "identity-mismatched-private": (node(**{"identity-secret": f"{address_a}:0:{public_a}:{private_b}"}), {}),
        "identity-type": (node(**{"identity-secret": f"{address_a}:1:{public_a}:{private_a}"}), {}),
        "identity-short-key": (node(**{"identity-secret": f"{address_a}:0:{public_a[:-2]}:{private_a}"}), {}),
        "identity-reserved-address": (node(**{"identity-secret": f"ff00000000:0:{public_a}:{private_a}"}), {}),
        "mtu-low": (node(mtu=1279), {}),
        "mtu-min": (node(mtu=1280), {}),
        "mtu-max": (node(mtu=10000), {}),
        "mtu-high": (node(mtu=10001), {}),
        "mtu-negative": (node(mtu=-1), {}),
        "physical-mtu-low": (node(**{"physical-mtu": 509}), {}),
        "physical-mtu-min": (node(**{"physical-mtu": 510}), {}),
        "physical-mtu-max": (node(**{"physical-mtu": 10324}), {}),
        "physical-mtu-high": (node(**{"physical-mtu": 10325}), {}),
        "planet": (node(planet="planet.bin"), {"planet.bin": planet}),
        "planet-missing": (node(planet="absent.bin"), {}),
        "planet-garbage": (node(planet="planet.bin"), {"planet.bin": b"not a planet"}),
        "planet-trailing": (node(planet="planet.bin"), {"planet.bin": planet + b"\x00"}),
        "planet-moon": (node(planet="planet.bin"), {"planet.bin": world(public_of(IDENTITY_A), [(ROOT_IP, 9993)], kind=127)}),
        "planet-no-roots": (node(planet="planet.bin"), {"planet.bin": planet[:1 + 16 + 64 + 96] + b"\x00"}),
        "planet-zero-port": (node(planet="planet.bin"), {"planet.bin": world(public_of(IDENTITY_A), [(ROOT_IP, 0)])}),
        "planet-bad-root": (node(planet="planet.bin"), {"planet.bin": world(f"{address_b}:0:{public_a}", [(ROOT_IP, 9993)])}),
        "planet-outside-home": (node(planet="/etc/hostname"), {}),
        "orbit": (node(orbit=[{"world": "000000000c0ffee0", "seed": address_a}]), {}),
        "orbit-short-world": (node(orbit=[{"world": "c0ffee", "seed": address_a}]), {}),
        "orbit-zero-world": (node(orbit=[{"world": "0000000000000000", "seed": address_a}]), {}),
        "orbit-text-world": (node(orbit=[{"world": "000000000c0ffeeg", "seed": address_a}]), {}),
        "orbit-bad-seed": (node(orbit=[{"world": "000000000c0ffee0", "seed": "ff00000000"}]), {}),
        "orbit-duplicate": (node(orbit=[{"world": "000000000c0ffee0", "seed": address_a},
                                        {"world": "000000000C0FFEE0", "seed": address_b}]), {}),
        "fallback-auto": (node(**{"tcp-fallback-mode": "auto"}), {}),
        "fallback-force": (node(**{"tcp-fallback-mode": "force"}), {}),
        "fallback-disable": (node(**{"tcp-fallback-mode": "disable"}), {}),
        "fallback-uppercase": (node(**{"tcp-fallback-mode": "Force"}), {}),
        "fallback-bogus": (node(**{"tcp-fallback-mode": "sometimes"}), {}),
        "relay": (node(**{"tcp-fallback-relay": "relay.example:443"}), {}),
        "relay-no-port": (node(**{"tcp-fallback-relay": "relay.example"}), {}),
        "relay-no-host": (node(**{"tcp-fallback-relay": ":443"}), {}),
        "relay-zero-port": (node(**{"tcp-fallback-relay": "relay.example:0"}), {}),
        "relay-text-port": (node(**{"tcp-fallback-relay": "relay.example:https"}), {}),
        "relay-ipv6": (node(**{"tcp-fallback-relay": "[2001:db8::1]:443"}), {}),
        "primary-port-negative": (node(**{"primary-port": -1}), {}),
        "primary-port-high": (node(**{"primary-port": 65536}), {}),
        "secondary-port-disabled": (node(**{"secondary-port": -1}), {}),
        "secondary-port-low": (node(**{"secondary-port": -2}), {}),
        "secondary-port-high": (node(**{"secondary-port": 65536}), {}),
        "ports-equal": (node(**{"primary-port": 9994, "secondary-port": 9994}), {}),
        "ports-equal-zero": (node(**{"primary-port": 0, "secondary-port": 0}), {}),
        "ports-equal-disabled": (node(**{"primary-port": 9994, "secondary-port": -1}), {}),
        "ip-stack-gvisor": (node(**{"ip-stack": {"mode": "GVisor"}}), {}),
        "ip-stack-mips": (node(**{"ip-stack": {"mode": "mips", "congestion-controller": "BBR"}}), {}),
        "ip-stack-bogus": (node(**{"ip-stack": {"mode": "lwip"}}), {}),
        "ip-stack-bogus-congestion": (node(**{"ip-stack": {"congestion-controller": "vegas"}}), {}),
        "trace-target": (node(**{"remote-trace-target": address_b}), {}),
        "trace-target-short": (node(**{"remote-trace-target": "88216f49"}), {}),
        "trace-target-reserved": (node(**{"remote-trace-target": "ff216f49f5"}), {}),
        "trace-level-max": (node(**{"remote-trace-level": 30}), {}),
        "trace-level-high": (node(**{"remote-trace-level": 31}), {}),
        "dns-without-remote": (node(dns=["not a server"]), {}),
        "dns-remote": (node(**{"remote-dns-resolve": True}, dns=["10.147.20.1"]), {}),
        "dns-remote-invalid": (node(**{"remote-dns-resolve": True}, dns=["bogus://x"]), {}),
        "state-dir-relative": (node(**{"state-dir": "zt/state"}), {}),
        "state-dir-outside-home": (node(**{"state-dir": "/etc/zerotier"}), {}),
        "flags": (node(udp=True, **{"low-bandwidth": True, "encrypted-hello": True}), {}),
        "dialer-proxy": (node(**{"dialer-proxy": "DIRECT"}), {}),
        "unknown-option": (node(**{"no-such-option": 1}), {}),
    }
    return {
        f"zerotier-config-{label}": run.check_config(
            binary, config_text(proxy), files=files, diagnostic=DIAGNOSTICS.get(label),
            timeout=IDENTITY_TIMEOUT,
        )
        for label, (proxy, files) in cases.items()
    }


def node_package():
    """The pinned Debian package, downloaded once into .cache/zerotier and verified."""
    from assets import cached_archive, verify_archive

    lock = json.loads((ROOT / "zerotier_reference.json").read_text(encoding="utf-8"))
    machine = f"{platform.system().lower()}-{platform.machine().lower()}"
    asset = lock["assets"].get(machine)
    if asset is None:
        raise ValueError(f"No locked zerotier-one package for {machine}")
    url = f"https://{lock['repository']}/pool/main/z/zerotier-one/{asset['name']}"
    package = cached_archive(ROOT.parent / ".cache" / "zerotier", asset["name"], url, asset["sha256"])
    verify_archive(package, asset["sha256"])
    return lock, package


def install_node(directory):
    """Unpack zerotier-one and zerotier-idtool from the pinned Debian package."""
    lock, package = node_package()
    data = package.read_bytes()
    if data[:8] != b"!<arch>\n":
        raise ValueError(f"{package} is not a Debian package")
    offset, payload = 8, None
    while offset < len(data):
        header = data[offset:offset + 60]
        name, size = header[:16].decode().strip().rstrip("/"), int(header[48:58])
        if name.startswith("data.tar"):
            payload = data[offset + 60:offset + 60 + size]
        offset += 60 + size + (size & 1)
    binary = directory / "zerotier-one"
    with tempfile.TemporaryFile() as archive:
        archive.write(payload)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as bundle:
            source = bundle.extractfile("./usr/sbin/zerotier-one")
            binary.write_bytes(source.read())
    binary.chmod(0o700)
    # zerotier-idtool 与 zerotier-cli 是同一程序按名称分派的链接。
    idtool = directory / "zerotier-idtool"
    idtool.symlink_to(binary)
    output = subprocess.run([idtool], capture_output=True, text=True, timeout=10).stdout
    if f"version {lock['version']}" not in output:
        raise ValueError(f"Unexpected zerotier-one version: {output.splitlines()[:1]}")
    return binary, idtool


def exercise_zerotier(binary):
    # 网络命名空间内无法下载，先在外部缓存安装包。
    node_package()
    command = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), str(Path(binary).resolve())]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=900)
    if completed.returncode:
        raise RuntimeError(f"ZeroTier cases failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


class Controller:
    def __init__(self, home):
        self.home = home

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"http://127.0.0.1:9993{path}", data=data, method=method,
                                         headers={"X-ZT1-Auth": TOKEN})
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read() or b"null")

    def authorize(self, network, address, ip):
        self.call("POST", f"/controller/network/{network}/member/{address}",
                  {"authorized": True, "ipAssignments": [ip]})


def wait_for(predicate, timeout, what):
    deadline = time.monotonic() + timeout
    while True:
        try:
            if value := predicate():
                return value
        except (OSError, ValueError):
            pass
        if time.monotonic() > deadline:
            raise RuntimeError(f"Timed out waiting for {what}")
        time.sleep(0.3)


@contextmanager
def zerotier_node(directory):
    zerotier, idtool = install_node(directory)
    home = directory / "zt-home"
    home.mkdir()
    subprocess.run([idtool, "generate", home / "identity.secret", home / "identity.public"],
                   check=True, capture_output=True, timeout=60)
    public = (home / "identity.public").read_text().strip()
    (home / "authtoken.secret").write_text(TOKEN)
    (home / "planet").write_bytes(world(public, [(ROOT_IP, 9993)]))
    (home / "local.conf").write_text(json.dumps({"settings": {
        "primaryPort": 9993, "portMappingEnabled": False, "allowTcpFallbackRelay": False,
    }}))
    log = (directory / "zerotier-one.log").open("w", encoding="utf-8")
    process = subprocess.Popen([zerotier, "-U", home], stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    try:
        controller = Controller(home)
        address = wait_for(lambda: controller.call("GET", "/status")["address"], 30, "zerotier-one API")
        network = controller.call("POST", f"/controller/network/{address}______", {
            "name": "compat", "private": True, "mtu": 2800,
            "ipAssignmentPools": [{"ipRangeStart": "10.147.20.100", "ipRangeEnd": "10.147.20.200"}],
            "routes": [{"target": "10.147.20.0/24"}], "v4AssignMode": {"zt": True},
            "dns": {"domain": "zt.test", "servers": [PEER_IP]},
        })["id"]
        controller.authorize(network, address, PEER_IP)
        controller.call("POST", f"/network/{network}", {})
        wait_for(lambda: controller.call("GET", f"/network/{network}").get("assignedAddresses"), 60, "member address")
        yield controller, network, world(public, [(ROOT_IP, 9993)])
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        log.close()


@contextmanager
def dns_server(address):
    """Answers A queries for svc.zt.test with the peer address and NXDOMAIN otherwise."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, 53))

    def serve():
        while True:
            try:
                query, client = sock.recvfrom(512)
            except OSError:
                return
            offset, labels = 12, []
            while query[offset]:
                labels.append(query[offset + 1:offset + 1 + query[offset]].decode().lower())
                offset += 1 + query[offset]
            qtype = struct.unpack_from("!H", query, offset + 1)[0]
            question = query[12:offset + 5]
            name = ".".join(labels)
            if name == "svc.zt.test" and qtype == 1:
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(PEER_IP)
                header = struct.pack("!6H", struct.unpack_from("!H", query)[0], 0x8180, 1, 1, 0, 0)
            else:
                answer = b""
                rcode = 0 if name == "svc.zt.test" else 3
                header = struct.pack("!6H", struct.unpack_from("!H", query)[0], 0x8180 | rcode, 1, 0, 0, 0)
            sock.sendto(header + question + answer, client)

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield
    finally:
        sock.close()


def http_connect(proxy, host, port, timeout=10):
    """HTTP CONNECT through the mixed port: status, whether the echo works and elapsed seconds."""
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    started = time.monotonic()
    status, echo = None, False
    # 失败的拨号可能以 RST 关闭连接，已收到的状态码仍保留。
    try:
        with socket.create_connection((LOOPBACK, proxy), timeout=timeout) as client:
            client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head and (chunk := client.recv(1024)):
                head += chunk
            status = int(head.split()[1]) if head.startswith(b"HTTP/") else None
            if status == 200:
                client.sendall(b"zerotier-ping")
                data = b""
                while len(data) < 13 and (chunk := client.recv(64)):
                    data += chunk
                echo = data == b"zerotier-ping"
    except OSError:
        pass
    # mihomo 在 5 秒拨号期限内重试失败的拨号；fast 区分期限内结束与耗尽期限。
    return {"status": status, "echo": echo, "fast": time.monotonic() - started < 4.5}


def state_files(directory, network):
    """Relative paths and modes under the default state root; per-run names are masked."""
    root = directory / "zerotier"
    files = []
    for path in sorted(root.rglob("*")) if root.exists() else ():
        parts = list(path.relative_to(root).parts)
        instance = parts[0].split("-")
        if len(instance) == 2 and len(instance[0]) == 16 and len(instance[1]) == 12:
            parts[0] = "<network>-<name-hash>"
        relative = "/".join(parts).replace(network, "<network>")
        files.append([relative, "dir" if path.is_dir() else oct(path.stat().st_mode & 0o777)])
    return files


def warm_up(proxy, port):
    deadline = time.monotonic() + WARMUP
    while not http_connect(proxy, PEER_IP, port, timeout=6)["echo"]:
        if time.monotonic() > deadline:
            raise RuntimeError("ZeroTier network did not come up")
        time.sleep(0.5)


def proxy_config(mixed, controller_port, network, **options):
    return {
        "mixed-port": mixed,
        "external-controller": f"{LOOPBACK}:{controller_port}",
        "secret": SECRET,
        "dns": {"enable": True, "ipv6": False, "default-nameserver": ["127.0.0.1:9"], "nameserver": ["127.0.0.1:9"]},
        "proxies": [{"name": "zt", "type": "zerotier", "network": network, "planet": "planet.bin", "udp": True} | options],
        "rules": ["MATCH,zt"],
    }


def observe(binary):
    import run
    from easytier_cases import echo_servers, udp_echo

    for command in ("ip link set lo up", "ip link add d0 type dummy",
                    f"ip addr add {ROOT_IP}/24 dev d0", "ip link set d0 up"):
        subprocess.run(command.split(), check=True)
    results = {}
    with tempfile.TemporaryDirectory() as temporary, echo_servers() as echo:
        directory = Path(temporary)
        with zerotier_node(directory) as (controller, network, planet), dns_server(PEER_IP):
            controller.authorize(network, IDENTITY_A.split(":")[0], SELF_IP)
            mixed, api = available_ports(2)
            config = proxy_config(mixed, api, network, **{"identity-secret": IDENTITY_A, "remote-dns-resolve": True})
            with run.running_service(binary, json.dumps(config), mixed, files={"planet.bin": planet}) as home:
                wait_for_controller(api)
                warm_up(mixed, echo)
                for label, host in {
                    "peer": PEER_IP,
                    "remote-name": "svc.zt.test",
                    "remote-nxdomain": "missing.zt.test",
                    "outside-route": "192.0.2.1",
                    "ipv6-literal": "fd00::1",
                }.items():
                    results[f"zerotier-tcp-{label}"] = http_connect(mixed, host, echo)
                results["zerotier-tcp-absent-host"] = http_connect(mixed, "10.147.20.50", echo, timeout=12)
                for label, host in {"peer": PEER_IP, "remote-name": "svc.zt.test"}.items():
                    outcome = {"echo": False}
                    for _ in range(5):
                        outcome = udp_echo(mixed, host, echo)
                        if outcome["echo"]:
                            break
                    results[f"zerotier-udp-{label}"] = outcome
                view = request(api, "/proxies/zt")
                body = view.get("body", {})
                results["zerotier-proxy-view"] = {"status": view["status"], "type": body.get("type"),
                                                  "udp": body.get("udp")}
                results["zerotier-state-configured-identity"] = state_files(Path(home), network)
            mixed, api = available_ports(2)
            config = proxy_config(mixed, api, network)
            with run.running_service(binary, json.dumps(config), mixed, files={"planet.bin": planet}) as home:
                wait_for_controller(api)

                def generated():
                    # 出站在首次拨号时才启动并生成身份。
                    found = next(Path(home).glob("zerotier/*/identity.public"), None)
                    if found is None:
                        http_connect(mixed, PEER_IP, echo, timeout=6)
                        return None
                    return found.read_text()

                public = wait_for(generated, 60, "generated identity")
                secret = next(Path(home).glob("zerotier/*/identity.secret")).read_text()
                controller.authorize(network, public.split(":")[0], OTHER_IP)
                warm_up(mixed, echo)
                results["zerotier-generated-identity"] = {
                    "public-matches-secret": secret.startswith(public + ":"),
                    "secret-fields": len(secret.split(":")),
                    "trailing-newline": secret.endswith("\n"),
                }
                results["zerotier-tcp-local-name"] = http_connect(mixed, "svc.zt.test", echo)
                results["zerotier-state-generated-identity"] = state_files(Path(home), network)
            for label, options in {
                "unauthorized": {"identity-secret": IDENTITY_B},
                "unknown-network": {"identity-secret": IDENTITY_A, "network": network[:10] + "ffffff"},
            }.items():
                mixed, api = available_ports(2)
                options = dict(options)
                config = proxy_config(mixed, api, options.pop("network", network), **options)
                with run.running_service(binary, json.dumps(config), mixed, files={"planet.bin": planet}):
                    wait_for_controller(api)
                    first = http_connect(mixed, PEER_IP, echo, timeout=12)
                    time.sleep(2)
                    results[f"zerotier-{label}"] = {"first": first, "again": http_connect(mixed, PEER_IP, echo, timeout=12)}
    return results


if __name__ == "__main__":
    print(json.dumps(observe(sys.argv[1]), sort_keys=True))
