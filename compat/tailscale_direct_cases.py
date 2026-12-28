"""Tailscale direct paths: STUN, disco and the switch between UDP and DERP.

Four network namespaces are laid out as `edge - nat - hub - peer`. Headscale with its embedded
DERP and STUN runs on the hub, the program under test sits behind a masquerading router and the
official tailscaled behind a stateful firewall that refuses unsolicited packets, so a direct path
needs endpoints from STUN and probes from both sides. What the official peer reports about its
path to the node is the observation.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports, wait_for_controller
import tailscale_cases as base

HUB, EDGE, PEER, NAT, HOP = "10.90.2.1", "10.90.1.2", "10.90.2.3", "10.90.2.2", "10.90.2.4"
SCENARIOS = ("open", "nat", "blocked", "failover", "dialer", "dns", "random", "pmp", "pcp", "upnp", "via", "called")
# 两端都无法直连，但都能访问提供 UDP 中继的节点。`via` 只允许被测节点申请中继，`called` 只允许对端申请。
RELAYED = {"via": "tag:edge", "called": "tag:peer"}
HOP_PORT = 40000
# 只有对端能访问的子网，其中的域名服务器也只能经尾网查询。
INNER, SPLIT = "10.88.0.1", "corp.example"
MASQUERADE = """
table ip nat {
  chain post { type nat hook postrouting priority 100; oifname "up0" masquerade; }
}
"""
# 每个目标换一个随机源端口，STUN 得到的地址对其他节点无效，只有网关映射的端口可以直连。
RANDOM = """
table ip nat {
  chain pre { type nat hook prerouting priority -100; }
  chain post { type nat hook postrouting priority 100; oifname "up0" masquerade fully-random; }
}
"""
FIREWALL = """
table ip filter {
  chain in { type filter hook input priority 0; iifname "up0" ct state new drop; }
}
"""
BLOCK = """
table ip lossy {
  chain in { type filter hook input priority -10; iifname "up0" meta l4proto udp drop; }
  chain out { type filter hook output priority -10; oifname "up0" meta l4proto udp drop; }
}
"""


def ip(*arguments):
    subprocess.run(["ip", *arguments], check=True, capture_output=True)


def inside(namespace, *command):
    return ["ip", "netns", "exec", namespace, *map(str, command)]


def nft(namespace, rules):
    subprocess.run(inside(namespace, "nft", "-f", "-"), input=rules, text=True, check=True, capture_output=True)


def links(scenario):
    outside = [("nat", NAT), ("peer", PEER)] + [("hop", HOP)] * (scenario in RELAYED)
    for name in ("edge", *(name for name, _ in outside)):
        ip("netns", "add", name)
        ip("-n", name, "link", "set", "lo", "up")
    ip("link", "set", "lo", "up")
    ip("link", "add", "hub0", "type", "bridge")
    ip("addr", "add", f"{HUB}/24", "dev", "hub0")
    ip("link", "set", "hub0", "up")
    for name, address in outside:
        ip("link", "add", f"to-{name}", "type", "veth", "peer", "name", "up0", "netns", name)
        ip("link", "set", f"to-{name}", "master", "hub0", "up")
        ip("-n", name, "addr", "add", f"{address}/24", "dev", "up0")
        ip("-n", name, "link", "set", "up0", "up")
    ip("-n", "nat", "link", "add", "down0", "type", "veth", "peer", "name", "up0", "netns", "edge")
    ip("-n", "nat", "addr", "add", "10.90.1.1/24", "dev", "down0")
    ip("-n", "nat", "link", "set", "down0", "up")
    ip("-n", "edge", "addr", "add", f"{EDGE}/24", "dev", "up0")
    ip("-n", "edge", "link", "set", "up0", "up")
    ip("-n", "edge", "route", "add", "default", "via", "10.90.1.1")
    ip("-n", "peer", "addr", "add", f"{INNER}/32", "dev", "lo")
    subprocess.run(inside("nat", "sysctl", "-qw", "net.ipv4.ip_forward=1"), check=True, capture_output=True)
    if scenario == "open":
        ip("-n", "peer", "route", "add", "10.90.1.0/24", "via", NAT)
        ip("route", "add", "10.90.1.0/24", "via", NAT)
        return
    nft("nat", RANDOM if scenario in ("random", "pmp", "pcp", "upnp", *RELAYED) else MASQUERADE)
    nft("peer", FIREWALL)


NAMESERVER = f"""
import socket, struct, threading
def answer(query, large):
    end = query.index(0, 12) + 5
    name = query[12:end - 4]
    if name.startswith(b"\\x03big") and not large:
        return query[:2] + b"\\x87\\x80" + struct.pack(">HHHH", 1, 0, 0, 0) + query[12:end]
    code, count = (3, 0) if name.startswith(b"\\x04gone") else (0, 1)
    record = b"\\xc0\\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.53")
    return query[:2] + bytes((0x85, 0x80 | code)) + struct.pack(">HHHH", 1, count, 0, 0) + query[12:end] + record * count
def streams():
    server = socket.create_server(("{INNER}", 53))
    while True:
        client = server.accept()[0]
        size = client.recv(2, socket.MSG_WAITALL)
        if len(size) == 2:
            reply = answer(client.recv(struct.unpack(">H", size)[0], socket.MSG_WAITALL), True)
            client.sendall(struct.pack(">H", len(reply)) + reply)
        client.close()
threading.Thread(target=streams, daemon=True).start()
datagrams = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
datagrams.bind(("{INNER}", 53))
while True:
    query, source = datagrams.recvfrom(4096)
    datagrams.sendto(answer(query, False), source)
"""


GATEWAY = """
import http.server, json, re, socket, struct, subprocess, sys, threading
kind, log, lan, wan = sys.argv[1:]
mapped = {}
def forward(address, port, wanted):
    if (address, port) not in mapped:
        external = wanted if wanted > 1023 and wanted not in mapped.values() else 40000 + len(mapped)
        subprocess.run(["nft", "add", "rule", "ip", "nat", "pre", "iifname", "up0", "udp", "dport", str(external),
                        "dnat", "to", f"{address}:{port}"], check=True)
        mapped[address, port] = external
        with open(log, "a") as stream:
            stream.write(json.dumps([address, external]) + "\\n")
    return mapped[address, port]
def pinholes():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((lan, 5351))
    while True:
        data, source = server.recvfrom(1100)
        if kind == "pmp" and data == bytes(2):
            server.sendto(struct.pack(">BBHI4s", 0, 128, 0, 1, socket.inet_aton(wan)), source)
        elif kind == "pmp" and data[0] == 0 and data[1] == 1:
            port, wanted, lifetime = struct.unpack(">HHI", data[4:12])
            external = forward(source[0], port, wanted) if lifetime else 0
            server.sendto(struct.pack(">BBHIHHI", 0, 129, 0, 1, port, external, lifetime), source)
        elif kind == "pcp" and data[0] == 2:
            head = bytes((2, data[1] | 128, 0, 0)) + data[4:8] + struct.pack(">I", 1) + bytes(12)
            if data[1] == 1:
                port, wanted = struct.unpack(">HH", data[40:44])
                external = forward(source[0], port, wanted) if any(data[4:8]) else 0
                address = bytes(10) + b"\\xff\\xff" + socket.inet_aton(wan)
                head += data[24:42] + struct.pack(">H", external) + address
            server.sendto(head, source)
SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1"
def device(name, inner):
    return (f"<device><deviceType>urn:schemas-upnp-org:device:{name}:1</deviceType><friendlyName>gw</friendlyName>"
            f"<manufacturer>test</manufacturer><modelName>gw</modelName><UDN>uuid:{name}</UDN>{inner}</device>")
DESCRIPTION = ('<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major>'
               "<minor>0</minor></specVersion>" + device("InternetGatewayDevice", "<deviceList>" + device("WANDevice",
               "<deviceList>" + device("WANConnectionDevice", "<serviceList><service><serviceType>" + SERVICE +
               "</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><SCPDURL>/scpd.xml</SCPDURL>"
               "<controlURL>/control</controlURL><eventSubURL>/event</eventSubURL></service></serviceList>") +
               "</deviceList>") + "</deviceList>") + "</root>")
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def reply(self, text, status=200):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        self.reply(DESCRIPTION if self.path == "/root.xml" else "", 200 if self.path == "/root.xml" else 404)
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        action = self.headers["SOAPAction"].strip('"').split("#")[1]
        field = lambda name: re.search(f"<{name}>(.*?)</{name}>", body)[1]
        values = {}
        if action == "GetExternalIPAddress":
            values = {"NewExternalIPAddress": wan}
        elif action == "GetStatusInfo":
            values = {"NewConnectionStatus": "Connected", "NewLastConnectionError": "ERROR_NONE", "NewUptime": "9"}
        elif action == "AddPortMapping":
            external = int(field("NewExternalPort"))
            if forward(field("NewInternalClient"), int(field("NewInternalPort")), external) != external:
                return self.reply("", 500)
        inner = "".join(f"<{name}>{value}</{name}>" for name, value in values.items())
        self.reply('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                   's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                   f'<u:{action}Response xmlns:u="{SERVICE}">{inner}</u:{action}Response></s:Body></s:Envelope>')
    def log_message(self, *arguments):
        pass
if kind == "upnp":
    web = http.server.ThreadingHTTPServer((lan, 0), Handler)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((lan, 1900))
    while True:
        data, source = server.recvfrom(1500)
        if b"InternetGatewayDevice:1" in data or b"ssdp:all" in data:
            server.sendto(("HTTP/1.1 200 OK\\r\\nCACHE-CONTROL: max-age=120\\r\\n"
                           "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\\r\\n"
                           "USN: uuid:InternetGatewayDevice::urn:schemas-upnp-org:device:InternetGatewayDevice:1\\r\\n"
                           "EXT:\\r\\nSERVER: test UPnP/1.1\\r\\n"
                           f"LOCATION: http://{lan}:{web.server_port}/root.xml\\r\\n\\r\\n").encode(), source)
pinholes()
"""


def block(enabled):
    """The peer loses every UDP packet to and from other hosts, while DERP over TCP keeps working."""
    subprocess.run(inside("peer", "nft", "delete", "table", "ip", "lossy"), capture_output=True)
    if enabled:
        nft("peer", BLOCK)


@contextmanager
def process(command, log, **keywords):
    with log.open("w", encoding="utf-8") as stream:
        started = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                   **keywords)
        try:
            yield started
        finally:
            base.stop(started)


class Peer:
    def __init__(self, tailscale, socket_path):
        self.cli = inside("peer", tailscale, f"--socket={socket_path}")

    def status(self):
        text = subprocess.run([*self.cli, "status", "--json"], capture_output=True, text=True, timeout=10).stdout
        entries = json.loads(text).get("Peer") or {}
        return next((entry for entry in entries.values() if entry["HostName"] == "edge"), {})

    def path(self):
        """The address the peer sends to, without the port, or "relay"."""
        address = self.status().get("CurAddr") or ""
        return address.rsplit(":", 1)[0] or "relay"

    def hop(self):
        """The relay node the peer sends through, without the virtual network number."""
        return re.sub(r":vni:\d+$", "", self.status().get("PeerRelay") or "")

    def ping(self):
        """`tailscale ping` stops at the first direct reply."""
        address = next(ip for ip in self.status()["TailscaleIPs"] if "." in ip)
        text = subprocess.run([*self.cli, "ping", "--c=3", "--timeout=2s", address], capture_output=True, text=True,
                              timeout=30).stdout
        found = re.findall(r"pong from edge \([^)]*\) via (DERP\(\w+\)|[^ ]+) in", text)
        return re.sub(r":vni:\d+|:\d+$", "", found[-1]) if found else None


def settle(predicate, timeout):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.25)
    return True


def observe(binary, scenario):
    from tls_fixtures import certificate_authority

    links(scenario)
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        split = {SPLIT: [INNER]} if scenario == "dns" else None
        policy = None
        if scenario in RELAYED:
            policy = {"tagOwners": {f"tag:{name}": ["lab@"] for name in ("edge", "peer", "hop")},
                      "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]},
                                 {"src": [RELAYED[scenario]], "dst": ["tag:hop"],
                                  "app": {"tailscale.com/cap/relay": []}}]}
        with base.coordination(directory, authority, host=HUB, split=split, policy=policy) as (
                control, url, tailscale, tailscaled):
            environment = os.environ | {"SSL_CERT_FILE": str(authority[0]), "HOME": str(directory)}
            state = directory / "peer-state"
            socket_path = state / "tailscaled.sock"
            state.mkdir()
            echo = 7777
            server = ("import socket,threading\n"
                      f"s=socket.create_server(('127.0.0.1',{echo}))\n"
                      "def e(c):\n"
                      "  while d:=c.recv(65536): c.sendall(d)\n"
                      "while True: threading.Thread(target=e,args=(s.accept()[0],),daemon=True).start()")
            command = [tailscaled, "--tun=userspace-networking", f"--statedir={state}", f"--socket={socket_path}",
                       "--port=0"]
            with process(inside("peer", sys.executable, "-c", server), directory / "echo.log"), \
                    process(inside("peer", sys.executable, "-c", NAMESERVER), directory / "nameserver.log"), \
                    process(inside("peer", *command), directory / "peer.log", env=environment):
                peer = Peer(tailscale, socket_path)
                base.wait_for(socket_path.exists, 30, "tailscaled socket")
                subprocess.run([*peer.cli, "up", f"--login-server={url}", f"--authkey={key(control, scenario, 'peer')}",
                                "--hostname=peer", f"--advertise-routes={INNER}/32", "--timeout=60s"], check=True, capture_output=True, timeout=90,
                               env=environment)
                control.run("nodes", "approve-routes", "-i", str(control.node("peer")["id"]), "-r", f"{INNER}/32")
                address = subprocess.run([*peer.cli, "ip", "-4"], check=True, capture_output=True, text=True,
                                         timeout=10).stdout.strip()
                with hop(scenario, directory, control, url, tailscale, tailscaled, environment):
                    return edge(binary, scenario, directory, authority, control, url, peer, address, echo)


def key(control, scenario, name):
    return control.key(*(("--tags", f"tag:{name}") if scenario in RELAYED else ()))


@contextmanager
def hop(scenario, directory, control, url, tailscale, tailscaled, environment):
    """A third official node that relays UDP for the peers it is allowed to serve."""
    if scenario not in RELAYED:
        yield
        return
    state = directory / "hop-state"
    state.mkdir()
    socket_path = state / "tailscaled.sock"
    command = [tailscaled, "--tun=userspace-networking", f"--statedir={state}", f"--socket={socket_path}", "--port=0"]
    with process(inside("hop", *command), directory / "hop.log", env=environment):
        cli = inside("hop", tailscale, f"--socket={socket_path}")
        base.wait_for(socket_path.exists, 30, "relaying tailscaled socket")
        for arguments in (["up", f"--login-server={url}", f"--authkey={key(control, scenario, 'hop')}",
                           "--hostname=hop", "--timeout=60s"], ["set", f"--relay-server-port={HOP_PORT}"]):
            subprocess.run([*cli, *arguments], check=True, capture_output=True, timeout=90, env=environment)
        yield


def edge(binary, scenario, directory, authority, control, url, peer, address, echo):
    if scenario == "blocked":
        block(True)
    mixed, api, dns, socks = available_ports(4)
    options = {"auth-key": key(control, scenario, "edge"), "control-url": url}
    if scenario == "dialer":
        options["dialer-proxy"] = "via"
    if scenario == "dns":
        options["accept-routes"] = True
    config = base.proxy_config(mixed, api, dns, authority, **options)
    if scenario == "dialer":
        # 前置代理在 NAT 之外，经它发出的探测应显示为中心节点的地址。
        config["proxies"].append({"name": "via", "type": "socks5", "server": HUB, "port": socks, "udp": True})
    home = directory / "edge-home"
    home.mkdir()
    (home / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
    environment = os.environ | {"SSL_CERT_FILE": str(authority[0])}
    relay = directory / "relay.yaml"
    relay.write_text(json.dumps({
        "listeners": [{"name": "in", "type": "socks", "listen": HUB, "port": socks, "udp": True}],
        "rules": ["MATCH,DIRECT"],
    }), encoding="utf-8")
    probe = ("import json,sys\nsys.path.insert(0,sys.argv[1])\nfrom tailscale_cases import http_connect\n"
             "print(json.dumps(http_connect(int(sys.argv[2]),sys.argv[3],int(sys.argv[4]),float(sys.argv[5]))))")

    def reach(timeout=6):
        command = [sys.executable, "-B", "-c", probe, base.ROOT, mixed, address, echo, timeout]
        completed = subprocess.run(inside("edge", *command), capture_output=True, text=True, timeout=30)
        return json.loads(completed.stdout)["echo"]

    def direct(timeout=25):
        # 只有持续有流量时才会寻找直连路径。
        return settle(lambda: reach() and peer.path() != "relay", timeout)

    # 其余场景的网关不提供端口映射。
    mappings = directory / "mappings"
    gateway = inside("nat", sys.executable, "-c", GATEWAY, scenario, mappings, "10.90.1.1", NAT)
    with process([binary, "-d", directory / "relay-home", "-f", relay], directory / "relay.log"), \
            process(gateway, directory / "gateway.log"), \
            process(inside("edge", binary, "-d", home), directory / "edge.log", env=environment):
        result = {"echo": settle(reach, base.WARMUP)}
        if scenario in ("blocked", "random"):
            time.sleep(8)
            return result | {"again": reach(), "path": peer.path(), "ping": peer.ping()}
        if scenario == "dns":
            program = ("import json,sys\nsys.path.insert(0,sys.argv[1])\nfrom easytier_cases import dns_query\n"
                       "print(json.dumps({n: dns_query(int(sys.argv[2]), n, 1) for n in sys.argv[3:]}))")
            names = [f"{label}.{SPLIT}" for label in ("host", "big", "gone")]
            command = [sys.executable, "-B", "-c", program, base.ROOT, dns, *names]
            completed = subprocess.run(inside("edge", *command), capture_output=True, text=True, timeout=60)
            return result | {"answers": json.loads(completed.stdout)}
        if scenario in RELAYED:
            result["relayed"] = settle(lambda: reach() and peer.hop(), 45)
            return result | {"again": reach(), "path": peer.path(), "hop": peer.hop(), "ping": peer.ping()}
        result["direct"] = direct()
        result["path"] = peer.path()
        result["ping"] = peer.ping()
        if scenario in ("pmp", "pcp", "upnp"):
            # 对端使用的端口就是网关分配的端口。
            external = {json.loads(line)[1] for line in mappings.read_text().splitlines()}
            port = (peer.status().get("CurAddr") or ":0").rsplit(":", 1)[1]
            result["mapped"] = int(port) in external
        if scenario == "failover":
            block(True)
            # 信任期过后同时经 DERP 发送，连接应自行恢复。
            result["lost"] = settle(lambda: reach(4), 25)
            result["lost-ping"] = peer.ping()
            block(False)
            result["restored"] = direct(40)
            result["restored-path"] = peer.path()
        return result


def exercise_tailscale_direct(binary):
    base.packages()

    def isolated(scenario):
        command = ["unshare", "-rnm", sys.executable, "-B", str(Path(__file__).resolve()),
                   str(Path(binary).resolve()), scenario]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=300)
        if completed.returncode:
            raise RuntimeError(f"Tailscale {scenario} failed:\n{completed.stdout}\n{completed.stderr}")
        return json.loads(completed.stdout)

    with ThreadPoolExecutor(len(SCENARIOS)) as pool:
        return {f"tailscale-direct-{scenario}": result
                for scenario, result in zip(SCENARIOS, pool.map(isolated, SCENARIOS))}


def main(binary, scenario):
    # `ip netns` 需要可写的 /run/netns。
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
    print(json.dumps(observe(Path(binary), scenario), sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
