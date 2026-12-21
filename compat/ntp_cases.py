"""Top-level ntp: SNTP requests and the clock offset applied to VMess, Shadowsocks 2022 and TLS checks."""

from contextlib import contextmanager
import json
from pathlib import Path
import re
import socket
import struct
from tempfile import TemporaryDirectory
import threading
import time

from controller_cases import LOOPBACK, SECRET, request
from dns_cases import dns_query
from dot_cases import tls_upstream
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tuic_cases import rejects
from vmess_cases import UUID


NTP_EPOCH = 2208988800
SS_KEY = "MDEyMzQ1Njc4OWFiY2RlZg=="
SYNC_TIMEOUT = 12


class NtpServer:
    def __init__(self, offset=0.0, drop=0):
        self.offset = offset
        self.drop = drop
        self.requests = []
        self.received = threading.Condition()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((LOOPBACK, 0))
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stopped.is_set():
            try:
                packet, peer = self.socket.recvfrom(512)
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            arrived = time.time()
            with self.received:
                self.requests.append((arrived, packet))
                self.received.notify_all()
                if len(self.requests) <= self.drop:
                    continue
            stamp = arrived + self.offset
            seconds = int(stamp) + NTP_EPOCH
            fraction = int((stamp % 1) * (1 << 32))
            now = struct.pack("!II", seconds, fraction)
            origin = packet[40:48] if len(packet) >= 48 else bytes(8)
            reply = struct.pack("!BBbbII4s", 0x24, 1, 4, -20, 0, 0, b"LOCL") + now + origin + now + now
            self.socket.sendto(reply, peer)

    def wait(self, count, timeout=SYNC_TIMEOUT):
        deadline = time.monotonic() + timeout
        with self.received:
            while len(self.requests) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self.received.wait(remaining)
        return True

    def close(self):
        self.stopped.set()
        self.socket.close()
        self.thread.join(2)


@contextmanager
def ntp_server(offset=0.0, drop=0):
    server = NtpServer(offset, drop)
    try:
        yield server
    finally:
        server.close()


def ntp_section(server, **extra):
    return {"enable": True, "server": LOOPBACK, "port": server.port, "interval": 30} | extra


def synced(server, count=1):
    # The offset is stored right after the reply is read.
    ok = server.wait(count)
    time.sleep(0.3)
    return ok


def request_shape(packet):
    return {
        "length": len(packet),
        "first-byte": f"{packet[0]:02x}",
        "zero-until-transmit": not any(packet[1:40]),
        "transmit-set": any(packet[40:48]),
    }


LOG_LINE = re.compile(r'level=(\w+) msg=(".*"|\S+)$')
NTP_MESSAGES = ("NTP service ", "System clock is ", "Sync system time", "Write time to system", "Sync time failed")
GO_DURATION = re.compile(r"(\d+(?:\.\d+)?)(h|m|s)")


def ntp_log(directory):
    """NTP log lines with offsets rounded to whole seconds and ports replaced."""
    lines = []
    for raw in (Path(directory) / "proxy.log").read_text(encoding="utf-8", errors="replace").splitlines():
        match = LOG_LINE.search(raw)
        if not match:
            continue
        message = json.loads(match[2]) if match[2].startswith('"') else match[2]
        if not message.startswith(NTP_MESSAGES):
            continue
        head, by, duration = message.partition(" by ")
        if by:
            seconds = sum(float(value) * {"h": 3600, "m": 60, "s": 1}[unit]
                          for value, unit in GO_DURATION.findall(duration))
            message = f"{head} by ~{round(seconds)}s"
        lines.append(f"{match[1]} {re.sub(r':[0-9]+', ':<port>', message)}")
    return lines


def exercise_ntp_log(binary, running_service):
    results = {}

    def config(port, ntp, controller=None):
        value = {"mixed-port": port, "ntp": ntp, "rules": ["MATCH,DIRECT"],
                 "proxies": [{"name": "Relay", "type": "direct", "udp": True}]}
        if controller:
            value |= {"external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET}
        return value

    # Offsets in both directions, a write without CAP_SYS_TIME, an unknown or
    # rejecting dialer-proxy, and three lost replies.
    for label, offset, extra, prefix, drop in (
        ("ahead", 600, {}, (), 0),
        ("behind", -600, {}, (), 0),
        ("write-denied", 600, {"write-to-system": True}, ("unshare", "-r"), 0),
        ("dialer-missing", 600, {"dialer-proxy": "Missing"}, (), 0),
        ("dialer-reject", 600, {"dialer-proxy": "REJECT"}, (), 0),
        ("timeout", 600, {}, (), 3),
    ):
        with ntp_server(offset, drop) as server:
            port, = available_ports(1)
            body = json.dumps(config(port, ntp_section(server, **extra)))
            with running_service(binary, body, port, command_prefix=prefix) as directory:
                if label.startswith("dialer"):
                    time.sleep(1)
                elif drop:
                    # The last attempt fails after its 5 second read timeout.
                    server.wait(drop, timeout=SYNC_TIMEOUT + 5)
                    time.sleep(6)
                else:
                    synced(server)
                results[f"ntp-log-{label}"] = ntp_log(directory)

    # Every applied configuration restarts the service; removing ntp stops it.
    with ntp_server(600) as server:
        port, controller = available_ports(2)
        body = config(port, ntp_section(server), controller)
        with running_service(binary, json.dumps(body), port) as directory:
            wait_for_controller(controller)
            synced(server)
            for change in ("same", "interval", "remove"):
                if change == "interval":
                    body["ntp"] = ntp_section(server, interval=5)
                elif change == "remove":
                    del body["ntp"]
                count = len(server.requests)
                request(controller, "/configs", method="PUT", value={"payload": json.dumps(body)})
                if change != "remove":
                    synced(server, count + 1)
                else:
                    time.sleep(0.3)
            results["ntp-log-reload"] = ntp_log(directory)
    return results


def exercise_ntp(binary, reference, running_service, check_config):
    results = {}
    for label, section in (
        ("disabled", {"enable": False}),
        ("full", {"enable": True, "server": "time.invalid", "port": 123, "interval": 30,
                  "dialer-proxy": "", "write-to-system": False}),
        ("string-port", {"enable": True, "server": LOOPBACK, "port": "x"}),
    ):
        results[f"ntp-config-{label}"] = check_config(
            binary, json.dumps({"ntp": section, "rules": ["MATCH,DIRECT"]}),
        )

    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "ntp", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        environment = {"SSL_CERT_FILE": str(authority[0])}
        vmess_port, ss_port, server_ready = available_ports(3)
        honest = {
            "mixed-port": server_ready,
            "listeners": [
                {"name": "vmess-in", "type": "vmess", "listen": LOOPBACK, "port": vmess_port,
                 "users": [{"username": "u", "uuid": UUID, "alterId": 0}]},
                {"name": "ss-in", "type": "shadowsocks", "listen": LOOPBACK, "port": ss_port,
                 "cipher": "2022-blake3-aes-128-gcm", "password": SS_KEY},
            ],
            "rules": ["MATCH,DIRECT"],
        }
        nodes = [
            {"name": "VMess", "type": "vmess", "server": LOOPBACK, "port": vmess_port,
             "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm"},
            {"name": "SS2022", "type": "ss", "server": LOOPBACK, "port": ss_port,
             "cipher": "2022-blake3-aes-128-gcm", "password": SS_KEY},
        ]

        def client(ntp, port, controller=None):
            config = {
                "mixed-port": port, "ntp": ntp, "proxies": nodes,
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                          "DOMAIN,ss.invalid,SS2022", "MATCH,VMess"],
                "hosts": {"vmess.invalid": LOOPBACK, "ss.invalid": LOOPBACK},
            }
            if controller:
                config |= {"external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET}
            return config

        def outbound_probes(port):
            return {
                "vmess": not rejects(port, "vmess.invalid", origin),
                "ss2022": not rejects(port, "ss.invalid", origin),
            }

        with running_service(reference, json.dumps(honest), server_ready):
            # Outbound clocks: VMess allows 120 seconds of skew, Shadowsocks 2022 allows 30.
            for label, offset in (("zero", 0), ("ahead-60", 60), ("ahead-600", 600), ("behind-600", -600)):
                with ntp_server(offset) as server:
                    port, = available_ports(1)
                    with running_service(binary, json.dumps(client(ntp_section(server), port)), port):
                        wait_for_stream(port, ready)
                        sync = synced(server)
                        results[f"ntp-outbound-{label}"] = {"synced": sync} | outbound_probes(port)
                        if label == "zero":
                            results["ntp-request"] = request_shape(server.requests[0][1])

            # write-to-system without the right to set the clock still applies the offset.
            # Both programs run in a new user namespace, which never holds CAP_SYS_TIME.
            with ntp_server(600) as server:
                port, = available_ports(1)
                config = client(ntp_section(server, **{"write-to-system": True}), port)
                with running_service(binary, json.dumps(config), port, command_prefix=("unshare", "-r")):
                    wait_for_stream(port, ready)
                    sync = synced(server)
                    results["ntp-write-to-system-denied"] = {"synced": sync} | outbound_probes(port)

            # Removing ntp on reload restores the local clock.
            with ntp_server(600) as server:
                port, controller = available_ports(2)
                config = client(ntp_section(server), port, controller)
                with running_service(binary, json.dumps(config), port):
                    wait_for_controller(controller)
                    wait_for_stream(port, ready)
                    synced(server)
                    before = outbound_probes(port)
                    del config["ntp"]
                    status = request(controller, "/configs", method="PUT",
                                     value={"payload": json.dumps(config)})["status"]
                    time.sleep(0.3)
                    results["ntp-reload-disable"] = {
                        "before": before, "status": status, "after": outbound_probes(port),
                        "requests": len(server.requests),
                    }

            # No service without a positive interval or when disabled.
            for label, section in (("interval-zero", {"interval": 0}), ("disabled", {"enable": False})):
                with ntp_server(600) as server:
                    port, = available_ports(1)
                    config = client(ntp_section(server, **section), port)
                    with running_service(binary, json.dumps(config), port):
                        wait_for_stream(port, ready)
                        time.sleep(1.5)
                        results[f"ntp-{label}"] = {"requests": len(server.requests)} | outbound_probes(port)

            # A lost reply is retried after the 5 second read timeout.
            with ntp_server(600, drop=1) as server:
                port, = available_ports(1)
                with running_service(binary, json.dumps(client(ntp_section(server), port)), port):
                    wait_for_stream(port, ready)
                    first = server.wait(1)
                    early = outbound_probes(port)
                    sync = synced(server, 2)
                    gap = server.requests[1][0] - server.requests[0][0] if len(server.requests) > 1 else None
                    results["ntp-retry"] = {
                        "first": first, "early": early, "synced": sync,
                        "gap-seconds": None if gap is None else round(gap),
                        "late": outbound_probes(port),
                    }

            # dialer-proxy carries the query through a named node, or never reaches the server.
            # Official socks5 and Shadowsocks UDP relays truncate or misalign the 48-byte reply,
            # so the probe uses a direct node, which reads the reply intact.
            for label, proxy in (("direct-node", "Relay"), ("missing", "Missing"), ("reject", "REJECT")):
                with ntp_server(600) as server:
                    port, = available_ports(1)
                    config = client(ntp_section(server, **{"dialer-proxy": proxy}), port)
                    config["proxies"] = nodes + [{"name": "Relay", "type": "direct", "udp": True}]
                    with running_service(binary, json.dumps(config), port):
                        wait_for_stream(port, ready)
                        sync = synced(server) if label == "direct-node" else (time.sleep(1.5) or False)
                        results[f"ntp-dialer-proxy-{label}"] = {
                            "synced": sync, "requests": len(server.requests),
                        } | outbound_probes(port)

        # Inbound clocks: a skewed server rejects honest VMess and Shadowsocks 2022 clients.
        for label, offset in (("ahead-600", 600), ("ahead-60", 60)):
            with ntp_server(offset) as server:
                skewed = honest | {"ntp": ntp_section(server)}
                with running_service(binary, json.dumps(skewed), server_ready):
                    synced(server)
                    port, = available_ports(1)
                    with running_service(reference, json.dumps(client({"enable": False}, port)), port):
                        wait_for_stream(port, ready)
                        results[f"ntp-inbound-{label}"] = outbound_probes(port)

        # TLS certificate validity follows the NTP clock.
        with tls_upstream(certificate, key) as dot:
            for label, offset in (("zero", 0), ("ahead-2-days", 2 * 86400)):
                with ntp_server(offset) as server:
                    port, = available_ports(1, udp=True)
                    config = {
                        "ntp": ntp_section(server),
                        "dns": {"enable": True, "listen": f"{LOOPBACK}:{port}",
                                "nameserver": [f"tls://{LOOPBACK}:{dot.server_address[1]}"]},
                        "rules": ["MATCH,DIRECT"],
                    }
                    with running_service(binary, json.dumps(config), port, environment=environment):
                        synced(server)
                        results[f"ntp-tls-{label}"] = dns_query(port, "forward.test.", "A", "tcp")["flags"]
    return results


def exercise_clock_skew(binary, reference, running_service):
    """Clock skew windows: VMess AEAD 120 s, legacy alterId keys, Shadowsocks 2022 30 s.

    The skewed side learns its offset from the SNTP fixture; the other side keeps the system clock.
    sing-vmess regenerates legacy keys every 10 seconds from the previous run onwards, so past
    timestamps are only checked once the server has been up for more than 10 seconds.
    """
    results = {}
    offsets = (-130, -110, -40, -20, -5, 20, 40, 60, 110, 130)
    with stream_origin() as origin, stream_origin() as ready:
        vmess_port, legacy_port, ss_port, server_ready = available_ports(4)
        server = {
            "mixed-port": server_ready,
            "listeners": [
                {"name": "vmess-in", "type": "vmess", "listen": LOOPBACK, "port": vmess_port,
                 "users": [{"username": "u", "uuid": UUID, "alterId": 0}]},
                {"name": "legacy-in", "type": "vmess", "listen": LOOPBACK, "port": legacy_port,
                 "users": [{"username": "u", "uuid": UUID, "alterId": 1}]},
                {"name": "ss-in", "type": "shadowsocks", "listen": LOOPBACK, "port": ss_port,
                 "cipher": "2022-blake3-aes-128-gcm", "password": SS_KEY},
            ],
            "rules": ["MATCH,DIRECT"],
        }
        nodes = [
            {"name": "VMess", "type": "vmess", "server": LOOPBACK, "port": vmess_port,
             "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm"},
            {"name": "Legacy", "type": "vmess", "server": LOOPBACK, "port": legacy_port,
             "uuid": UUID, "alterId": 1, "cipher": "aes-128-gcm"},
            {"name": "SS2022", "type": "ss", "server": LOOPBACK, "port": ss_port,
             "cipher": "2022-blake3-aes-128-gcm", "password": SS_KEY},
        ]

        def skewed_client(client_binary, ntp, port):
            config = {
                "mixed-port": port, "ntp": ntp, "proxies": nodes,
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                          "DOMAIN,ss.invalid,SS2022", "DOMAIN,legacy.invalid,Legacy", "MATCH,VMess"],
                "hosts": {"vmess.invalid": LOOPBACK, "ss.invalid": LOOPBACK, "legacy.invalid": LOOPBACK},
            }
            return running_service(client_binary, json.dumps(config), port)

        def probe(port, *hosts):
            return {host.split(".")[0]: not rejects(port, host, origin) for host in hosts}

        all_hosts = ("vmess.invalid", "legacy.invalid", "ss.invalid")
        for direction, client_binary, server_binary in (("inbound", reference, binary),
                                                        ("outbound", binary, reference)):
            with running_service(server_binary, json.dumps(server), server_ready):
                # Past legacy timestamps narrow after the first 10-second key refresh.
                time.sleep(11)
                for offset in offsets:
                    with ntp_server(offset) as clock:
                        port, = available_ports(1)
                        with skewed_client(client_binary, ntp_section(clock), port):
                            wait_for_stream(port, ready)
                            synced(clock)
                            results[f"clock-skew-{direction}-{offset}"] = probe(port, *all_hosts)
            # A legacy client 60 seconds behind is accepted only before the first key refresh.
            for label, wait in (("fresh", 0), ("idle", 11)):
                with ntp_server(-60) as clock:
                    port, = available_ports(1)
                    with running_service(server_binary, json.dumps(server), server_ready):
                        time.sleep(wait)
                        with skewed_client(client_binary, ntp_section(clock), port):
                            wait_for_stream(port, ready)
                            synced(clock)
                            results[f"clock-skew-{direction}-legacy-behind-60-{label}"] = probe(
                                port, "legacy.invalid",
                            )
    return results
