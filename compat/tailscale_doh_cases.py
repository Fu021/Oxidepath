"""Tailnet resolver choices, request bytes and DNS replies in an isolated loopback network."""

from base64 import urlsafe_b64decode
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager, ExitStack
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import socket
from socketserver import UDPServer
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
from typing import NamedTuple
from urllib.parse import urlsplit, parse_qs

from dns_cases import read_name, UdpUpstream, upstream_response
from doh_cases import DnsHttpUpstream, h2_upstream
from easytier_cases import dns_query, echo_servers
from reload_cases import available_ports, wait_for_controller
import tailscale_cases as base
from tls_fixtures import certificate_authority, issue_certificate


def answer(packet, queries, protocol):
    name, _ = read_name(packet, 12)
    ip = "192.0.2.17" if protocol == "udp" else "192.0.2.45"
    return upstream_response(packet, queries, protocol, {(name, 1): (ip, 60), (name, 28): ("2001:db8::45", 60)})


class Handler(DnsHttpUpstream):
    def setup(self):
        super().setup()
        # Let the resolver's ten-second timer expire before the fixture closes an idle client.
        self.request.settimeout(30)

    def do_POST(self):
        self.reply(self.rfile.read(int(self.headers["Content-Length"])))

    def do_GET(self):
        encoded = parse_qs(urlsplit(self.path).query)["dns"][0]
        self.reply(urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))

    def reply(self, packet):
        name, _ = read_name(packet, 12)
        if before_reply := getattr(self.server, "before_reply", None):
            before_reply(name)
        host = self.headers["Host"].partition(":")[0]
        agent = self.headers.get("User-Agent", "")
        if agent.startswith(("tailscaled/", "oxidepath/")):
            agent = "<agent>"
        mode = self.connection.version() if isinstance(self.connection, ssl.SSLSocket) else self.server.mode
        # Headscale adds the node name, OS and tailnet IP to explicit NextDNS URLs.
        path = self.path if self.command == "POST" else urlsplit(self.path).path
        self.server.observed.add((name, self.command, host, path, self.headers.get("Accept"),
                                  self.headers.get("Content-Type"), agent, packet.hex(), mode))
        if name.endswith((".public.test.", ".h2.test.", ".peer.test.")):
            client = self.headers["x-fixture-client-port"] if mode == "h2" else self.client_address[1]
            self.server.sessions[name] = (host, client)
        body = answer(packet, self.server.queries, "http")
        self.send_response(503 if name.startswith("status.") else 200)
        self.send_header("Content-Type", "text/plain" if name.startswith("mime.") else "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def serve(server, certificate=None, mode="http", tls12=False):
    with server:
        if certificate:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            if tls12:
                tls.maximum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(*certificate)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.queries = Counter()
        server.sessions = {}
        server.observed = set()
        server.respond = answer
        server.mode = mode
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


class IPv6Server(UDPServer):
    address_family = socket.AF_INET6


class ResolverLab(NamedTuple):
    pid: int
    dns: int
    split: dict
    endpoints: list
    fallback: UDPServer
    profile: UDPServer
    control: base.Headscale
    peer: str


@contextmanager
def resolver_lab(binary, h2_fixture):
    """Isolate the test providers, headscale and tailnet peer from the host network."""
    from run import running_process

    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("requires an isolated network namespace")
    providers = ["8.8.8.8", "45.90.28.0", "76.76.2.22", "1.1.1.3"]
    profile_ip = "2a07:a8c0::ab:ab03"
    for command in ("ip link set lo up", "ip link add d0 type dummy",
                    f"ip addr add {base.SUBNET_IP}/24 dev d0", "ip link set d0 up"):
        subprocess.run(command.split(), check=True)
    for ip in [*providers, "1.1.1.1", "9.9.9.9"]:
        subprocess.run(["ip", "address", "add", ip + "/32", "dev", "lo"], check=True)
    subprocess.run(["ip", "-6", "addr", "add", profile_ip + "/128", "dev", "lo", "nodad"], check=True)
    with TemporaryDirectory() as temporary, echo_servers() as echo, ExitStack() as stack:
        directory = Path(temporary)
        ca = certificate_authority(directory)
        names = ["dns.google", "dns.nextdns.io", "dns.controld.com", "cloudflare-dns.com", "dns.quad9.net"]
        san = ",".join("DNS:" + name for name in names) + ",IP:127.0.0.1"
        cert = issue_certificate(directory, ca, "resolver", f"subjectAltName={san}\nextendedKeyUsage=serverAuth\n")
        endpoints = []
        for ip in [*providers, "127.0.0.1"]:
            endpoints.append(stack.enter_context(serve(ThreadingHTTPServer((ip, 443), Handler), cert)))
        old = ThreadingHTTPServer(("9.9.9.9", 443), Handler)
        endpoints.append(stack.enter_context(serve(old, cert, tls12=True)))
        plain = stack.enter_context(serve(ThreadingHTTPServer(("127.0.0.1", 0), Handler)))
        backend = stack.enter_context(serve(ThreadingHTTPServer(("127.0.0.1", 0), Handler), mode="h2"))
        endpoints.extend((plain, backend))
        stack.enter_context(h2_upstream(h2_fixture, backend, *cert, bind="1.1.1.1:443"))
        fallback = stack.enter_context(serve(UDPServer(("8.8.8.8", 53), UdpUpstream)))
        profile = stack.enter_context(serve(IPv6Server((profile_ip, 53), UdpUpstream)))
        split = {
            "public.test": ["https://dns.google/dns-query"],
            "internal.test": ["https://127.0.0.1/dns-query"],
            "peer.test": [f"http://127.0.0.1:{plain.server_port}/dns-query?test=1"],
            "upgrade.test": ["8.8.8.8", "8.8.4.4"],
            "path.test": ["https://dns.google/other"],
            "profile.test": ["https://dns.nextdns.io/abab03/work?x=1"],
            "next.test": [profile_ip],
            "tls12.test": ["https://dns.quad9.net/dns-query"],
            "wrongname.test": ["https://family.cloudflare-dns.com/dns-query"],
            "h2.test": ["https://cloudflare-dns.com/dns-query"],
            "control.test": ["https://dns.controld.com/mytest"],
        }
        with base.coordination(directory, ca, split=split) as (control, url, cli, daemon), \
                base.peer_node(directory, ca, control, url, cli, daemon) as peer:
            mixed, api, dns = available_ports(3)
            config = base.proxy_config(mixed, api, dns, ca, **{"auth-key": control.key(), "control-url": url})
            with running_process(binary, json.dumps(config), mixed,
                                 environment={"SSL_CERT_FILE": str(ca[0])}) as (_, process):
                wait_for_controller(api)
                peer_ip = next(ip for ip in peer if "." in ip)
                base.warm_up(mixed, peer_ip, echo)
                yield ResolverLab(process.pid, dns, split, endpoints, fallback, profile, control, peer_ip)


def rename_sessions(lab):
    """A MagicDNS name change updates the map without changing the DNS routes."""
    def request(prefix):
        clients = {}
        for suffix in ("public.test", "h2.test", "peer.test"):
            name = f"{prefix}.{suffix}"
            result = dns_query(lab.dns, name, 1)
            if result.get("rcode") or not result.get("answers"):
                raise RuntimeError(f"Missing resolver reply for {name}: {result}")
            clients[suffix] = next(server.sessions[name + "."] for server in lab.endpoints
                                   if name + "." in server.sessions)
        return clients

    def renamed():
        nonlocal touched
        # Keep the sessions active even if propagation takes longer than the
        # resolver's ten-second idle timeout. Use fresh names to skip DNS caches.
        if time.monotonic() - touched > 2:
            request(f"keep{time.monotonic_ns()}")
            touched = time.monotonic()
        result = dns_query(lab.dns, "renamed." + base.DOMAIN, 1)
        return any(record[4] == lab.peer for record in result.get("answers", []))

    node = lab.control.node("peer")
    before = request("before")
    touched = time.monotonic()
    lab.control.run("nodes", "rename", "-i", str(node["id"]), "renamed")
    time.sleep(1.6)
    base.wait_for(renamed, 25, "renamed peer via MagicDNS")
    after = request("after")
    return {"tailscale-doh-rename-" + name: bool(key[1] and key == after[name])
            for name, key in before.items()}


BUSY_NAMES = ("active.public.test", "waiter.public.test")
BUSY_TIMEOUT = 2


class SessionProbe(NamedTuple):
    delivered: list
    reused: bool
    answers: list
    elapsed_ms: float | None


def available_session(lab):
    """Pause the second TLS handshake until both DNS replies can use the first connection."""
    server, = (s for s in lab.endpoints if s.server_address == ("8.8.8.8", 443))
    active, dialing = Event(), Event()
    answer, accept = Event(), Event()
    first, second = BUSY_NAMES
    original = server.get_request

    def hold_response(name):
        if name == first + ".":
            active.set()
            if not answer.wait(10):
                raise RuntimeError("first answer was not released")

    def hold_handshake():
        if active.is_set():
            dialing.set()
            if not accept.wait(10):
                raise RuntimeError("second handshake was not released")
        return original()

    server.before_reply = hold_response
    server.get_request = hold_handshake
    with ThreadPoolExecutor(2) as workers:
        try:
            a = workers.submit(dns_query, lab.dns, first, 1)
            if not active.wait(5):
                raise RuntimeError("first request did not reach the HTTP/1.1 resolver")
            b = workers.submit(dns_query, lab.dns, second, 1)
            if not dialing.wait(5):
                raise RuntimeError("second request did not dial the busy resolver")
            start = time.perf_counter()
            answer.set()
            done, pending = wait([a, b], timeout=BUSY_TIMEOUT)
            elapsed_ms = None if pending else round((time.perf_counter() - start) * 1000, 3)
        finally:
            answer.set()
            accept.set()
            server.get_request = original
            del server.before_reply
        replies = [a.result(), b.result()]
        reused = server.sessions[first + "."] == server.sessions[second + "."]
        return SessionProbe([a in done, b in done], reused, replies, elapsed_ms)


def observe(binary, h2_fixture):
    with resolver_lab(binary, h2_fixture) as lab:
        dns, endpoints = lab.dns, lab.endpoints
        results = {}
        for domain in lab.split:
            probes = ["ok"]
            if domain in ("public.test", "peer.test", "h2.test"):
                probes += ["v6", "mime", "status"]
            if domain in ("upgrade.test", "next.test"):
                probes.append("mime")
            for prefix in probes:
                name = prefix + "." + domain
                results["tailscale-doh-" + name] = dns_query(dns, name, 28 if prefix == "v6" else 1)
        # Preserve every distinct request, including retries whose format changed.
        results["tailscale-doh-requests"] = sorted(set().union(*(server.observed for server in endpoints)))
        results["tailscale-doh-udp"] = sorted(name for _, name, _ in lab.fallback.queries)
        results["tailscale-doh-profile-udp"] = sorted(name for _, name, _ in lab.profile.queries)
        sessions = {name: key for server in endpoints for name, key in server.sessions.items()}
        for suffix in ("public.test.", "peer.test.", "h2.test."):
            first = sessions.get("ok." + suffix)
            second = sessions.get("v6." + suffix)
            results["tailscale-doh-reuse-" + suffix[:-1]] = bool(first and first[1] and first == second)
        results.update(rename_sessions(lab))
        busy = available_session(lab)
        results["tailscale-doh-busy-delivered"] = busy.delivered
        results["tailscale-doh-busy-reused"] = busy.reused
        results["tailscale-doh-busy-answers"] = busy.answers
        return results


def exercise_tailscale_doh(binary, h2_fixture):
    base.packages()
    command = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()),
               str(Path(binary).resolve()), str(Path(h2_fixture).resolve())]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=180)
    if completed.returncode:
        raise RuntimeError(f"Tailscale DoH checks failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


if __name__ == "__main__":
    print(json.dumps(observe(sys.argv[1], sys.argv[2]), sort_keys=True))
