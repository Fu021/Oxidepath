"""Observe the forwarded body, destination, rule and controller fields after TUN sniffing."""
import argparse
from contextlib import ExitStack
from functools import partial
import json
from pathlib import Path
import select
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, request
from dns_cases import dns_upstream, upstream_response
from reload_cases import available_ports, wait_for_controller
from sniffer_quic_cases import initial_datagrams
from shadowsocks_cases import stream_origin
from sniffer_cases import ORIGINAL_HOST, SNIFF_HOST, http2_request, server_at, tls_hello
from tun_cases import CLIENT, DEVICE, ORIGIN, PROXY, command, dns_packet
from tun_named_cases import setup_network, wait_for_device
import run


def exchange(controller, dest, port, body):
    with socket.socket() as client:
        client.bind((CLIENT, 0))
        source = str(client.getsockname()[1])
        client.settimeout(5)
        client.connect((dest, port))
        client.sendall(body)
        packet = client.recv(len(body) + 1, socket.MSG_WAITALL)

        return {"forwarded": packet[1:] == body, "origin": packet[:1].decode()} | metadata(controller, source, port)


def metadata(controller, source, port):
    def matching(snapshot):
        return next((entry for entry in snapshot["connections"] or []
                     if entry["metadata"]["sourcePort"] == source
                     and entry["metadata"]["destinationPort"] == str(port)), None)

    entry = matching(wait_snapshot(controller, matching))
    info = entry["metadata"]
    return {
        "rule": entry["rule"], "host": info["host"], "sniff": info.get("sniffHost"),
        "destination": info["destinationIP"], "dns": info["dnsMode"],
    }


def datagram(controller, dest, port, payloads, origins):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((CLIENT, 0))
        client.settimeout(5)
        source = str(client.getsockname()[1])
        for packet in payloads:
            client.sendto(packet, (dest, port))
        ready, _, _ = select.select(origins, [], [], 5)
        if len(ready) != 1:
            raise TimeoutError("no unique UDP origin")
        origin = ready[0]
        origin.settimeout(4)
        frames = [origin.recvfrom(65535) for _ in payloads]
        remote = frames[0][1]
        origin.sendto(b"response", remote)
        reply, target = client.recvfrom(65535)
        return {
            "forwarded": frames == [(payload, remote) for payload in payloads], "origin": str(origins.index(origin) + 1),
            "reply": reply == b"response", "source": target == (dest, port),
        } | metadata(controller, source, port)


def mapped(packet, queries, protocol, *, ttl):
    return upstream_response(packet, queries, protocol, {(ORIGINAL_HOST + ".", 1): (ORIGIN, ttl)})


def route_through_tun():
    if not wait_for_device(DEVICE):
        raise TimeoutError("device missing")
    for route in (f"{ORIGIN}/32", "198.18.0.0/16"):
        command("ip", "route", "replace", route, "dev", DEVICE, "table", "101")


def probe(binary, stack, reference):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("requires an isolated network namespace")
    setup_network()
    cases = {}
    with stream_origin() as ready:
        initial = initial_datagrams(reference, run.running_service, ready)
        if len(initial) < 2:
            raise RuntimeError("incomplete QUIC fixture")
        initial = initial[:2]
    http = f"GET /test HTTP/1.1\r\nHost: {SNIFF_HOST}:81\r\n\r\n".encode()
    for label, kind, body, options in (
        ("http", "HTTP", http, {}),
        ("tls", "TLS", tls_hello(SNIFF_HOST), {}),
        ("h2", "HTTP", http2_request(SNIFF_HOST), {}),
        ("skip-host", "HTTP", http, {"skip-domain": [SNIFF_HOST]}),
        ("skip-source", "HTTP", http, {"skip-src-address": [f"{CLIENT}/32"]}),
        ("skip-destination", "HTTP", http, {"skip-dst-address": [f"{ORIGIN}/32"]}),
        ("force", "HTTP", http, {"force-domain": [ORIGINAL_HOST]}),
        ("force-skip-fake", "HTTP", http, {"force-domain": [ORIGINAL_HOST], "skip-dst-address": ["198.18.0.0/16"]}),
        ("force-skip-origin", "HTTP", http, {"force-domain": [ORIGINAL_HOST], "skip-dst-address": [f"{ORIGIN}/32"]}),
        ("force-off", "HTTP", http, {"force-domain": [ORIGINAL_HOST], "parse-pure-ip": False}),
        ("no-pure-ip", "HTTP", http, {"parse-pure-ip": False}),
        ("disabled", "HTTP", http, {"enable": False}),
        ("rule-only", "HTTP", http, {}),
        ("mapped-default", "HTTP", http, {}),
        ("mapped-disabled", "HTTP", http, {"force-dns-mapping": False}),
        ("mapped-force", "HTTP", http, {"force-dns-mapping": False, "force-domain": [ORIGINAL_HOST]}),
        ("mapped-rule", "TLS", tls_hello(SNIFF_HOST), {}),
        ("mapped-skip", "HTTP", http, {"skip-domain": [SNIFF_HOST]}),
        ("quic", "QUIC", initial, {}),
        ("quic-rule", "QUIC", initial, {}),
        ("quic-skip", "QUIC", initial, {"skip-domain": [SNIFF_HOST]}),
        ("quic-force", "QUIC", initial, {"force-domain": [ORIGINAL_HOST]}),
        ("quic-plain", "QUIC", [b"ordinary data"], {}),
        ("quic-off", "QUIC", initial, {"parse-pure-ip": False}),
        ("quic-off-force", "QUIC", initial, {"parse-pure-ip": False, "force-domain": [ORIGINAL_HOST]}),
        ("quic-skip-fake", "QUIC", initial, {"skip-dst-address": ["198.18.0.0/16"]}),
        ("mapped-quic-nomap", "QUIC", initial, {"force-dns-mapping": False}),
        ("mapped-quic-off", "QUIC", initial, {"parse-pure-ip": False}),
        ("mapped-quic", "QUIC", initial, {}),
        ("force-rule", "HTTP", http, {"force-domain": [ORIGINAL_HOST]}),
    ):
        mixed, controller, dns = available_ports(3)
        with ExitStack() as ctx:
            if kind == "QUIC":
                servers = []
                port = 0
                for ip in (ORIGIN, PROXY):
                    server = ctx.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    server.bind((ip, port))
                    port = server.getsockname()[1]
                    servers.append(server)
            else:
                port = ctx.enter_context(server_at(ORIGIN, 0, b"1", len(body)))
                ctx.enter_context(server_at(PROXY, port, b"2", len(body)))
            override = label not in ("rule-only", "force-rule", "mapped-rule", "quic-rule")
            config = {
                "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}",
                "log-level": "silent", "hosts": {ORIGINAL_HOST: ORIGIN, SNIFF_HOST: PROXY},
                "tun": {"enable": True, "device": DEVICE, "stack": stack, "auto-route": False,
                        "auto-detect-interface": False, "inet6-address": [], "dns-hijack": []},
                "dns": {"enable": True, "listen": f"{LOOPBACK}:{dns}", "enhanced-mode": "fake-ip",
                        "fake-ip-range": "198.18.0.1/16", "use-hosts": False, "nameserver": ["127.0.0.1:9"]},
                "sniffer": {"enable": True, "sniff": {kind: {"ports": [port], "override-destination": override}}} | options,
                "rules": [f"DOMAIN,{SNIFF_HOST},DIRECT", f"DOMAIN-SUFFIX,invalid,DIRECT", "MATCH,DIRECT"],
            }
            mapping = label.startswith("mapped-")
            lifecycle = label in ("mapped-disabled", "mapped-quic-off")
            if mapping:
                upstream = ctx.enter_context(dns_upstream(partial(mapped, ttl=1 if lifecycle else 600)))
                config["dns"].update({"enhanced-mode": "redir-host",
                                      "nameserver": [f"{LOOPBACK}:{upstream.server_address[1]}"]})
            with run.running_service(binary, json.dumps(config), mixed):
                wait_for_controller(controller)
                route_through_tun()
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(5)
                    client.sendto(dns_packet(ORIGINAL_HOST + ".", "A", 0x1234), (LOOPBACK, dns))
                    fake = socket.inet_ntoa(client.recv(512)[-4:])
                    if not (fake == ORIGIN if mapping else fake.startswith("198.18.")):
                        raise AssertionError(f"unexpected DNS reply {fake} for {label}")
                # When a fake-IP record is missing, TCP can still recover a domain
                # from the request. UDP must not forward either Initial.
                if label == "http":
                    with socket.socket() as client:
                        client.bind((CLIENT, 0))
                        client.settimeout(1)
                        try:
                            client.connect(("198.18.250.123", port))
                            client.sendall(body)
                            forwarded = bool(client.recv(1))
                        except (ConnectionError, TimeoutError):
                            forwarded = False
                        cases["unassigned-tcp"] = forwarded
                if label == "quic":
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                        client.bind((CLIENT, 0))
                        for packet in body:
                            client.sendto(packet, ("198.18.250.123", port))
                        received, _, _ = select.select(servers, [], [], 0.6)
                        cases["unassigned-udp"] = bool(received)
                        for server in received:
                            server.settimeout(0.1)
                            while select.select([server], [], [], 0.1)[0]:
                                server.recvfrom(65535)
                targets = [("redir", fake)] if mapping else [("literal", ORIGIN), ("fake", fake)]
                # A cached address still needs the right domain rule on a new
                # flow, after the answer expires and after a hot reload.
                if lifecycle:
                    targets.extend((("expired", fake), ("reloaded", fake)))
                for mode, ip in targets:
                    key = f"{mode}-{label}"
                    try:
                        if mode == "expired":
                            time.sleep(1.5)
                        if mode == "reloaded":
                            result = request(controller, "/configs?force=true", "PUT",
                                             value={"payload": json.dumps(config)})
                            if result["status"] != 204:
                                raise RuntimeError(f"TUN reload failed: {result}")
                            wait_for_controller(controller)
                            route_through_tun()
                        if kind == "QUIC":
                            cases[key] = datagram(controller, ip, port, body, servers)
                        else:
                            cases[key] = exchange(controller, ip, port, body)
                    except Exception as exc:
                        raise RuntimeError(f"{stack} {key} failed") from exc
    return cases


def exercise(binary, stack, reference):
    args = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()),
            "--inside", str(binary.resolve()), str(reference.resolve()), "--stack", stack]
    result = subprocess.run(args, capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"TUN sniff checks failed:\n{result.stdout}\n{result.stderr}")
    return json.loads(result.stdout)


def main():
    stacks = ("gvisor", "system", "mixed", "mips")
    parser = argparse.ArgumentParser(description="Compare Linux TUN sniffing and DNS mapping.")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--inside", nargs=2, type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--stack", choices=stacks)
    args = parser.parse_args()
    if args.inside:
        binary, reference = args.inside
        print(json.dumps(probe(binary, args.stack, reference), sort_keys=True))
        return

    expected = json.loads(Path(__file__).with_name("tun_sniff_expected.json").read_text())
    with TemporaryDirectory() as temporary:
        reference = run.install_reference(args.reference_archive, Path(temporary))
        for stack in ([args.stack] if args.stack else stacks):
            official = exercise(reference, stack, reference)
            run.compare(official, exercise(reference, stack, reference), f"{stack} reference repeat")
            run.compare(expected, official, f"{stack} reference")
            if args.candidate:
                run.compare(official, exercise(args.candidate, stack, reference), f"{stack} candidate")
            print(f"{stack}: {len(official)} TUN sniff checks passed", flush=True)


if __name__ == "__main__":
    main()
