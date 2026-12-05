"""Transparent proxy differential cases.

The cases run in a private user and network namespace created with
`unshare -rn`, where the test owns netfilter and routing. A dummy interface
carries the addresses below; nftables intercepts only traffic sent from the
client addresses, so the proxy's own outbound connections stay untouched.
"""

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROXY = "10.0.0.1"
REDIR_CLIENT = "10.0.0.2"
ORIGIN = "10.0.0.3"
TPROXY_CLIENT = "10.0.0.4"
REMOTE = "192.0.2.10"
FAKE_RANGE = "198.18.0.1/16"
TIMEOUT = 5
UP = b"transparent\x00up"
DOWN = b"\xfftransparent down"


def exercise_transparent(binary):
    script = Path(__file__).resolve()
    result = subprocess.run(
        ["unshare", "-rn", sys.executable, "-B", str(script), "--inside", str(Path(binary).resolve())],
        capture_output=True, text=True, timeout=600, cwd=script.parent,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "transparent proxy cases need unprivileged user namespaces "
            f"(unshare -rn) and nftables:\n{result.stdout}\n{result.stderr}"
        )
    return json.loads(result.stdout.strip().splitlines()[-1])


def setup_network(redir, tproxy):
    commands = [
        "ip link set lo up",
        "ip link add d0 type dummy",
        "ip link set d0 up",
        *(f"ip addr add {address}/24 dev d0" for address in (PROXY, REDIR_CLIENT, ORIGIN, TPROXY_CLIENT)),
        "ip route add default dev d0",
        "ip rule add fwmark 1 lookup 100",
        "ip route add local 0.0.0.0/0 dev lo table 100",
    ]
    for command in commands:
        subprocess.run(command.split(), check=True)
    ruleset = f"""
table ip oxidepath {{
    chain output_nat {{
        type nat hook output priority dstnat; policy accept;
        ip saddr {REDIR_CLIENT} meta l4proto tcp redirect to :{redir}
    }}
    chain output_route {{
        type route hook output priority mangle; policy accept;
        ip saddr {TPROXY_CLIENT} meta l4proto {{ tcp, udp }} meta mark set 1
    }}
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        meta mark 1 meta l4proto {{ tcp, udp }} tproxy to 127.0.0.1:{tproxy} accept
    }}
}}
"""
    subprocess.run(["nft", "-f", "-"], input=ruleset, text=True, check=True)


def tcp_origin():
    server = socket.create_server((ORIGIN, 0))
    server.settimeout(0.5)
    return server


def udp_origin(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((ORIGIN, port))
    sock.settimeout(0.5)
    return sock


def run_cases(binary):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import run
    from connection_cases import wait_snapshot
    from controller_cases import LOOPBACK, SECRET, request
    from reload_cases import available_ports, update, wait_for_controller

    mixed, controller, redir, tproxy, dns, named_redir, named_tproxy = available_ports(7)
    setup_network(redir, tproxy)
    results = {}

    def config(extra="", rules=None, *, listeners=()):
        rules = rules or [f"IP-CIDR,{REMOTE}/32,REJECT", "DOMAIN,origin.test,DIRECT", "MATCH,DIRECT"]
        return (
            f"mixed-port: {mixed}\nredir-port: {redir}\ntproxy-port: {tproxy}\n"
            f"external-controller: '{LOOPBACK}:{controller}'\nsecret: {json.dumps(SECRET)}\n"
            f"log-level: silent\nhosts: {{origin.test: {ORIGIN}}}\n"
            f"listeners: {json.dumps(list(listeners))}\n{extra}rules: {json.dumps(rules)}\n"
        )

    for name, contents in (
        ("ports", config()),
        ("redir-only", config().replace(f"tproxy-port: {tproxy}\n", "")),
        ("named", config(listeners=[
            {"name": "r", "type": "redir", "listen": LOOPBACK, "port": named_redir},
            {"name": "t", "type": "tproxy", "listen": LOOPBACK, "port": named_tproxy, "udp": True},
        ])),
        ("named-redir-udp", config(listeners=[
            {"name": "r", "type": "redir", "listen": LOOPBACK, "port": named_redir, "udp": True},
        ])),
        ("negative-port", config().replace(f"redir-port: {redir}", "redir-port: -1")),
    ):
        results[f"transparent-config-{name}"] = run.check_config(binary, contents)

    def describe(entry):
        metadata = entry["metadata"]
        return {
            "network": metadata["network"], "type": metadata["type"],
            "inboundName": metadata["inboundName"], "inbound-port": metadata["inboundPort"],
            "inboundIP": metadata["inboundIP"], "source": metadata["sourceIP"],
            "destination": metadata["destinationIP"], "host": metadata["host"],
            "dnsMode": metadata["dnsMode"], "chains": entry["chains"], "rule": entry["rule"],
        }

    def label_ports(value):
        names = {str(redir): "<redir>", str(tproxy): "<tproxy>", str(named_redir): "<named-redir>",
                 str(named_tproxy): "<named-tproxy>"}
        value["inbound-port"] = names.get(value["inbound-port"], value["inbound-port"])
        return value

    def tracked(source_port):
        state = wait_snapshot(controller, lambda snapshot: any(
            entry["metadata"]["sourcePort"] == str(source_port)
            for entry in snapshot["connections"] or []
        ))
        entry = next(entry for entry in state["connections"]
                     if entry["metadata"]["sourcePort"] == str(source_port))
        return label_ports(describe(entry))

    def tcp(client_address, host, port, origin=None):
        with socket.socket() as client:
            client.bind((client_address, 0))
            client.settimeout(TIMEOUT)
            try:
                client.connect((host, port))
            except OSError as error:
                return {"connect": error.__class__.__name__}
            source = client.getsockname()[1]
            outcome = {"metadata": tracked(source)}
            try:
                client.sendall(UP)
            except OSError:
                outcome["closed"] = True
                return outcome
            if origin is not None:
                try:
                    peer, peer_address = origin.accept()
                except TimeoutError:
                    outcome["origin"] = False
                else:
                    with peer:
                        peer.settimeout(TIMEOUT)
                        outcome["origin"] = peer.recv(len(UP), socket.MSG_WAITALL) == UP
                        outcome["origin-sees-proxy"] = peer_address[0] == PROXY
                        peer.sendall(DOWN)
                        outcome["reply"] = client.recv(len(DOWN), socket.MSG_WAITALL) == DOWN
            else:
                try:
                    outcome["closed"] = client.recv(64) == b""
                except (ConnectionResetError, TimeoutError) as error:
                    outcome["closed"] = error.__class__.__name__
            return outcome

    def udp(client_address, host, port, origin, payload=b"udp transparent"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind((client_address, 0))
            client.settimeout(1)
            client.sendto(payload, (host, port))
            try:
                received, peer = origin.recvfrom(65535)
            except TimeoutError:
                return {"forwarded": False}
            origin.sendto(b"echo:" + received, peer)
            try:
                reply, source = client.recvfrom(65535)
            except TimeoutError:
                reply, source = None, None
            outcome = {
                "forwarded": received == payload, "origin-sees-proxy": peer[0] == PROXY,
                "reply": reply == b"echo:" + payload, "reply-from-target": source == (host, port),
            }
            client.sendto(b"second", (host, port))
            try:
                received, _ = origin.recvfrom(65535)
                outcome["second-forwarded"] = received == b"second"
            except TimeoutError:
                outcome["second-forwarded"] = False
            outcome["metadata"] = tracked(client.getsockname()[1])
            return outcome

    def udp_multiple(client_address, fake, port, origin):
        with udp_origin(0) as second, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind((client_address, 0))
            client.settimeout(TIMEOUT)
            second_port = second.getsockname()[1]
            attempts = [
                (ORIGIN, port, origin, b""),
                (ORIGIN, second_port, second, b"second target"),
                (fake, port, origin, b"fake target"),
                (ORIGIN, port, origin, b"first target"),
            ]
            outcomes = []
            for host, target_port, server, payload in attempts:
                client.sendto(payload, (host, target_port))
                try:
                    received, peer = server.recvfrom(65535)
                    server.sendto(b"echo:" + received, peer)
                    reply, source = client.recvfrom(65535)
                    outcomes.append({
                        "forwarded": received == payload,
                        "reply": reply == b"echo:" + payload,
                        "reply-from-target": source == (host, target_port),
                    })
                except TimeoutError:
                    outcomes.append({"timeout": True})
            return outcomes

    def resolve(name):
        query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        query += b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
        query += struct.pack("!HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(TIMEOUT)
            client.sendto(query, (LOOPBACK, dns))
            answer = client.recv(512)
        return socket.inet_ntoa(answer[-4:])

    fake_dns = (
        f"dns: {{enable: true, listen: '{LOOPBACK}:{dns}', enhanced-mode: fake-ip, "
        f"fake-ip-range: '{FAKE_RANGE}', use-hosts: false, nameserver: ['127.0.0.1:9']}}\n"
    )
    listeners = [
        {"name": "named-redir", "type": "redir", "listen": "0.0.0.0", "port": named_redir},
        {"name": "named-tproxy", "type": "tproxy", "listen": LOOPBACK, "port": named_tproxy,
         "udp": True, "proxy": "REJECT"},
    ]
    with tcp_origin() as origin:
        target = origin.getsockname()[1]
        with udp_origin(target) as datagrams:
            with run.echo_origin(ORIGIN) as ready, run.running_service(
                binary, config(fake_dns, listeners=listeners), mixed,
            ):
                wait_for_controller(controller)
                deadline = time.monotonic() + TIMEOUT
                run.wait_for_forwarding(mixed, "socks5", ORIGIN, ready.server_address[1])
                while time.monotonic() < deadline:
                    try:
                        if tcp(REDIR_CLIENT, ORIGIN, target, origin).get("reply"):
                            break
                    except AssertionError:
                        pass
                    time.sleep(0.05)
                settings = request(controller, "/configs")["body"]
                results["transparent-configs"] = {
                    "redir-port": settings.get("redir-port") == redir,
                    "tproxy-port": settings.get("tproxy-port") == tproxy,
                }
                results["transparent-redir-direct"] = tcp(REDIR_CLIENT, ORIGIN, target, origin)
                results["transparent-redir-reject"] = tcp(REDIR_CLIENT, REMOTE, 80)
                results["transparent-tproxy-direct"] = tcp(TPROXY_CLIENT, ORIGIN, target, origin)
                results["transparent-tproxy-reject"] = tcp(TPROXY_CLIENT, REMOTE, 80)
                fake = resolve("origin.test")
                results["transparent-fake-ip-range"] = fake.startswith("198.18.")
                results["transparent-tproxy-fake-ip"] = tcp(TPROXY_CLIENT, fake, target, origin)
                results["transparent-redir-fake-ip"] = tcp(REDIR_CLIENT, fake, target, origin)
                results["transparent-tproxy-udp"] = udp(TPROXY_CLIENT, ORIGIN, target, datagrams)
                results["transparent-tproxy-udp-fake-ip"] = udp(TPROXY_CLIENT, fake, target, datagrams, b"fake")
                results["transparent-tproxy-udp-multiple-targets"] = udp_multiple(
                    TPROXY_CLIENT, fake, target, datagrams,
                )

                subprocess.run(["nft", "flush", "chain", "ip", "oxidepath", "output_nat"], check=True)
                subprocess.run(["nft", "flush", "chain", "ip", "oxidepath", "prerouting"], check=True)
                subprocess.run(["nft", "add", "rule", "ip", "oxidepath", "output_nat", "ip", "saddr",
                                REDIR_CLIENT, "meta", "l4proto", "tcp", "redirect", "to", f":{named_redir}"],
                               check=True)
                subprocess.run(["nft", "add", "rule", "ip", "oxidepath", "prerouting", "meta", "mark", "1",
                                "meta", "l4proto", "{", "tcp,", "udp", "}", "tproxy", "to",
                                f"127.0.0.1:{named_tproxy}", "accept"], check=True)
                results["transparent-named-redir"] = tcp(REDIR_CLIENT, ORIGIN, target, origin)
                results["transparent-named-tproxy-special-proxy"] = tcp(TPROXY_CLIENT, ORIGIN, target)
                results["transparent-named-tproxy-udp-rejected"] = udp(TPROXY_CLIENT, ORIGIN, target, datagrams)

                results["transparent-reload"] = update(controller, payload=config(
                    fake_dns, [f"IN-PORT,{named_redir},REJECT", "MATCH,DIRECT"], listeners=listeners,
                ))
                results["transparent-reload-named-redir"] = tcp(REDIR_CLIENT, ORIGIN, target, origin)
    return results


def main():
    parser = argparse.ArgumentParser(description="Compare Linux transparent proxy inbounds.")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.environ.setdefault("SKIP_SYSTEM_IPV6_CHECK", "true")
    if args.inside:
        print(json.dumps(run_cases(str(args.inside))))
        return
    import run
    with tempfile.TemporaryDirectory() as directory:
        reference = run.install_reference(args.reference_archive, Path(directory))
        observed = exercise_transparent(reference)
        run.compare(observed, exercise_transparent(reference), "reference repeat")
        if args.observe:
            print(json.dumps(observed, ensure_ascii=False, indent=2))
        else:
            expected = json.loads(Path(__file__).with_name("transparent_expected.json").read_text())
            run.compare(expected, observed, "reference")
        if args.candidate:
            run.compare(observed, exercise_transparent(args.candidate), "candidate")
            print(f"Candidate matches reference on {len(observed)} transparent proxy scenarios.")
        else:
            print(f"Reference repeated consistently on {len(observed)} transparent proxy scenarios.")


if __name__ == "__main__":
    main()
