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
from itertools import count
from pathlib import Path

PROXY = "10.0.0.1"
REDIR_CLIENT = "10.0.0.2"
ORIGIN = "10.0.0.3"
TPROXY_CLIENT = "10.0.0.4"
REMOTE = "192.0.2.10"
FAKE_RANGE = "198.18.0.1/16"
PROXY6 = "fd00:1::1"
REDIR_CLIENT6 = "fd00:1::2"
ORIGIN6 = "fd00:1::3"
TPROXY_CLIENT6 = "fd00:1::4"
REMOTE6 = "2001:db8::10"
FAKE_RANGE6 = "fd00:2::1/120"
LISTENER_PORTS = range(18080, 18087)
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
            f"transparent proxy cases failed in the network namespace:\n{result.stdout}\n{result.stderr}"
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
    intercept("ip", REDIR_CLIENT, TPROXY_CLIENT, redir, f"127.0.0.1:{tproxy}")


def setup_ipv6(redir, tproxy):
    commands = [
        *(f"ip -6 addr add {address}/64 dev d0 nodad"
          for address in (PROXY6, REDIR_CLIENT6, ORIGIN6, TPROXY_CLIENT6)),
        "ip -6 route add default dev d0",
        "ip -6 rule add fwmark 1 lookup 100",
        "ip -6 route add local ::/0 dev lo table 100",
    ]
    for command in commands:
        subprocess.run(command.split(), check=True)
    intercept("ip6", REDIR_CLIENT6, TPROXY_CLIENT6, redir, f"[::1]:{tproxy}")


def intercept(family, redir_client, tproxy_client, redir_port, tproxy_address, *, replace=False):
    ruleset = f"delete table {family} oxidepath\n" if replace else ""
    ruleset += f"""
table {family} oxidepath {{
    chain output_nat {{
        type nat hook output priority dstnat; policy accept;
        {family} saddr {redir_client} meta l4proto tcp redirect to :{redir_port}
    }}
    chain output_route {{
        type route hook output priority mangle; policy accept;
        {family} saddr {tproxy_client} meta l4proto {{ tcp, udp }} meta mark set 1
    }}
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        meta mark 1 meta l4proto {{ tcp, udp }} tproxy to {tproxy_address} accept
    }}
}}
"""
    subprocess.run(["nft", "-f", "-"], input=ruleset, text=True, check=True)


def address_family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def origin_source(address):
    if address_family(address) == socket.AF_INET6:
        return {"origin-source": address}
    return {"origin-sees-proxy": address == PROXY}


def tcp_origin(address=ORIGIN):
    server = socket.create_server((address, 0), family=address_family(address))
    server.settimeout(0.5)
    return server


def udp_origin(port, address=ORIGIN):
    sock = socket.socket(address_family(address), socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, port))
    sock.settimeout(0.5)
    return sock


def run_cases(binary):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import run
    from connection_cases import wait_snapshot
    from controller_cases import LOOPBACK, SECRET, request
    from reload_cases import update, wait_for_controller

    mixed, controller, redir, tproxy, dns, named_redir, named_tproxy = LISTENER_PORTS
    setup_network(redir, tproxy)
    results = {}

    def config(extra="", rules=None, *, listeners=(), host_address=ORIGIN):
        rules = rules or [f"IP-CIDR,{REMOTE}/32,REJECT", "DOMAIN,origin.test,DIRECT", "MATCH,DIRECT"]
        return (
            f"mixed-port: {mixed}\nredir-port: {redir}\ntproxy-port: {tproxy}\n"
            f"external-controller: '{LOOPBACK}:{controller}'\nsecret: {json.dumps(SECRET)}\n"
            f"log-level: silent\nhosts: {{origin.test: '{host_address}'}}\n"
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
        ("dscp-ranges", config(rules=["DSCP,0/8-16/46/63,DIRECT"])),
        ("dscp-overflow", config(rules=["DSCP,60-64,DIRECT"])),
        ("dscp-negative", config(rules=["DSCP,-1,DIRECT"])),
        ("dscp-wildcard", config(rules=["DSCP,*,DIRECT"])),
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

    # 同一个隔离网络内多次切换 REDIRECT，旧的连接跟踪记录可能还在。
    # 每次探测使用独立源端口，避免新连接重用映射或被改写端口。
    source_ports = count(19000)

    def tracked(client, *, include_dscp=False):
        source_ip, source_port = client.getsockname()[:2]
        network = "udp" if client.type == socket.SOCK_DGRAM else "tcp"

        def matches(entry):
            metadata = entry["metadata"]
            return (metadata["network"], metadata["sourceIP"], metadata["sourcePort"]) == (
                network, source_ip, str(source_port),
            )

        try:
            state = wait_snapshot(controller, lambda snapshot: any(
                matches(entry) for entry in snapshot["connections"] or []
            ))
        except AssertionError as error:
            error.add_note(f"Expected {network} source {source_ip}:{source_port}")
            raise
        entry = next(entry for entry in state["connections"] if matches(entry))
        metadata = label_ports(describe(entry))
        if include_dscp:
            metadata["dscp"] = entry["metadata"]["dscp"]
        return metadata

    def tcp(client_address, host, port, origin=None):
        with socket.socket(address_family(client_address)) as client:
            client.bind((client_address, next(source_ports)))
            client.settimeout(TIMEOUT)
            try:
                client.connect((host, port))
            except OSError as error:
                return {"connect": error.__class__.__name__}
            outcome = {"metadata": tracked(client)}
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
                        outcome.update(origin_source(peer_address[0]))
                        peer.sendall(DOWN)
                        outcome["reply"] = client.recv(len(DOWN), socket.MSG_WAITALL) == DOWN
            else:
                try:
                    outcome["closed"] = client.recv(64) == b""
                except (ConnectionResetError, TimeoutError) as error:
                    outcome["closed"] = error.__class__.__name__
            return outcome

    def udp(client_address, host, port, origin, payload=b"udp transparent", *, traffic_class=None):
        with socket.socket(address_family(client_address), socket.SOCK_DGRAM) as client:
            if traffic_class is not None:
                level, option = (
                    (socket.IPPROTO_IPV6, socket.IPV6_TCLASS) if client.family == socket.AF_INET6
                    else (socket.IPPROTO_IP, socket.IP_TOS)
                )
                client.setsockopt(level, option, traffic_class)
            client.bind((client_address, next(source_ports)))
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
                "forwarded": received == payload, **origin_source(peer[0]),
                "reply": reply == b"echo:" + payload,
                "reply-from-target": source is not None and source[:2] == (host, port),
            }
            client.sendto(b"second", (host, port))
            try:
                received, _ = origin.recvfrom(65535)
                outcome["second-forwarded"] = received == b"second"
            except TimeoutError:
                outcome["second-forwarded"] = False
            outcome["metadata"] = tracked(client, include_dscp=traffic_class is not None)
            return outcome

    def udp_multiple(client_address, fake, port, origin):
        address = origin.getsockname()[0]
        with udp_origin(0, address) as second, socket.socket(address_family(address), socket.SOCK_DGRAM) as client:
            client.bind((client_address, next(source_ports)))
            client.settimeout(TIMEOUT)
            second_port = second.getsockname()[1]
            attempts = [
                (address, port, origin, b""),
                (address, second_port, second, b"second target"),
                (fake, port, origin, b"fake target"),
                (address, port, origin, b"first target"),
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
                        "reply-from-target": source[:2] == (host, target_port),
                    })
                except TimeoutError:
                    outcomes.append({"timeout": True})
            return outcomes

    def resolve(name, family=socket.AF_INET):
        query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        query += b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
        ipv6 = family == socket.AF_INET6
        query += struct.pack("!HH", 28 if ipv6 else 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(TIMEOUT)
            client.sendto(query, (LOOPBACK, dns))
            answer = client.recv(512)
        return socket.inet_ntop(family, answer[-16:] if ipv6 else answer[-4:])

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

                intercept("ip", REDIR_CLIENT, TPROXY_CLIENT, redir, f"127.0.0.1:{redir}", replace=True)
                results["transparent-redir-udp"] = udp(TPROXY_CLIENT, ORIGIN, target, datagrams)
                for label, first, second in (
                    ("swap", tproxy, redir), ("retry", tproxy, redir), ("disable", 0, 0), ("restore", redir, tproxy),
                ):
                    status = request(controller, "/configs", "PATCH", value={
                        "redir-port": first, "tproxy-port": second,
                    })["status"]
                    settings = request(controller, "/configs")["body"]
                    results[f"transparent-patch-{label}"] = {
                        "status": status,
                        "redir": settings["redir-port"],
                        "tproxy": settings["tproxy-port"],
                    }
                results["transparent-restored-redir-tcp"] = tcp(REDIR_CLIENT, ORIGIN, target, origin)
                results["transparent-restored-redir-udp"] = udp(TPROXY_CLIENT, ORIGIN, target, datagrams)
                intercept("ip", REDIR_CLIENT, TPROXY_CLIENT, named_redir, f"127.0.0.1:{named_tproxy}", replace=True)
                results["transparent-named-redir"] = tcp(REDIR_CLIENT, ORIGIN, target, origin)
                results["transparent-named-tproxy-special-proxy"] = tcp(TPROXY_CLIENT, ORIGIN, target)
                results["transparent-named-tproxy-udp-rejected"] = udp(TPROXY_CLIENT, ORIGIN, target, datagrams)

                results["transparent-reload"] = update(controller, payload=config(
                    fake_dns, [f"IN-PORT,{named_redir},REJECT", "MATCH,DIRECT"], listeners=listeners,
                ))
                results["transparent-reload-named-redir"] = tcp(REDIR_CLIENT, ORIGIN, target, origin)

    setup_ipv6(redir, tproxy)
    ipv6_dns = (
        f"ipv6: true\nallow-lan: true\ndns: {{enable: true, ipv6: true, listen: '{LOOPBACK}:{dns}', "
        f"enhanced-mode: fake-ip, fake-ip-range: '{FAKE_RANGE}', fake-ip-range6: '{FAKE_RANGE6}', "
        "use-hosts: false, nameserver: ['127.0.0.1:9']}\n"
    )
    ipv6_listeners = [
        {"name": "named-redir", "type": "redir", "listen": "::1", "port": named_redir},
        {"name": "named-tproxy", "type": "tproxy", "listen": "::1", "port": named_tproxy, "udp": True},
    ]
    contents = config(
        ipv6_dns, [f"IP-CIDR6,{REMOTE6}/128,REJECT", "DOMAIN,origin.test,DIRECT", "MATCH,DIRECT"],
        listeners=ipv6_listeners, host_address=ORIGIN6,
    )
    with tcp_origin(ORIGIN6) as origin:
        target = origin.getsockname()[1]
        with udp_origin(target, ORIGIN6) as datagrams, run.echo_origin(ORIGIN6) as ready:
            with run.running_service(binary, contents, mixed):
                wait_for_controller(controller)
                run.wait_for_forwarding(mixed, "socks5", ORIGIN6, ready.server_address[1])
                results["transparent-ipv6-redir-direct"] = tcp(REDIR_CLIENT6, ORIGIN6, target, origin)
                results["transparent-ipv6-redir-reject"] = tcp(REDIR_CLIENT6, REMOTE6, 80)
                results["transparent-ipv6-tproxy-direct"] = tcp(TPROXY_CLIENT6, ORIGIN6, target, origin)
                results["transparent-ipv6-tproxy-reject"] = tcp(TPROXY_CLIENT6, REMOTE6, 80)
                results["transparent-ipv6-tproxy-udp"] = udp(TPROXY_CLIENT6, ORIGIN6, target, datagrams)
                fake = resolve("origin.test", socket.AF_INET6)
                results["transparent-ipv6-fake-ip-range"] = fake.startswith("fd00:2::")
                results["transparent-ipv6-redir-fake-ip"] = tcp(REDIR_CLIENT6, fake, target, origin)
                results["transparent-ipv6-tproxy-fake-ip"] = tcp(TPROXY_CLIENT6, fake, target, origin)
                results["transparent-ipv6-tproxy-udp-fake-ip"] = udp(
                    TPROXY_CLIENT6, fake, target, datagrams, b"",
                )
                results["transparent-ipv6-udp-multiple-targets"] = udp_multiple(
                    TPROXY_CLIENT6, fake, target, datagrams,
                )
                intercept("ip6", REDIR_CLIENT6, TPROXY_CLIENT6, redir, f"[::1]:{redir}", replace=True)
                results["transparent-ipv6-redir-udp"] = udp(TPROXY_CLIENT6, ORIGIN6, target, datagrams)
                intercept(
                    "ip6", REDIR_CLIENT6, TPROXY_CLIENT6, named_redir, f"[::1]:{named_tproxy}", replace=True,
                )
                results["transparent-ipv6-named-redir"] = tcp(REDIR_CLIENT6, ORIGIN6, target, origin)
                results["transparent-ipv6-named-tproxy-tcp"] = tcp(TPROXY_CLIENT6, ORIGIN6, target, origin)
                results["transparent-ipv6-named-tproxy-udp"] = udp(TPROXY_CLIENT6, ORIGIN6, target, datagrams)
                results["transparent-ipv6-reload"] = update(controller, payload=config(
                    ipv6_dns, [f"IN-PORT,{named_redir},REJECT", "MATCH,DIRECT"],
                    listeners=ipv6_listeners, host_address=ORIGIN6,
                ))
                results["transparent-ipv6-reload-redir"] = tcp(REDIR_CLIENT6, ORIGIN6, target, origin)
                results["transparent-ipv6-reload-tproxy"] = udp(
                    TPROXY_CLIENT6, ORIGIN6, target, datagrams, b"after reload",
                )
    intercept("ip", REDIR_CLIENT, TPROXY_CLIENT, redir, f"127.0.0.1:{tproxy}", replace=True)
    intercept("ip6", REDIR_CLIENT6, TPROXY_CLIENT6, redir, f"[::1]:{tproxy}", replace=True)
    with (
        run.echo_origin() as ready,
        udp_origin(0) as datagrams,
        udp_origin(0, ORIGIN6) as datagrams6,
    ):
        def dscp_probe(label, client, host, origin, value):
            outcome = udp(
                client, host, origin.getsockname()[1], origin,
                traffic_class=value,
            )
            results[f"transparent-dscp-{label}"] = {
                "forwarded": outcome["forwarded"],
                "dscp": outcome["metadata"]["dscp"] if outcome["forwarded"] else None,
            }

        ready_port = ready.server_address[1]
        dual_stack = "ipv6: true\nallow-lan: true\n"
        dscp_rules = ["DSCP,46,DIRECT", f"AND,((NETWORK,TCP),(DST-PORT,{ready_port})),DIRECT", "MATCH,REJECT"]
        with run.running_service(binary, config(dual_stack, rules=dscp_rules), mixed):
            wait_for_controller(controller)
            run.wait_for_forwarding(mixed, "socks5", LOOPBACK, ready_port)
            for label, client, host, origin, value in (
                ("ipv4-marked", TPROXY_CLIENT, ORIGIN, datagrams, 46 << 2),
                ("ipv4-ecn", TPROXY_CLIENT, ORIGIN, datagrams, (46 << 2) | 3),
                ("ipv4-zero", TPROXY_CLIENT, ORIGIN, datagrams, 0),
                ("ipv6-marked", TPROXY_CLIENT6, ORIGIN6, datagrams6, 46 << 2),
                ("ipv6-zero", TPROXY_CLIENT6, ORIGIN6, datagrams6, 0),
            ):
                dscp_probe(label, client, host, origin, value)
            entries = request(controller, "/rules")["body"]["rules"]
            results["transparent-dscp-display"] = [entries[0]["type"], entries[0]["payload"]]
            for label, rule, value in (
                ("wildcard", "DSCP,*,DIRECT", 0),
                ("range", "DSCP,12/40-50,DIRECT", 46 << 2),
            ):
                response = update(controller, payload=config(dual_stack, rules=[rule, "MATCH,REJECT"]))
                assert response["status"] == 204, response
                dscp_probe(label, TPROXY_CLIENT, ORIGIN, datagrams, value)

    def reaches(client_address, origin):
        with socket.socket(address_family(client_address)) as client:
            client.bind((client_address, next(source_ports)))
            client.settimeout(TIMEOUT)
            try:
                client.connect(origin.getsockname()[:2])
                client.sendall(UP)
            except OSError as error:
                return error.__class__.__name__
            try:
                peer, _ = origin.accept()
            except TimeoutError:
                return False
            with peer:
                peer.settimeout(TIMEOUT)
                return peer.recv(len(UP), socket.MSG_WAITALL) == UP

    # mihomo applies lan-allowed-ips and lan-disallowed-ips only to HTTP, SOCKS and mixed listeners.
    blocked = [f"{address}/32" for address in (REDIR_CLIENT, TPROXY_CLIENT, ORIGIN)]
    restricted = f"allow-lan: true\nlan-disallowed-ips: {json.dumps(blocked)}\n"
    restricted_listeners = [
        {"name": "restricted-redir", "type": "redir", "listen": "0.0.0.0", "port": named_redir},
        {"name": "restricted-tproxy", "type": "tproxy", "listen": LOOPBACK, "port": named_tproxy, "udp": True},
    ]
    with tcp_origin() as origin, run.echo_origin(ORIGIN) as ready:
        target = origin.getsockname()[1]
        with udp_origin(target) as datagrams, run.running_service(
            binary, config(restricted, listeners=restricted_listeners), mixed,
        ):
            wait_for_controller(controller)
            run.wait_for_forwarding(mixed, "socks5", ORIGIN, ready.server_address[1])
            with socket.socket() as client:
                client.bind((ORIGIN, 0))
                client.settimeout(TIMEOUT)
                client.connect((PROXY, mixed))
                client.sendall(b"\x05\x01\x00")
                try:
                    results["transparent-restricted-mixed"] = client.recv(2).hex() or "closed"
                except ConnectionResetError:
                    results["transparent-restricted-mixed"] = "closed"
            for label, redir_port, tproxy_address in (
                ("default", redir, f"127.0.0.1:{tproxy}"),
                ("named", named_redir, f"127.0.0.1:{named_tproxy}"),
            ):
                intercept("ip", REDIR_CLIENT, TPROXY_CLIENT, redir_port, tproxy_address, replace=True)
                results[f"transparent-restricted-{label}"] = {
                    "redir-tcp": reaches(REDIR_CLIENT, origin),
                    "tproxy-tcp": reaches(TPROXY_CLIENT, origin),
                    "tproxy-udp": udp(TPROXY_CLIENT, ORIGIN, target, datagrams)["forwarded"],
                }
            intercept("ip", REDIR_CLIENT, TPROXY_CLIENT, redir, f"127.0.0.1:{tproxy}", replace=True)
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
