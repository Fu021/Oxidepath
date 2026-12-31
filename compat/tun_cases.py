import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

PROXY = "10.0.0.1"
CLIENT = "10.0.0.2"
ORIGIN = "10.0.0.3"
CLIENT6 = "fd11:10::2"
ORIGIN6 = "fd11:10::3"
DEVICE = "oxide-tun0"
UP = b"tun\x00up"
DOWN = b"\xfftun down"


def exercise_tun(binary, stack="gvisor", *, auto_route=False, named=False, patch=False, dns_wire=False, restore=False):
    if dns_wire:
        script = Path(__file__).with_name("tun_dns_wire_cases.py")
    elif patch:
        script = Path(__file__).with_name("tun_patch_cases.py")
    elif named:
        script = Path(__file__).with_name("tun_named_cases.py")
    elif auto_route or restore:
        script = Path(__file__).with_name("tun_auto_route_cases.py")
    else:
        script = Path(__file__)
    arguments = [str(Path(binary).resolve())]
    if restore:
        arguments.append("--restore")
    elif not auto_route and not named and not patch and not dns_wire:
        arguments = ["--inside", *arguments, "--stack", stack]
    result = subprocess.run(
        ["unshare", "-rn", sys.executable, "-B", str(script.resolve()), *arguments],
        capture_output=True, text=True, timeout=600 if dns_wire else 180, cwd=Path(__file__).resolve().parent,
    )
    if result.returncode:
        raise RuntimeError(f"TUN cases failed:\n{result.stdout}\n{result.stderr}")
    return json.loads(result.stdout.strip().splitlines()[-1])


def dns_wire_reference(reference, golden):
    """固定版偶尔有一次上游查询数秒内未送达并返回 SERVFAIL，须有两轮与已固化的官方记录一致。"""
    import run

    matched = 0
    for remaining in reversed(range(5)):
        observed = exercise_tun(reference, dns_wire=True)
        if observed == golden:
            matched += 1
            if matched == 2:
                return observed
        elif matched + remaining < 2:
            run.compare(golden, observed, "DNS wire reference")
        else:
            changed = sorted(key for key in golden.keys() | observed.keys() if golden.get(key) != observed.get(key))
            print(f"DNS wire reference differs, observing again: {', '.join(changed)}", file=sys.stderr)


def dns_wire_candidate(candidate, expected):
    """隔离网络里双方都偶有数据报丢失，有差异的项再观测一轮，两轮都不同才算差异。"""
    observed = exercise_tun(candidate, dns_wire=True)
    changed = sorted(key for key in expected.keys() | observed.keys() if expected.get(key) != observed.get(key))
    if changed:
        details = {key: observed.get(key) for key in changed}
        print(f"DNS wire candidate differs, observing again: {json.dumps(details)}", file=sys.stderr)
        repeated = exercise_tun(candidate, dns_wire=True)
        observed |= {key: repeated[key] for key in changed if key in repeated}
    return observed


def command(*arguments):
    try:
        subprocess.run(arguments, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as error:
        error.add_note(error.stderr)
        raise


def wait_for_device():
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        link = subprocess.run(
            ["ip", "-j", "link", "show", "up", "dev", DEVICE], capture_output=True, text=True,
        )
        if link.returncode == 0 and json.loads(link.stdout):
            return
        time.sleep(0.05)
    raise TimeoutError("TUN device did not become ready")


def dns_packet(name, kind, identifier):
    from dns_cases import RECORD_TYPES, wire_name

    return (
        struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 0)
        + wire_name(name) + struct.pack("!HH", RECORD_TYPES[kind], 1)
    )


def exchange_dns(source, target, kind, protocol):
    from dns_cases import decode_dns_reply

    name = "tun-origin6.test." if kind == "AAAA" else "tun-origin.test."
    family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
    transport = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, transport) as client:
        if source is not None:
            client.bind((source, 0))
        client.settimeout(5)
        client.connect(target)
        if protocol == "udp":
            client.send(dns_packet(name, kind, 0x1234))
            response, peer = client.recvfrom(65535)
            return {"source": list(peer[:2]), "response": decode_dns_reply(response, name, kind, 0x1234)}
        replies = []
        with client.makefile("rb") as stream:
            for identifier in (0x1234, 0x4321):
                packet = dns_packet(name, kind, identifier)
                client.sendall(struct.pack("!H", len(packet)) + packet)
                length, = struct.unpack("!H", stream.read(2))
                replies.append(decode_dns_reply(stream.read(length), name, kind, identifier))
        return replies


def ipv6_forwarding(literal, fake):
    results = {}
    with (
        socket.create_server((literal, 0), family=socket.AF_INET6) as origin,
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp,
    ):
        origin.settimeout(5)
        udp.settimeout(5)
        port = origin.getsockname()[1]
        udp.bind((literal, port))
        for label, target in (("literal", literal), ("fake-ip", fake)):
            with socket.socket(socket.AF_INET6) as client:
                client.bind((CLIENT6, 0))
                client.settimeout(5)
                client.connect((target, port))
                with origin.accept()[0] as peer:
                    peer.settimeout(5)
                    client.sendall(UP)
                    payload = peer.recv(len(UP), socket.MSG_WAITALL)
                    peer.sendall(DOWN)
                    results[f"tun-ipv6-{label}-tcp"] = {
                        "origin": payload == UP, "reply": client.recv(len(DOWN), socket.MSG_WAITALL) == DOWN,
                    }
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
                client.bind((CLIENT6, 0))
                client.settimeout(5)
                client.sendto(UP, (target, port))
                payload, peer = udp.recvfrom(65535)
                udp.sendto(DOWN, peer)
                reply, source = client.recvfrom(65535)
                results[f"tun-ipv6-{label}-udp"] = {
                    "origin": payload == UP, "reply": reply == DOWN, "reply-from-target": source[:2] == (target, port),
                }
    return results


def dns_and_ipv6_cases(binary, config, mixed, controller):
    import run
    from controller_cases import request
    from reload_cases import update, wait_for_controller

    for address in (CLIENT6, ORIGIN6):
        command("ip", "-6", "addr", "add", f"{address}/64", "dev", "d0", "nodad")
    command("ip", "-6", "rule", "add", "pref", "100", "lookup", "local")
    command("ip", "-6", "rule", "del", "pref", "0", "lookup", "local")
    command("ip", "-6", "rule", "add", "pref", "90", "from", f"{CLIENT6}/128", "lookup", "101")
    tun = config["tun"] | {
        "dns-hijack": ["tcp://192.0.2.53:5353"],
        "inet6-address": ["fdfe:dcba:9876::1/126"],
    }
    dns = config["dns"] | {"listen": "", "ipv6": True, "fake-ip-range6": "fd00::1/120"}
    config = config | {
        "tun": tun, "dns": dns, "ipv6": True,
        "hosts": config["hosts"] | {"tun-origin6.test": ORIGIN6},
        "rules": config["rules"][:-1] + [
            f"IP-CIDR6,{ORIGIN6}/128,DIRECT", "DOMAIN,tun-origin6.test,DIRECT", "MATCH,REJECT",
        ],
    }

    def routes():
        wait_for_device()
        command("ip", "route", "replace", "192.0.2.0/24", "dev", DEVICE, "table", "101")
        for network in ("2001:db8::/32", "fd00::/120", f"{ORIGIN6}/128"):
            command("ip", "-6", "route", "replace", network, "dev", DEVICE, "table", "101")

    def hijack():
        return request(controller, "/configs")["body"]["tun"]["dns-hijack"]

    results = {}
    with run.running_service(binary, json.dumps(config), mixed):
        wait_for_controller(controller)
        routes()
        for protocol in ("udp", "tcp"):
            results[f"tun-dns-exact-{protocol}"] = exchange_dns(CLIENT, ("192.0.2.53", 5353), "A", protocol)
        results["tun-dns-controller-explicit"] = hijack()
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.bind((CLIENT, 0))
            client.settimeout(0.35)
            client.sendto(dns_packet("tun-origin.test.", "A", 0x1234), ("192.0.2.54", 5353))
            try:
                client.recvfrom(65535)
            except TimeoutError:
                results["tun-dns-unmatched"] = True
            else:
                results["tun-dns-unmatched"] = False
        results["tun-dns-implicit-v4"] = exchange_dns(CLIENT, ("198.18.0.2", 53), "A", "udp")
        results["tun-dns-implicit-v6"] = exchange_dns(CLIENT6, ("fdfe:dcba:9876::2", 53), "AAAA", "udp")
        fake = results["tun-dns-implicit-v6"]["response"]["answers"][0][-1]
        results.update(ipv6_forwarding(ORIGIN6, fake))

        default_tun = {key: value for key, value in tun.items() if key != "dns-hijack"}
        results["tun-dns-reload-default"] = update(controller, payload=json.dumps(config | {"tun": default_tun}))
        routes()
        for label, source, target, kind, protocol in (
            ("wildcard-v4", CLIENT, "192.0.2.54", "A", "udp"),
            ("wildcard-v6", CLIENT6, "2001:db8::53", "AAAA", "tcp"),
        ):
            results[f"tun-dns-{label}"] = exchange_dns(source, (target, 53), kind, protocol)
        results["tun-dns-controller-default"] = hijack()
        wildcard_tun = tun | {"dns-hijack": ["any:53"]}
        response = update(controller, payload=json.dumps(config | {"tun": wildcard_tun}))
        assert response["status"] == 204, response
        routes()
        results["tun-dns-any-ipv6"] = exchange_dns(CLIENT6, ("2001:db8::53", 53), "AAAA", "udp")
        results["tun-dns-controller-any"] = hijack()
        wildcard_tun = tun | {"dns-hijack": ["0.0.0.0:5353"]}
        response = update(controller, payload=json.dumps(config | {"tun": wildcard_tun}))
        assert response["status"] == 204, response
        routes()
        results["tun-dns-unspecified-port"] = exchange_dns(CLIENT, ("192.0.2.54", 53), "A", "udp")
        response = update(controller, payload=json.dumps(config | {
            "tun": default_tun, "dns": dns | {"enable": False},
        }))
        assert response["status"] == 204, response
        routes()
        for protocol in ("udp", "tcp"):
            results[f"tun-dns-disabled-{protocol}"] = exchange_dns(CLIENT, ("192.0.2.54", 53), "A", protocol)
    return results


def tun_devices():
    links = json.loads(subprocess.run(
        ["ip", "-j", "-d", "link", "show"], capture_output=True, text=True, check=True,
    ).stdout)
    return sorted(
        link["ifname"] for link in links if link.get("linkinfo", {}).get("info_kind") == "tun"
    )


def default_device_cases(binary, config, mixed, controller):
    """未设置 `device` 时的网卡名，以及同名空闲网卡已存在时的处理。"""
    import run
    from controller_cases import request
    from reload_cases import wait_for_controller

    tun = {key: value for key, value in config["tun"].items() if key != "device"}
    results = {}
    for name, existing in (("tun-default-device", None), ("tun-default-device-existing", "Meta")):
        if existing:
            command("ip", "tuntap", "add", "dev", existing, "mode", "tun")
        try:
            with run.running_service(binary, json.dumps(config | {"tun": tun}), mixed):
                wait_for_controller(controller)
                deadline = time.monotonic() + 5
                while not (devices := tun_devices()) and time.monotonic() < deadline:
                    time.sleep(0.05)
                if existing:
                    time.sleep(0.5)
                    devices = tun_devices()
                echo = request(controller, "/configs")["body"].get("tun", {})
                results[name] = {
                    "devices": devices,
                    "controller": echo.get("device"),
                    # The whole echo while running, including values the listener fills in.
                    "echo": echo,
                }
            results[name]["after"] = tun_devices()
        finally:
            if existing:
                subprocess.run(["ip", "link", "del", existing], capture_output=True)
    return results


def tun_log_cases(binary, config, controller):
    """TUN 启动时的提示日志：监听地址、默认网卡探测、无效 `dns-mode` 与命名 TUN 监听器。"""
    import re
    import signal
    from reload_cases import wait_for_controller

    tun = config["tun"] | {"device": "ltun0"}
    named = {
        "name": "nt", "type": "tun", "device": "ntun9", "stack": "gvisor",
        "inet4-address": ["198.19.0.1/30"], "auto-route": False, "auto-detect-interface": False,
    }
    line = re.compile(r'level=(\w+) msg=(".*"|\S+)$')
    results = {}
    for name, option, listeners in (
        ("plain", tun, []),
        ("detect", tun | {"auto-detect-interface": True}, []),
        ("dns-mode", tun | {"dns-mode": "bogus", "mtu": 1400}, []),
        ("named", tun | {"enable": False}, [named]),
    ):
        with tempfile.TemporaryDirectory() as directory:
            contents = config | {"log-level": "info", "tun": option, "listeners": listeners}
            Path(directory, "config.yaml").write_text(json.dumps(contents))
            process = subprocess.Popen(
                [str(binary), "-d", directory], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                wait_for_controller(controller)
                time.sleep(1)
            finally:
                process.send_signal(signal.SIGTERM)
                output, _ = process.communicate(timeout=10)
        lines = []
        for raw in output.splitlines():
            match = line.search(raw)
            if not match:
                continue
            message = match[2]
            if message.startswith('"'):
                message = json.loads(message)
            if "TUN" in message or "Tun[" in message:
                lines.append(f"{match[1]} {message}")
        results[f"tun-log-{name}"] = lines
    return results


def run_cases(binary, stack):
    import run
    from connection_cases import wait_snapshot
    from controller_cases import LOOPBACK, request
    from reload_cases import available_ports, update, wait_for_controller

    mixed, controller, dns = available_ports(3)
    for arguments in (
        ("ip", "link", "set", "lo", "up"),
        ("ip", "link", "add", "d0", "type", "dummy"),
        ("ip", "link", "set", "d0", "up"),
        *(("ip", "addr", "add", f"{address}/24", "dev", "d0")
          for address in (PROXY, CLIENT, ORIGIN)),
        ("ip", "route", "add", "default", "dev", "d0"),
    ):
        command(*arguments)
    tun = {
        "enable": True, "device": DEVICE, "stack": stack,
        "auto-route": False,
        "auto-detect-interface": False, "inet6-address": [], "dns-hijack": [],
    }
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}",
        "log-level": "silent", "hosts": {"tun-origin.test": ORIGIN},
        "tun": tun,
        "dns": {
            "enable": True, "listen": f"{LOOPBACK}:{dns}", "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16", "use-hosts": False,
            "nameserver": ["127.0.0.1:9"],
        },
        "rules": ["DOMAIN,tun-origin.test,DIRECT", f"IP-CIDR,{ORIGIN}/32,DIRECT", "MATCH,REJECT"],
    }
    results = {}
    for name, option in (
        ("enabled", tun),
        ("disabled", tun | {"enable": False}),
        ("system", tun | {"stack": "system"}),
        ("mixed", tun | {"stack": "mixed"}),
        ("mips", tun | {"stack": "mips"}),
        ("invalid-stack", tun | {"stack": "invalid"}),
    ):
        results[f"tun-config-{name}"] = run.check_config(binary, json.dumps(config | {"tun": option}))

    with socket.create_server((ORIGIN, 0)) as origin, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        origin.settimeout(5)
        port = origin.getsockname()[1]
        udp.bind((ORIGIN, port))
        udp.settimeout(5)
        with run.echo_origin(ORIGIN) as ready, run.running_service(binary, json.dumps(config), mixed):
            wait_for_controller(controller)
            run.wait_for_forwarding(mixed, "socks5", ORIGIN, ready.server_address[1])
            settings = request(controller, "/configs")["body"].get("tun", {})
            results["tun-controller"] = {
                "enable": settings.get("enable"),
                "device": settings.get("device"),
                "stack": settings.get("stack"),
                "auto-route": settings.get("auto-route"),
                "auto-detect-interface": settings.get("auto-detect-interface"),
                "dns-hijack": settings.get("dns-hijack"),
            }
            wait_for_device()
            command("ip", "rule", "add", "from", f"{CLIENT}/32", "lookup", "101")
            command("ip", "route", "add", "198.18.0.0/16", "dev", DEVICE, "table", "101")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as resolver:
                resolver.settimeout(5)
                resolver.sendto(dns_packet("tun-origin.test.", "A", 0x1234), (LOOPBACK, dns))
                fake = socket.inet_ntoa(resolver.recv(512)[-4:])
            results["tun-fake-ip-range"] = fake.startswith("198.18.")

            def metadata(source_port):
                state = wait_snapshot(controller, lambda snapshot: any(
                    item["metadata"]["sourcePort"] == str(source_port)
                    for item in snapshot["connections"] or []
                ))
                entry = next(item for item in state["connections"]
                             if item["metadata"]["sourcePort"] == str(source_port))
                info = entry["metadata"]
                return {
                    "network": info["network"], "type": info["type"],
                    "inboundName": info["inboundName"], "source": info["sourceIP"],
                    "destination": info["destinationIP"], "host": info["host"],
                    "dnsMode": info["dnsMode"], "chains": entry["chains"], "rule": entry["rule"],
                }

            with socket.socket() as client:
                client.bind((CLIENT, 0))
                client.settimeout(5)
                client.connect((fake, port))
                with origin.accept()[0] as peer:
                    peer.settimeout(5)
                    outcome = {"metadata": metadata(client.getsockname()[1])}
                    client.sendall(UP)
                    outcome["origin"] = peer.recv(len(UP), socket.MSG_WAITALL) == UP
                    peer.sendall(DOWN)
                    outcome["reply"] = client.recv(len(DOWN), socket.MSG_WAITALL) == DOWN
                    results["tun-tcp-fake-ip"] = outcome
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((CLIENT, 0))
                client.settimeout(5)
                client.sendto(UP, (fake, port))
                payload, peer = udp.recvfrom(65535)
                udp.sendto(DOWN, peer)
                reply, source = client.recvfrom(65535)
                results["tun-udp-fake-ip"] = {
                    "origin": payload == UP, "reply": reply == DOWN,
                    "reply-from-target": source == (fake, port),
                    "metadata": metadata(client.getsockname()[1]),
                }
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((CLIENT, 0))
                client.settimeout(5)
                client.sendto(b"", (fake, port))
                udp.settimeout(1)
                try:
                    payload, peer = udp.recvfrom(65535)
                    udp.sendto(b"", peer)
                    reply, source = client.recvfrom(65535)
                except TimeoutError:
                    results["tun-udp-empty"] = {"origin": False}
                else:
                    results["tun-udp-empty"] = {
                        "origin": payload == b"", "reply": reply == b"",
                        "reply-from-target": source == (fake, port),
                    }
                finally:
                    udp.settimeout(5)
            with socket.socket() as client:
                client.bind((CLIENT, 0))
                client.settimeout(5)
                client.connect((fake, port))
                with origin.accept()[0] as peer:
                    peer.settimeout(5)
                    client.sendall(UP)
                    client.shutdown(socket.SHUT_WR)
                    payload = peer.recv(len(UP), socket.MSG_WAITALL)
                    closed = peer.recv(1) == b""
                    peer.sendall(DOWN)
                    results["tun-tcp-half-close"] = {
                        "origin": payload == UP, "half-closed": closed,
                        "reply": client.recv(len(DOWN), socket.MSG_WAITALL) == DOWN,
                    }
            with socket.socket() as client:
                client.bind((CLIENT, 0))
                client.settimeout(5)
                client.connect((fake, port))
                with origin.accept()[0] as peer:
                    peer.settimeout(5)
                    response = update(
                        controller, payload=json.dumps(config | {"rules": ["MATCH,REJECT"]}),
                    )
                    client.sendall(UP)
                    payload = peer.recv(len(UP), socket.MSG_WAITALL)
                    peer.sendall(DOWN)
                    results["tun-reload-preserves-stream"] = {
                        "status": response["status"], "origin": payload == UP,
                        "reply": client.recv(len(DOWN), socket.MSG_WAITALL) == DOWN,
                    }
            results["tun-reload-disable"] = update(
                controller, payload=json.dumps(config | {"tun": tun | {"enable": False}}),
            )
            results["tun-controller-disabled"] = request(controller, "/configs")["body"].get(
                "tun", {},
            ).get("enable")
            results["tun-reload-removed"] = subprocess.run(
                ["ip", "link", "show", "dev", DEVICE], capture_output=True,
            ).returncode != 0
            results["tun-reload-enable"] = update(controller, payload=json.dumps(config))
            wait_for_device()
            command("ip", "route", "add", "198.18.0.0/16", "dev", DEVICE, "table", "101")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((CLIENT, 0))
                client.settimeout(5)
                client.sendto(UP, (fake, port))
                payload, peer = udp.recvfrom(65535)
                udp.sendto(DOWN, peer)
                reply, source = client.recvfrom(65535)
                results["tun-reload-forwarding"] = {
                    "origin": payload == UP, "reply": reply == DOWN,
                    "reply-from-target": source == (fake, port),
                }
    results["tun-device-removed"] = subprocess.run(
        ["ip", "link", "show", "dev", DEVICE], capture_output=True,
    ).returncode != 0
    results.update(dns_and_ipv6_cases(binary, config, mixed, controller))
    if stack == "gvisor":
        results.update(default_device_cases(binary, config, mixed, controller))
        results.update(tun_log_cases(binary, config, controller))
    return results


def main():
    parser = argparse.ArgumentParser(description="Compare Linux TUN inbounds.")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    parser.add_argument(
        "--stack", choices=["all", "gvisor", "system", "mixed", "mips"], default="all",
    )
    args = parser.parse_args()
    os.environ.setdefault("SKIP_SYSTEM_IPV6_CHECK", "true")
    if args.inside:
        if args.stack == "all":
            parser.error("--inside requires a single stack")
        print(json.dumps(run_cases(str(args.inside), args.stack)))
        return
    import run
    stacks = ["gvisor", "system", "mixed", "mips"] if args.stack == "all" else [args.stack]
    golden = json.loads(Path(__file__).with_name("tun_expected.json").read_text())
    observations = {}
    with tempfile.TemporaryDirectory() as directory:
        reference = run.install_reference(args.reference_archive, Path(directory))
        for stack in stacks:
            observed = exercise_tun(reference, stack)
            run.compare(observed, exercise_tun(reference, stack), f"{stack} reference repeat")
            expected = golden["common"] | golden["stacks"][stack]
            run.compare(expected, observed, f"{stack} reference")
            if args.candidate:
                run.compare(observed, exercise_tun(args.candidate, stack), f"{stack} candidate")
            observations[stack] = observed
        if "gvisor" in stacks:
            observed = exercise_tun(reference, auto_route=True)
            run.compare(observed, exercise_tun(reference, auto_route=True), "auto-route reference repeat")
            run.compare(golden["auto-route"], observed, "auto-route reference")
            if args.candidate:
                run.compare(observed, exercise_tun(args.candidate, auto_route=True), "auto-route candidate")
                restored = exercise_tun(args.candidate, restore=True)
                print(f"Candidate passed {restored} routing recovery and cleanup scenarios.")
            observations["auto-route"] = observed
            observed = exercise_tun(reference, named=True)
            run.compare(observed, exercise_tun(reference, named=True), "named reference repeat")
            run.compare(golden["named"], observed, "named reference")
            if args.candidate:
                run.compare(observed, exercise_tun(args.candidate, named=True), "named candidate")
            observations["named"] = observed
            observed = exercise_tun(reference, patch=True)
            run.compare(observed, exercise_tun(reference, patch=True), "patch reference repeat")
            run.compare(golden["patch"], observed, "patch reference")
            if args.candidate:
                run.compare(observed, exercise_tun(args.candidate, patch=True), "patch candidate")
            observations["patch"] = observed
            observed = dns_wire_reference(reference, golden["dns-wire"])
            if args.candidate:
                run.compare(observed, dns_wire_candidate(args.candidate, observed), "DNS wire candidate")
            observations["dns-wire"] = observed
            from tun_system_dns_cases import verify as verify_system_dns

            verify_system_dns(reference, args.candidate)
    if args.observe:
        print(json.dumps(observations, ensure_ascii=False, indent=2))
    total = sum(map(len, observations.values()))
    if args.candidate:
        print(f"Candidate matches reference on {total} TUN scenarios.")
    else:
        print(f"Reference repeated consistently on {total} TUN scenarios.")


if __name__ == "__main__":
    main()
