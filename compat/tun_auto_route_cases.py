from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, request
from dns_cases import upstream_response
from reload_cases import available_ports, update, wait_for_controller
from tun_cases import DEVICE, command, exchange_dns

IPV4 = "192.0.2.2"
IPV6 = "2001:db8::2"
EGRESS4 = "10.90.0.1"
EGRESS6 = "fd90::1"
DNS_ANSWERS = {("tun-origin.test.", 1): (IPV4, 1)}


def origin():
    print("namespace ready", flush=True)
    if not sys.stdin.readline():
        return
    for args in (
        ("link", "set", "lo", "up"),
        ("link", "set", "peer0", "up"),
        ("addr", "add", "10.90.0.2/30", "dev", "peer0"),
        ("-6", "addr", "add", "fd90::2/64", "dev", "peer0", "nodad"),
        ("link", "set", "peer1", "up"),
        ("addr", "add", "10.91.0.2/30", "dev", "peer1"),
        ("-6", "addr", "add", "fd91::2/64", "dev", "peer1", "nodad"),
        ("addr", "add", f"{IPV4}/32", "dev", "lo"),
        ("-6", "addr", "add", f"{IPV6}/128", "dev", "lo", "nodad"),
    ):
        command("ip", *args)
    with (
        socket.create_server((IPV4, 0)) as tcp,
        socket.socket(type=socket.SOCK_DGRAM) as udp,
        socket.create_server((IPV6, 0), family=socket.AF_INET6) as tcp6,
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp6,
        socket.socket(type=socket.SOCK_DGRAM) as dns,
    ):
        udp.bind(tcp.getsockname())
        udp6.bind(tcp6.getsockname()[:2])
        dns.bind((IPV4, 53))
        queries = Counter()
        print(json.dumps([tcp.getsockname()[1], tcp6.getsockname()[1]]), flush=True)
        while True:
            readable, _, _ = select.select([sys.stdin, tcp, udp, tcp6, udp6, dns], [], [])
            for ready in readable:
                if ready is sys.stdin:
                    return
                if ready in (tcp, tcp6):
                    stream, peer = ready.accept()
                    with stream:
                        stream.settimeout(5)
                        stream.sendall(peer[0].encode() + b" " + stream.recv(4, socket.MSG_WAITALL))
                else:
                    payload, peer = ready.recvfrom(4096)
                    if ready is dns:
                        response = upstream_response(payload, queries, "udp", DNS_ANSWERS)
                    else:
                        response = peer[0].encode() + b" " + payload
                    ready.sendto(response, peer)


def wait_for_peer_removal(*names):
    """内核在对端网络命名空间退出后异步注销 veth，下一场景会复用接口名。"""
    deadline = time.monotonic() + 5
    while remaining := set(names).intersection(name for _, name in socket.if_nameindex()):
        if time.monotonic() >= deadline:
            raise TimeoutError(f"veth still present after peer exit: {sorted(remaining)}")
        time.sleep(0.01)


@contextmanager
def network(*, lan_return=False):
    with subprocess.Popen(
        ["unshare", "-n", sys.executable, "-B", str(Path(__file__).resolve()), "--origin"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as server:
        try:
            assert server.stdout.readline().strip() == "namespace ready"
            for args in (
                ("link", "set", "lo", "up"),
                ("link", "add", "wan0", "type", "veth", "peer", "name", "peer0"),
                ("link", "set", "peer0", "netns", str(server.pid)),
                ("link", "set", "wan0", "up"),
                ("addr", "add", f"{EGRESS4}/30", "dev", "wan0"),
                ("-6", "addr", "add", f"{EGRESS6}/64", "dev", "wan0", "nodad"),
                ("route", "add", "default", "via", "10.90.0.2", "dev", "wan0"),
                ("-6", "route", "add", "default", "via", "fd90::2", "dev", "wan0"),
                ("route", "add", f"{IPV4}/32", "via", "10.90.0.2", "dev", "wan0", "table", "100"),
                ("-6", "route", "add", f"{IPV6}/128", "via", "fd90::2", "dev", "wan0", "table", "100"),
                ("link", "add", "wan1", "type", "veth", "peer", "name", "peer1"),
                ("link", "set", "peer1", "netns", str(server.pid)),
                ("link", "set", "wan1", "up"),
                ("addr", "add", "10.91.0.1/30", "dev", "wan1"),
                ("-6", "addr", "add", "fd91::1/64", "dev", "wan1", "nodad"),
            ):
                command("ip", *args)
            server.stdin.write("start\n")
            server.stdin.flush()
            ports = json.loads(server.stdout.readline())
            if lan_return:
                # 让没有进入 TUN 的局域网连接也能收到回包，直接从源地址判断实际路径。
                peer = ["nsenter", "-t", str(server.pid), "-n", "ip"]
                command(*peer, "route", "add", "10.92.0.0/30", "via", EGRESS4)
                command(*peer, "-6", "route", "add", "fd92::/64", "via", EGRESS6)
            yield ports
        finally:
            server.stdin.close()
            server.wait(timeout=10)
            wait_for_peer_removal("wan0", "wan1")


def ip_json(family, *args):
    answer = subprocess.run(
        ["ip", f"-{family}", "-j", *args], capture_output=True, text=True,
    )
    if answer.returncode:
        if "FIB table does not exist" in answer.stderr and args[:2] == ("route", "show"):
            return []
        raise RuntimeError(answer.stderr)
    return json.loads(answer.stdout)


def routing(table, priority):
    return {
        str(family): {
            "routes": sorted(
                (route["dst"], route.get("gateway"), route["dev"])
                for route in ip_json(family, "route", "show", "table", str(table))
            ),
            "rule-priorities": sorted({
                rule["priority"] for rule in ip_json(family, "rule", "show")
                if priority <= rule["priority"] <= priority + 10
            }),
        }
        for family in (4, 6)
    }


def wait_for_routes(table, priority):
    # Under load the reference sometimes takes several seconds to bring the TUN device up.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        state = routing(table, priority)
        if state["4"]["routes"] and state["6"]["routes"] and all(
            priority + 10 in family["rule-priorities"] for family in state.values()
        ):
            return state
        time.sleep(0.03)
    raise TimeoutError(f"TUN policy routes were not installed: {state}")


def echo(target, port, protocol, timeout=6):
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    transport = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, transport) as client:
        client.settimeout(timeout)
        client.connect((target, port))
        client.sendall(b"echo")
        if protocol == "tcp":
            with client.makefile("rb") as stream:
                return stream.read().decode()
        return client.recv(128).decode()


def wait_for_egress(port, expected, *, target=IPV4):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            response = echo(target, port, "tcp", timeout=1)
        except OSError:
            continue
        if response == expected:
            return response
        time.sleep(0.05)
    raise TimeoutError(f"TUN did not echo from {expected!r} for {target}:{port}")


def gateway_cases(binary, settings, mixed, controller):
    """命名 TUN 的下一地址必须仍在本前缀中，否则只指定设备。"""
    import run

    result = {}
    for label, ipv4, ipv6 in (
        ("next", "198.19.0.1/30", "fdfe:dcba:9877::1/126"),
        ("single", "198.19.0.1/32", "fdfe:dcba:9877::1/128"),
        ("last", "198.19.0.3/30", "fdfe:dcba:9877::3/126"),
    ):
        listener = {
            "name": "gateway", "type": "tun", "device": DEVICE, "stack": "gvisor",
            "inet4-address": [ipv4], "inet6-address": [ipv6], "dns-mode": "disabled",
            "auto-route": True, "auto-detect-interface": True,
            "route-address": ["198.51.100.0/24", "2001:db8:2::/64"],
        }
        config = settings | {"tun": {"enable": False}, "listeners": [listener]}
        with run.running_service(binary, json.dumps(config), mixed):
            wait_for_controller(controller)
            state = wait_for_routes(2022, 9000)
            result[f"named-gateway-{label}"] = {
                family: values["routes"] for family, values in state.items()
            }
            # 固定版直接退出会留下命名 TUN 的策略规则，先卸载监听器再退出。
            response = update(controller, payload=json.dumps(config | {"listeners": []}))
            assert response["status"] == 204, response
        assert routing(2022, 9000) == {
            family: {"routes": [], "rule-priorities": []} for family in ("4", "6")
        }
    return result


def route_filter_cases(binary, settings, mixed, controller):
    import run

    command("sysctl", "-w", "net.ipv4.ip_forward=1")
    command("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
    result = {}
    route_inputs = (
        (4, IPV4, "10.90.0.2", "10.91.0.2"),
        (6, IPV6, "fd90::2", "fd91::2"),
    )
    for name, filters in (
        ("include-interface", {"include-interface": ["wan0"], "exclude-interface": ["wan0"]}),
        ("exclude-interface", {"exclude-interface": ["lo", "wan0"]}),
        ("exclude-uid", {"exclude-uid": [0]}),
        ("include-uid-range", {"include-uid-range": ["0:4294967294"], "include-interface": ["lo"]}),
        ("exclude-uid-range", {
            "include-uid-range": ["0:4294967294"], "exclude-uid-range": ["0:0"],
            "include-interface": ["lo", "wan0"],
        }),
    ):
        tun = settings["tun"] | filters | {"iproute2-rule-index": 9100}
        with run.running_service(binary, json.dumps(settings | {"tun": tun}), mixed):
            wait_for_controller(controller)
            wait_for_routes(2022, 9100)
            controller_tun = request(controller, "/configs")["body"]["tun"]
            result[f"filters-{name}"] = {
                "config": {key: controller_tun.get(key) for key in filters},
                "routes": {
                    str(family): {
                        "local": ip_json(family, "route", "get", target, "uid", "0")[0]["dev"],
                        "wan0": ip_json(family, "route", "get", target, "from", first, "iif", "wan0")[0]["dev"],
                        "wan1": ip_json(family, "route", "get", target, "from", second, "iif", "wan1")[0]["dev"],
                    }
                    for family, target, first, second in route_inputs
                },
            }
            response = update(controller, payload=json.dumps(settings | {"tun": tun | {"enable": False}}))
            assert response["status"] == 204, response
        assert routing(2022, 9100) == {
            family: {"routes": [], "rule-priorities": []} for family in ("4", "6")
        }
    return result


@contextmanager
def forwarded_client():
    with subprocess.Popen(
        ["unshare", "-n", "sh", "-c", "printf 'ready\\n'; exec cat >/dev/null"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as client:
        assert client.stdout.readline().strip() == "ready"
        namespace = ["nsenter", "-t", str(client.pid), "-n"]
        for args in (
            ("link", "add", "lan0", "type", "veth", "peer", "name", "client0"),
            ("link", "set", "client0", "netns", str(client.pid)),
            ("link", "set", "lan0", "up"),
            ("addr", "add", "10.92.0.1/30", "dev", "lan0"),
            ("-6", "addr", "add", "fd92::1/64", "dev", "lan0", "nodad"),
        ):
            command("ip", *args)
        for args in (
            ("link", "set", "lo", "up"),
            ("link", "set", "client0", "up"),
            ("addr", "add", "10.92.0.2/30", "dev", "client0"),
            ("-6", "addr", "add", "fd92::2/64", "dev", "client0", "nodad"),
            ("route", "add", "default", "via", "10.92.0.1"),
            ("-6", "route", "add", "default", "via", "fd92::1"),
        ):
            command(*namespace, "ip", *args)
        command("sysctl", "-w", "net.ipv4.ip_forward=1")
        command("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
        try:
            yield namespace
        finally:
            client.stdin.close()
            client.wait(timeout=10)
            wait_for_peer_removal("lan0")


def redirect_tcp_client(target, port):
    with socket.create_connection((target, port), timeout=5) as client:
        print(client.getsockname()[1], flush=True)
        if not sys.stdin.readline():
            return
        client.sendall(b"echo")
        with client.makefile("rb") as stream:
            print(stream.read().decode(), flush=True)


def redirect_tcp(namespace, target, port, controller):
    with subprocess.Popen(
        [*namespace, sys.executable, "-B", str(Path(__file__).resolve()), "--redirect-client", target, str(port)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as client:
        try:
            source = client.stdout.readline().strip()
            assert source.isdecimal(), (target, port, source)
            snapshot = wait_snapshot(controller, lambda state: any(
                entry["metadata"]["sourcePort"] == source for entry in state["connections"] or []
            ))
            entry = next(entry for entry in snapshot["connections"] if entry["metadata"]["sourcePort"] == source)
            metadata = entry["metadata"]
            client.stdin.write("send\n")
            client.stdin.flush()
            return {
                "metadata": {
                    key: metadata[key] for key in
                    ("type", "inboundName", "inboundIP", "sourceIP", "destinationIP", "network")
                },
                "egress": client.stdout.readline().strip(),
                "chains": entry["chains"],
            }
        finally:
            client.stdin.close()
            assert client.wait(timeout=10) == 0


def first_redirect_tcp(namespace, target, port, controller):
    """The first redirected connection after start; mihomo installs the redirect table before
    its tunnel runs and drops connections that arrive in between."""
    for attempt in range(3):
        try:
            return redirect_tcp(namespace, target, port, controller)
        except AssertionError:
            if attempt == 2:
                raise


def nft_tables():
    result = subprocess.run(["nft", "-j", "list", "tables"], check=True, capture_output=True)
    return {(entry["table"]["family"], entry["table"]["name"])
            for entry in json.loads(result.stdout)["nftables"] if "table" in entry}


def wait_for_redirect_table(existing):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if nft_tables() - existing:
            return
        time.sleep(0.025)
    raise TimeoutError("TUN did not install its automatic redirect table")


def auto_redirect_cases(binary, settings, mixed, controller):
    import run

    tun = settings["tun"] | {"auto-redirect": True}
    result = {}
    with network() as (port, port6), forwarded_client() as namespace:
        command("nft", "add", "table", "inet", "unrelated_fixture")
        before = nft_tables()
        with run.running_process(binary, json.dumps(settings | {"tun": tun}), mixed) as (_, process):
            wait_for_controller(controller)
            wait_for_redirect_table(before)
            result["redirect-enabled"] = request(controller, "/configs")["body"]["tun"].get("auto-redirect")
            first_redirect_tcp([], IPV4, port, controller)
            for label, target, service in (("ipv4", IPV4, port), ("ipv6", IPV6, port6)):
                result[f"redirect-{label}-local-tcp"] = redirect_tcp([], target, service, controller)
                result[f"redirect-{label}-forwarded-tcp"] = redirect_tcp(namespace, target, service, controller)
                result[f"redirect-{label}-local-udp"] = echo(target, service, "udp")
            for label, gateway in (("ipv4", "10.92.0.1"), ("ipv6", "fd92::1")):
                for protocol in ("tcp", "udp"):
                    output = subprocess.check_output([
                        *namespace, sys.executable, "-B", str(Path(__file__).resolve()),
                        "--redirect-dns", gateway, protocol,
                    ], timeout=8)
                    result[f"redirect-{label}-dns-{protocol}"] = json.loads(output)
            for label, resolver in (("ipv4", IPV4), ("ipv6", IPV6)):
                result[f"redirect-{label}-local-dns-tcp"] = exchange_dns(None, (resolver, 53), "A", "tcp")
        assert process.returncode == 0, f"Redirect service exited with {process.returncode}"
        result["redirect-tables-after-exit"] = nft_tables() == before
        with run.running_service(binary, json.dumps(settings | {"tun": tun}), mixed):
            wait_for_controller(controller)
            wait_for_redirect_table(before)
            assert first_redirect_tcp([], IPV4, port, controller)["egress"] == f"{EGRESS4} echo"
            response = update(controller, payload=json.dumps(settings))
            result["redirect-disable"] = response
            result["redirect-tables-after-reload"] = nft_tables() == before
    return result


def iptables_rules():
    """The chains and rules of both tables, with the names that each program gives its chains
    replaced by the hook that leads to them."""
    result = {}
    for program in ("iptables", "ip6tables"):
        lines = []
        for table in ("nat", "filter"):
            output = subprocess.check_output([program, "-w", "-t", table, "-S"], text=True).splitlines()
            names = {}
            for line in output:
                words = line.split()
                if words[0] == "-A" and words[1] in ("INPUT", "FORWARD", "OUTPUT", "PREROUTING"):
                    names[words[-1]] = f"own-{words[1]}"
            for line in output:
                words = [names.get(word, word) for word in line.split()]
                if words[0] != "-P":
                    if "--to-ports" in words:
                        words[words.index("--to-ports") + 1] = "PORT"
                    lines.append(f"{table} {' '.join(words)}")
        result[program] = sorted(lines)
    return result


@contextmanager
def without_nftables():
    os.environ["DISABLE_NFTABLES"] = "1"
    try:
        yield
    finally:
        del os.environ["DISABLE_NFTABLES"]


def wait_for_iptables(enabled=True):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        rules = iptables_rules()
        if all(any(f"nat -A {hook} " in line for line in lines) == enabled
               for lines in rules.values() for hook in ("PREROUTING", "OUTPUT")):
            return rules
        time.sleep(0.05)
    raise TimeoutError(f"Unexpected iptables rules: {iptables_rules()}")


def iptables_cases(binary, settings, mixed, controller):
    """Automatic redirection on systems without nftables."""
    import run

    tun = settings["tun"] | {
        "auto-redirect": True, "exclude-interface": ["unused0"],
        "route-exclude-address": ["203.0.113.0/24", "2001:db8:ffff::/48"],
    }
    result = {}
    with without_nftables(), network() as (port, port6), forwarded_client() as namespace:
        with run.running_process(binary, json.dumps(settings | {"tun": tun}), mixed) as (_, process):
            wait_for_controller(controller)
            result["iptables-rules"] = wait_for_iptables()
            first_redirect_tcp([], IPV4, port, controller)
            for label, target, service in (("ipv4", IPV4, port), ("ipv6", IPV6, port6)):
                result[f"iptables-{label}-local-tcp"] = redirect_tcp([], target, service, controller)
                result[f"iptables-{label}-forwarded-tcp"] = redirect_tcp(namespace, target, service, controller)
                result[f"iptables-{label}-local-udp"] = echo(target, service, "udp")
            result["iptables-forwarded-dns"] = json.loads(subprocess.check_output([
                *namespace, sys.executable, "-B", str(Path(__file__).resolve()),
                "--redirect-dns", "10.92.0.1", "udp",
            ], timeout=8))
        assert process.returncode == 0, f"Redirect service exited with {process.returncode}"
        result["iptables-rules-after-exit"] = wait_for_iptables(False)
        with run.running_process(binary, json.dumps(settings | {"tun": tun}), mixed) as (_, process):
            wait_for_controller(controller)
            wait_for_iptables()
            process.kill()
            process.wait()
        with run.running_process(binary, json.dumps(settings | {"tun": tun}), mixed) as (_, process):
            wait_for_controller(controller)
            assert first_redirect_tcp([], IPV4, port, controller)["egress"] == f"{EGRESS4} echo"
            result["iptables-rules-after-kill"] = {
                program: sum("-A PREROUTING" in line for line in lines)
                for program, lines in wait_for_iptables().items()
            }
        wait_for_iptables(False)
        for mode in ("disabled", "native", "hijack"):
            contents = json.dumps(settings | {"tun": tun | {"dns-mode": mode}})
            with run.running_service(binary, contents, mixed):
                wait_for_controller(controller)
                result[f"iptables-dns-mode-{mode}"] = [
                    line for lines in wait_for_iptables().values() for line in lines if "--dport 53" in line
                ]
            wait_for_iptables(False)
    return result


def system_ipv6_cases(binary, settings, mixed, controller):
    """Without a public IPv6 address on any interface the TUN and fake-ip do without IPv6."""
    import run

    listen, = available_ports(1)
    settings = settings | {
        "tun": {"enable": False, "inet6-address": ["fd99::1/126"]},
        "dns": settings["dns"] | {
            "enhanced-mode": "fake-ip", "fake-ip-range6": "fd88::/64", "listen": f"{LOOPBACK}:{listen}",
        },
    }
    result = {}
    for args in (("lo", "up"), ("probe0", "type", "dummy"), ("probe0", "up")):
        command("ip", "link", "add" if "type" in args else "set", *args)
    try:
        for label, address, skip in (
            ("none", None, "false"), ("link-local", "fe80::5/64", "false"),
            ("skipped", None, "true"), ("mapped", "::ffff:192.0.2.1/128", "false"),
            ("down", "fd77::6/64", "false"), ("public", "fd77::5/64", "false"),
        ):
            if label == "down":
                command("ip", "link", "set", "probe0", "down")
            elif label == "public":
                command("ip", "link", "set", "probe0", "up")
            if address:
                command("ip", "-6", "addr", "add", address, "dev", "probe0", "nodad")
            with run.running_process(
                binary, json.dumps(settings), mixed, environment={"SKIP_SYSTEM_IPV6_CHECK": skip},
            ):
                wait_for_controller(controller)
                result[f"system-ipv6-{label}"] = {
                    "tun": request(controller, "/configs")["body"]["tun"].get("inet6-address"),
                    "answers": len(exchange_dns(None, (LOOPBACK, listen), "AAAA", "udp")["response"]["answers"]),
                }
    finally:
        command("ip", "link", "del", "probe0")
    return result


def killed_cases(binary, settings, mixed, controller):
    """A killed service leaves its policy rules and nftables table behind; the next start takes
    over the whole priority range, including rules that other programs put there."""
    import run

    enabled = json.dumps(settings | {"tun": settings["tun"] | {"auto-redirect": True}})
    result = {}
    with network() as (port, _):
        before = nft_tables()
        with run.running_process(binary, enabled, mixed) as (_, process):
            wait_for_controller(controller)
            wait_for_redirect_table(before)
            wait_for_routes(2022, 9000)
            process.kill()
            process.wait()
            left = routing(2022, 9000)
            result["killed-rules-left"] = [bool(left[family]["rule-priorities"]) for family in ("4", "6")]
            result["killed-table-left"] = len(nft_tables() - before)
        foreign = [("4", 8999), ("4", 9005), ("4", 9011), ("6", 9005), ("6", 9011)]
        for family, priority in foreign:
            prefix = "203.0.113.0/24" if family == "4" else "2001:db8:ffff::/48"
            command("ip", f"-{family}", "rule", "add", "pref", str(priority), "to", prefix, "lookup", "main")
        command("ip", "route", "add", "203.0.113.0/24", "dev", "wan0", "table", "2022")
        with run.running_process(binary, enabled, mixed) as (_, process):
            wait_for_controller(controller)
            result["killed-restart-routes"] = wait_for_routes(2022, 9000)
            wait_for_redirect_table(before)
            assert first_redirect_tcp([], IPV4, port, controller)["egress"] == f"{EGRESS4} echo"
            result["killed-restart-tables"] = len(nft_tables() - before)
            result["killed-restart-udp"] = echo(IPV4, port, "udp")
        result["killed-tables-after-exit"] = nft_tables() == before
        result["killed-rules-after-exit"] = [
            rule["priority"] for family in ("4", "6") for rule in ip_json(family, "rule", "show")
            if 8990 <= rule["priority"] <= 9020
        ]
        result["killed-routes-after-exit"] = routing(2022, 9000)
    return result


def occupied_cases(binary, settings, mixed, controller):
    """A second TUN cannot use the route table of a running one. Its failed start must leave the
    running one's rules in place, or traffic would silently bypass it."""
    import run

    other_mixed, other_controller = available_ports(2)
    result = {}
    with network() as (port, port6):
        with run.running_service(binary, json.dumps(settings), mixed):
            wait_for_controller(controller)
            before = wait_for_routes(2022, 9000)
            other = settings | {
                "mixed-port": other_mixed, "external-controller": f"{LOOPBACK}:{other_controller}",
                "tun": settings["tun"] | {"device": "oxide-tun1"},
            }
            with run.running_process(binary, json.dumps(other), other_mixed) as (directory, _):
                wait_for_controller(other_controller)
                deadline = time.monotonic() + 15
                while "Start TUN listening error" not in (directory / "proxy.log").read_text():
                    assert time.monotonic() < deadline, "The second TUN started"
                    time.sleep(0.05)
                result["occupied-routes"] = routing(2022, 9000) == before
            result["occupied-routes-after-exit"] = routing(2022, 9000) == before
            result["occupied-destination"] = [
                ip_json(family, "route", "get", target)[0]["dev"]
                for family, target in ((4, IPV4), (6, IPV6))
            ]
            result["occupied-tcp"] = wait_for_egress(port, f"{EGRESS4} echo")
            result["occupied-udp"] = echo(IPV6, port6, "udp")
    return result


def rejected_cases(binary, settings, mixed, controller):
    """A rule may close a connection before its handshake completes; clients still see the end."""
    import run

    contents = json.dumps(settings | {"rules": ["MATCH,REJECT"]})
    result = {}
    with network() as (port, port6), run.running_service(binary, contents, mixed):
        wait_for_controller(controller)
        wait_for_routes(2022, 9000)
        for label, target, service in (("ipv4", IPV4, port), ("ipv6", IPV6, port6)):
            result[f"rejected-{label}-tcp"] = [echo(target, service, "tcp") for _ in range(20)]
    return result


def reached(port, port6):
    """Lists the transports that get past the TUN, whose rules reject everything."""
    result = []
    for target, service in ((IPV4, port), (IPV6, port6)):
        for protocol in ("tcp", "udp"):
            try:
                if echo(target, service, protocol, timeout=0.7).endswith("echo"):
                    result.append((target, protocol))
            except OSError:
                pass
    return result


def restore_cases(binary, settings, mixed, controller):
    """Oxidepath puts back routing and redirection that another program removed. mihomo leaves the
    traffic going out directly, so these cases have no reference."""
    import run

    settings = settings | {"rules": ["MATCH,REJECT"]}
    marked = {
        "auto-redirect": True, "route-address-set": ["include"],
        "auto-redirect-iproute2-fallback-rule-index": 32770,
    }
    providers = {"include": {
        "type": "inline", "behavior": "ipcidr", "payload": [f"{IPV4}/32", f"{IPV6}/128"],
    }}

    def state():
        rules = {
            family: ip_json(family, "rule", "show")
            for family in (4, 6)
        }
        return routing(2022, 9000), rules, nft_tables()

    def restored(expected, services):
        deadline = time.monotonic() + 10
        while state() != expected:
            assert time.monotonic() < deadline, f"Not restored: {state()} instead of {expected}"
            time.sleep(0.05)
        assert not reached(*services), "Traffic bypasses the restored TUN"

    def flush_rules():
        for family in ("-4", "-6"):
            for rule in ip_json(family[1], "rule", "show"):
                if rule["priority"] not in (0, 32766, 32767):
                    command("ip", family, "rule", "del", "pref", str(rule["priority"]))

    def current_group():
        return [r for r in ip_json(4, "rule", "show") if r["priority"] == 9002]

    def edit_group(operation, *selectors):
        command("ip", "-4", "rule", operation, "pref", "9002", *selectors)

    # One of three rules at the same priority. This one alone protects new local sockets.
    local = ("from", "0.0.0.0/32", "iif", "lo", "lookup", "2022")
    other = ("not", "iif", "lo", "ipproto", "tcp", "lookup", "2022")

    def partial(services):
        def group():
            # All three have the same action. The kernel appends a restored rule after its peers.
            return Counter(json.dumps(rule, sort_keys=True) for rule in current_group())

        initial = group()
        assert len(initial) == 3, initial

        def recovered():
            deadline = time.monotonic() + 10
            while group() != initial:
                assert time.monotonic() < deadline, f"Not restored: {current_group()}"
                time.sleep(0.05)
            assert not reached(*services), "Partial rule loss still bypasses the TUN"

        edit_group("del", *local)
        recovered()
        for _ in initial:
            edit_group("del")
        recovered()
        for foreign in [("to", "203.0.113.0/24", "lookup", "main"), other]:
            edit_group("add", *foreign)
            edit_group("del", *local)
            occupied = group()
            # Same rule count as before, but different selectors. Do not take it over.
            time.sleep(1.2)
            assert group() == occupied, "Another program's rule was overridden"
            edit_group("del", *foreign)
            recovered()

    count = 0
    for extra in ({}, {"auto-redirect": True, "strict-route": True}, marked):
        contents = json.dumps(settings | {"tun": settings["tun"] | extra, "rule-providers": providers})
        with network() as services:
            initial = nft_tables()
            with run.running_process(binary, contents, mixed) as (directory, process):
                wait_for_controller(controller)
                deadline = time.monotonic() + 15
                while not all(family["routes"] for family in routing(2022, 9000).values()):
                    assert time.monotonic() < deadline, "TUN did not start"
                    time.sleep(0.05)
                if extra:
                    wait_for_redirect_table(initial)
                time.sleep(0.2)
                expected = state()
                assert not reached(*services), "Traffic bypasses the TUN"
                if not extra:
                    # The main-table lookup must precede the other rule at its priority.
                    for family, pref in [("-4", "9001"), ("-6", "9000")]:
                        command("ip", family, "rule", "del", "pref", pref, "not", "dport", "53",
                                "lookup", "main", "suppress_prefixlength", "0")
                    restored(expected, services)
                    local6 = ip_json(6, "route", "get", "fd90::2", "from", "fdfe:dcba:9876::1")
                    assert local6[0]["dev"] == "wan0", local6
                    partial(services)
                    count += 5
                if extra == marked:
                    command("ip", "-4", "rule", "del", "pref", "32770", "lookup", "2022")
                    restored(expected, services)
                    count += 1
                flush_rules()
                assert reached(*services), "Removing the rules had no effect"
                restored(expected, services)
                command("ip", "link", "set", DEVICE, "down")
                time.sleep(1)
                command("ip", "link", "set", DEVICE, "up")
                restored(expected, services)
                count += 2
                if extra:
                    command("nft", "flush", "ruleset")
                    restored(expected, services)
                    count += 1
                # Rules of another program in the range mean that it took over.
                flush_rules()
                command("ip", "rule", "add", "pref", "9005", "to", "203.0.113.0/24", "lookup", "main")
                time.sleep(2)
                assert routing(2022, 9000)["4"]["rule-priorities"] == [9005], "Another program's rules were overridden"
                command("ip", "rule", "del", "pref", "9005")
                restored(expected, services)
                count += 1
                # Deleting the device ends the listener, which has to come back by itself.
                command("ip", "link", "del", DEVICE)
                deadline = time.monotonic() + 15
                while routing(2022, 9000) != expected[0]:
                    assert time.monotonic() < deadline, "The deleted TUN was not opened again"
                    time.sleep(0.05)
                if extra:
                    wait_for_redirect_table(initial)
                assert not reached(*services), "Traffic bypasses the reopened TUN"
                count += 1
                log = (directory / "proxy.log").read_text()
                assert "routing was removed by another program" in log, log
                assert "opening it again" in log, log
                if not extra:
                    # A broad RTM_DELRULE would also match this other program's TCP-only rule.
                    edit_group("del", "not", "iif", "lo", "lookup", "2022")
                    edit_group("add", *other)
                    foreign, = [r for r in current_group() if "ipproto" in r]
            assert process.returncode == 0, f"Service exited with {process.returncode}"
            if not extra:
                assert current_group() == [foreign], current_group()
                edit_group("del", *other)
            after = routing(2022, 9000)
            assert not any(value for family in after.values() for value in family.values()), after
            assert nft_tables() == initial, "The redirect table was left behind"
    # A port range and an exact port have the same priority but select different traffic.
    with network() as services:
        tun = settings["tun"] | {
            "exclude-src-port-range": ["12000:12002"],
            "exclude-dst-port": sorted(set(services)),
        }
        contents = json.dumps(settings | {"tun": tun})

        def port_rules():
            return Counter(
                (family, json.dumps(rule, sort_keys=True))
                for family in (4, 6) for rule in ip_json(family, "rule", "show")
                if rule["priority"] == 9000
            )

        with run.running_service(binary, contents, mixed):
            wait_for_controller(controller)
            wait_for_routes(2022, 9000)
            expected = port_rules()
            assert sum(expected.values()) == 2 * (len(set(services)) + 1), expected
            assert len(reached(*services)) == 4, "Excluded destinations were taken over"
            command("ip", "-4", "rule", "del", "pref", "9000", "sport", "12000-12002")
            command("ip", "-6", "rule", "del", "pref", "9000", "dport", str(services[1]))
            deadline = time.monotonic() + 10
            while port_rules() != expected:
                assert time.monotonic() < deadline, f"Missing port rules: {expected - port_rules()}"
                time.sleep(0.05)
            assert len(reached(*services)) == 4, "Restored port selectors failed"
            count += 2
        assert not port_rules(), "Restored port rules were left behind"
    # The host retains its fd for subsequent reloads. The reference closes it on disable.
    reloaded = descriptor_cases(binary, settings | {"rules": ["MATCH,DIRECT"]}, mixed, controller, reopen=True)
    for family, expected in ((4, EGRESS4), (6, EGRESS6)):
        for protocol in ("tcp", "udp"):
            assert reloaded[f"descriptor-default-ipv{family}-{protocol}"] == expected + " echo", reloaded
            count += 1
    count += manual_cleanup_cases(binary, settings, mixed, controller)
    # Named listeners must also restore policy rules on SIGTERM without a controller reload.
    with network():
        original = state()
        config = named_ping_tun(settings)
        with run.running_process(binary, json.dumps(config), mixed):
            wait_for_controller(controller)
            wait_for_routes(2022, 9000)
        assert state() == original, "named TUN changed the host's routes or rules on exit"
        count += 1
    # Without nftables the rules are only looked at every ten seconds.
    contents = json.dumps(settings | {"tun": settings["tun"] | {"auto-redirect": True}})
    with without_nftables(), network() as services:
        with run.running_process(binary, contents, mixed) as (directory, process):
            wait_for_controller(controller)
            expected = wait_for_iptables()
            for program in ("iptables", "ip6tables"):
                for table in ("nat", "filter"):
                    command(program, "-w", "-t", table, "-F")
                    command(program, "-w", "-t", table, "-X")
            deadline = time.monotonic() + 15
            while iptables_rules() != expected:
                assert time.monotonic() < deadline, f"Not restored: {iptables_rules()}"
                time.sleep(0.2)
            assert not reached(*services), "Traffic bypasses the restored TUN"
            count += 1
            log = (directory / "proxy.log").read_text()
            assert "auto-redirect was removed by another program" in log, log
        assert process.returncode == 0, f"Service exited with {process.returncode}"
        wait_for_iptables(False)
    return count


def redirect_set(table, name):
    answer = subprocess.run(
        ["nft", "-j", "list", "set", "inet", table, name], check=True, capture_output=True,
    )
    return next(item["set"].get("elem", []) for item in json.loads(answer.stdout)["nftables"] if "set" in item)


def wait_for_redirect_set(table, name, expected):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        observed = redirect_set(table, name)
        if observed == expected:
            return observed
        time.sleep(0.05)
    raise AssertionError(f"Set {name} did not reach {expected}: {observed}")


def forwarded_echo(namespace, target, port, protocol):
    return subprocess.check_output([
        *namespace, sys.executable, "-B", str(Path(__file__).resolve()), "--echo", target, str(port), protocol,
    ], timeout=8, text=True).strip()


def ping(target):
    """Use the kernel's ping socket to check identifier, sequence and payload in both IP families."""
    import errno
    import struct

    ipv6 = ":" in target
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    protocol = socket.IPPROTO_ICMPV6 if ipv6 else socket.IPPROTO_ICMP
    with socket.socket(family, socket.SOCK_DGRAM, protocol) as client:
        client.settimeout(1.5)
        client.connect((target, 0))
        for seq, size in ((1, 87), (2, 1024)):
            payload = bytes((i + seq) % 256 for i in range(size))
            message = struct.pack("!BBHHH", 128 if ipv6 else 8, 0, 0, 0, seq) + payload
            try:
                client.send(message)
                answer = client.recv(1500)
            except OSError as error:
                if isinstance(error, TimeoutError) or error.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED):
                    return False
                raise
            reply, code, _, identifier, number = struct.unpack("!BBHHH", answer[:8])
            assert (reply, code, identifier, number) == (129 if ipv6 else 0, 0, client.getsockname()[1], seq)
            assert answer[8:] == payload
        return True


@contextmanager
def extra_ipv6_rule(priority):
    foreign = ("to", "2001:db8:ffff::/48", "priority", str(priority), "lookup", "536")
    command("ip", "-6", "rule", "add", *foreign)
    try:
        yield
    finally:
        command("ip", "-6", "rule", "del", *foreign)


def manual_output_rules():
    return [
        [item["priority"], item["oif"], int(item["table"])]
        for item in ip_json(6, "rule", "show") if item.get("oif") == DEVICE
    ]


def wait_for_manual_device(controller, *, ipv6=True):
    from tun_cases import wait_for_device

    wait_for_controller(controller)
    wait_for_device()
    deadline = time.monotonic() + 5
    while ipv6 and not manual_output_rules() and time.monotonic() < deadline:
        time.sleep(0.03)


def manual_cleanup_cases(binary, settings, mixed, controller):
    """Check process exit separately from the shared explicit-disable observations."""
    import run

    def check(config):
        original = ip_json(6, "rule", "show")
        priority = min(row["priority"] for row in original if row["priority"]) - 1
        with run.running_process(binary, json.dumps(config), mixed):
            wait_for_manual_device(controller)
            assert manual_output_rules() == [[priority, DEVICE, 2022]], manual_output_rules()
        assert ip_json(6, "rule", "show") == original, "manual TUN changed unrelated rules or leaked its OIF"
        assert not ip_json(6, "route", "show", "table", "2022")

    with network():
        tun = settings["tun"] | {"auto-route": False, "auto-detect-interface": False}
        check(settings | {"tun": {"enable": False}, "listeners": [tun | {
            "type": "tun", "name": "ManualTun", "inet4-address": ["198.18.0.1/30"],
            "inet6-address": ["fd12:3456::1/64"],
        }]})
        # Make the OIF rule share priority zero with the kernel's local rule.
        with extra_ipv6_rule(1):
            check(settings | {"tun": tun})
    return 2


def manual_ipv6_cases(binary, settings, mixed, controller):
    """手动模式下只有显式指定 TUN 出口的 IPv6 流量使用专用表。"""
    import run

    def egress(target, *options):
        route = subprocess.run(
            ["ip", "-6", "-j", "route", "get", target, *options], text=True, capture_output=True,
        )
        return json.loads(route.stdout)[0]["dev"] if not route.returncode else None

    def foreign_rules():
        return [r for r in ip_json(6, "rule", "show") if r["priority"] == 536]

    def cleared(table):
        return not manual_output_rules() and not ip_json(6, "route", "show", "table", str(table))

    results = {}
    with network(), extra_ipv6_rule(536):
        original = foreign_rules()
        assert len(original) == 1
        for label, extra in (
            ("default", {}),
            ("filtered", {
                "auto-detect-interface": True, "strict-route": True, "iproute2-table-index": 3363,
                "iproute2-rule-index": 12555, "inet6-address": ["fd12:3456::1/126"],
                "route-address": ["2001:db8::/32", "192.0.2.0/24"],
                "route-exclude-address": ["2001:db8::/33"],
            }),
            ("host", {"inet6-address": ["fd12:3456::1/128"]}),
            ("ipv4-only", {}),
            ("named", {"inet4-address": ["198.18.0.1/30"], "inet6-address": ["fd12:3456::1/64"]}),
        ):
            key = f"manual-{label}-"
            tun = settings["tun"] | {"auto-route": False, "auto-detect-interface": False} | extra
            table = tun.get("iproute2-table-index", 2022)
            config = settings | {"ipv6": label != "ipv4-only", "tun": tun}
            disabled = settings | {"tun": {"enable": False}, "listeners": []}
            if label == "named":
                config = disabled | {"listeners": [tun | {"type": "tun", "name": "ManualTun"}]}
            with run.running_process(binary, json.dumps(config), mixed):
                wait_for_manual_device(controller, ipv6=label != "ipv4-only")
                results[key + "rules"] = manual_output_rules()
                results[key + "routes"] = routing(table, 535)
                results[key + "unbound"] = egress(IPV6)
                results[key + "bound"] = egress(IPV6, "oif", DEVICE)
                results[key + "bound-upper"] = egress("2001:db8:8000::2", "oif", DEVICE)
                response = update(controller, payload=json.dumps(disabled))
                assert response["status"] == 204, response
                deadline = time.monotonic() + 5
                while not cleared(table) and time.monotonic() < deadline:
                    time.sleep(0.03)
                results[key + "cleanup"] = cleared(table)
                results[key + "preserved"] = foreign_rules() == original
    return results


def named_ping_tun(config):
    return config | {"tun": {"enable": False}, "listeners": [config["tun"] | {
        "name": "PingTun", "type": "tun", "inet4-address": ["198.18.0.1/30"],
        "inet6-address": ["fdfe:dcba:9876::1/126"], "auto-route": True, "auto-detect-interface": True,
        "disable-icmp-forwarding": True,
    }]}


def icmp_cases(binary, settings, mixed, controller):
    import run

    result = {}
    command("sysctl", "-w", "net.ipv4.ping_group_range=0 0")
    with network() as (port, _), forwarded_client() as namespace:
        command(*namespace, "sysctl", "-w", "net.ipv4.ping_group_range=0 0")
        for variant in ("gvisor", "system", "mixed", "mips", "disabled", "named"):
            local = variant in ("named", "disabled")
            tun = settings["tun"] | {
                "auto-route": True, "auto-detect-interface": True, "udp-timeout": 1, "icmp-timeout": 2,
                "stack": "gvisor" if local else variant, "disable-icmp-forwarding": local,
            }
            config = settings | {
                "tun": tun, "dns": settings["dns"] | {
                    "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16", "fake-ip-range6": "fd01:db8::1/112",
                },
            }
            if variant == "named":
                config = named_ping_tun(config)
                original = routing(2022, 9000)
            with run.running_service(binary, json.dumps(config), mixed):
                wait_for_controller(controller)
                wait_for_routes(2022, 9000)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(3)
                    udp.connect((IPV4, port))

                    def session():
                        udp.send(b"echo")
                        assert udp.recv(128) == f"{EGRESS4} echo".encode()
                        state = wait_snapshot(controller, lambda snapshot: bool(snapshot["connections"]))
                        return next(row["id"] for row in state["connections"]
                                    if row["metadata"]["sourcePort"] == str(udp.getsockname()[1]))

                    initial = session()
                    key = f"icmp-{variant}-"
                    start = time.monotonic()
                    for label, target in [
                        ("v4", IPV4), ("v6", IPV6), ("tun-v4", "198.18.0.2"),
                        ("tun-v6", "fdfe:dcba:9876::2"), ("pool", "198.18.2.4"), ("pool-v6", "fd01:db8::23"),
                    ]:
                        result[key + label] = ping(target)
                    if variant == "gvisor":
                        for family, target in ((4, IPV4), (6, IPV6)):
                            result[key + f"forward-v{family}"] = json.loads(subprocess.check_output([
                                *namespace, sys.executable, "-B", str(Path(__file__).resolve()), "--ping", target,
                            ], timeout=6, text=True))
                    if variant in ("gvisor", "disabled", "named"):
                        result[key + "missing-v4"] = ping("192.0.2.200")
                        result[key + "missing-v6"] = ping("2001:db8::200")
                    time.sleep(max(0, start + 2.1 - time.monotonic()))
                    result[key + "udp-session-retained"] = initial == session()
                if variant == "named":
                    # The reference leaves named policy rules on SIGTERM. Disable it first
                    # so the following manual route checks see their own routing table.
                    response = update(controller, payload=json.dumps(config | {"listeners": []}))
                    assert response["status"] == 204, response
            if variant == "named":
                assert routing(2022, 9000) == original, "named ICMP routes or rules leaked"
    return result


def loopback_tcp(target):
    """The caller and listener live on the same host. Both must see the configured address."""
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.settimeout(3)
        client.settimeout(3)
        listener.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        client.connect((target, port))
        conn, peer = listener.accept()
        with conn:
            conn.settimeout(3)
            client.sendall(b"hello")
            client.shutdown(socket.SHUT_WR)
            with conn.makefile("rb") as incoming:
                data = incoming.read()
            conn.sendall(data + b"-reply")
            conn.shutdown(socket.SHUT_WR)
            with client.makefile("rb") as response:
                return [peer[0], peer[1] == client.getsockname()[1], response.read().decode()]


def loopback_cases(binary, settings, mixed, controller):
    import run

    result = {}
    with network(lan_return=True) as (port, port6), forwarded_client() as namespace:
        for variant in ("gvisor", "mixed", "system", "mips", "named", "v4", "v6", "nft", "nft-v4", "mark", "mark-v6", "iptables"):
            mode, _, partial = variant.partition("-")
            stack = variant if variant in ("gvisor", "mixed", "system", "mips") else "gvisor"
            addresses = {"v4": [IPV4], "v6": [IPV6]}.get(partial or mode, [IPV4, IPV6])
            tun = settings["tun"] | {
                "stack": stack, "auto-route": True, "auto-detect-interface": True,
                "loopback-address": addresses, "auto-redirect": mode in ("nft", "mark", "iptables"),
            }
            config = settings | {"tun": tun}
            if variant == "named":
                config = settings | {"tun": {"enable": False}, "listeners": [tun | {
                    "name": "Loopback", "type": "tun", "inet4-address": ["198.18.0.1/30"],
                    "inet6-address": ["fdfe:dcba:9876::1/126"],
                }]}
            if mode == "mark":
                tun["route-address-set"] = ["include"]
                config["rule-providers"] = {"include": {
                    "type": "inline", "behavior": "ipcidr", "payload": [f"{IPV4}/32", f"{IPV6}/128"],
                }}
            existing = nft_tables()
            environment = {"DISABLE_NFTABLES": "1"} if variant == "iptables" else {}
            with run.running_service(binary, json.dumps(config), mixed, environment=environment):
                wait_for_controller(controller)
                if variant == "iptables":
                    wait_for_iptables()
                elif mode in ("nft", "mark"):
                    wait_for_redirect_table(existing)
                else:
                    wait_for_routes(2022, 9000)
                for family, target, service in ((4, IPV4, port), (6, IPV6, port6)):
                    key = f"loopback-{variant}-ipv{family}-"
                    if target in addresses and variant != "iptables":
                        result[key + "tcp"] = loopback_tcp(target)
                        if variant in ("gvisor", "nft", "mark"):
                            result[key + "forward"] = json.loads(subprocess.check_output([
                                *namespace, sys.executable, "-B", str(Path(__file__).resolve()), "--loopback", target,
                            ], timeout=10, text=True))
                    else:
                        result[key + "tcp"] = echo(target, service, "tcp")
                    result[key + "udp"] = echo(target, service, "udp")
                if variant == "gvisor":
                    response = request(controller, "/configs", "PATCH", value={"tun": {"enable": True, "loopback-address": []}})
                    assert response["status"] == 204, response
                    active = request(controller, "/configs")["body"]["tun"]
                    result["loopback-patch-config"] = active.get("loopback-address", [])
                    result["loopback-patch-tcp"] = loopback_tcp(IPV4)
                    for stage, mtu in (("only", 0), ("rebuild", 1400)):
                        updated = tun | {"loopback-address": [], "mtu": mtu}
                        response = update(controller, payload=json.dumps(settings | {"tun": updated}))
                        assert response["status"] == 204, response
                        wait_for_routes(2022, 9000)
                        active = request(controller, "/configs")["body"]["tun"]
                        result["loopback-" + stage + "-config"] = active.get("loopback-address", [])
                        result["loopback-" + stage + "-tcp"] = (
                            loopback_tcp(IPV4) if stage == "only" else echo(IPV4, port, "tcp")
                        )
            if mode in ("nft", "mark"):
                result["loopback-" + variant + "-cleanup"] = nft_tables() == existing
    return result


def descriptor_cases(binary, settings, mixed, controller, *, reopen=False):
    """Host-owned TUN with a different name, addresses, MTU and a policy for forwarded traffic."""
    import fcntl
    import struct

    import run

    result = {}
    host = "host-tun0"
    with network(lan_return=True) as (port, port6), forwarded_client() as namespace:
        variants = ("default",) if reopen else ("default", "manual", "named")
        for variant in variants:
            key = "descriptor-" + variant + "-"
            with open("/dev/net/tun", "r+b", buffering=0) as device:
                descriptor = device.fileno()
                # TUNSETIFF, IFF_TUN | IFF_NO_PI on the Linux x86-64 and AArch64 test hosts.
                fcntl.ioctl(descriptor, 0x400454CA, struct.pack("16sH22x", host.encode(), 0x1001))
                command("ip", "addr", "add", "198.18.5.1/30", "dev", host)
                command("ip", "-6", "addr", "add", "fd42::1/126", "dev", host, "nodad")
                command("ip", "link", "set", "dev", host, "mtu", "1320", "up")
                for family in ("-4", "-6"):
                    command("ip", family, "route", "add", "default", "dev", host, "table", "1122")
                    command("ip", family, "rule", "add", "pref", "8200", "iif", "lan0", "lookup", "1122")
                tun = settings["tun"] | {
                    "auto-route": variant != "manual", "auto-detect-interface": True,
                    "file-descriptor": descriptor, "mtu": 1337, "device": "" if variant == "manual" else DEVICE,
                }
                config = settings | {"tun": tun}
                if variant == "named":
                    config = settings | {"tun": {"enable": False}, "listeners": [tun | {
                        "name": "HostTun", "type": "tun", "inet4-address": ["198.18.0.1/30"],
                        "inet6-address": ["fdfe:dcba:9876::1/126"],
                    }]}
                with run.running_process(binary, json.dumps(config), mixed, pass_fds=(descriptor,)) as (directory, _):
                    wait_for_controller(controller)
                    if reopen:
                        assert forwarded_echo(namespace, IPV4, port, "tcp") == EGRESS4 + " echo"
                        for updated in (settings | {"tun": {"enable": False}}, config):
                            response = update(controller, payload=json.dumps(updated))
                            assert response["status"] == 204, response
                    for family, target, service in ((4, IPV4, port), (6, IPV6, port6)):
                        for protocol in ("tcp", "udp"):
                            result[key + f"ipv{family}-{protocol}"] = forwarded_echo(namespace, target, service, protocol)
                    if variant != "named":
                        active = request(controller, "/configs")["body"]["tun"]
                        result[key + "controller"] = [active["device"], active["file-descriptor"] == descriptor]
                    result[key + "nonblocking"] = not os.get_blocking(descriptor)
                    result[key + "log"] = f"{host}(fd={descriptor})(" in (directory / "proxy.log").read_text()
                    result[key + "routes"] = routing(2022, 9000)
                    interfaces = json.loads(subprocess.check_output(["ip", "-j", "address", "show"]))
                    result[key + "devices"] = {
                        row["ifname"]: [row["mtu"], sorted(
                            address["local"] for address in row["addr_info"] if address["scope"] == "global"
                        )] for row in interfaces if row["ifname"] in (host, DEVICE, "Meta")
                    }
                result[key + "host-routes"] = [
                    ip_json(family, "route", "show", "table", "1122")[0]["dev"] for family in (4, 6)
                ]
                for family in ("-4", "-6"):
                    command("ip", family, "rule", "del", "pref", "8200")
            wait_for_peer_removal(host)
    return result


def port_filter_cases(binary, settings, mixed, controller):
    """先看内核的选路结果，再从回显服务看到的来源地址验证转发及热重载。"""
    import run

    result = {}
    tun = settings["tun"] | {
        "auto-route": True, "iproute2-rule-index": 9100, "include-interface": ["lo", "lan0"],
        "exclude-src-port": [25001, 25002], "exclude-src-port-range": ["29000:29999"],
        "exclude-dst-port": [443], "exclude-dst-port-range": ["0x1f90:0x1f92", "020:030"],
    }
    probes = [
        (25001, 80), (25002, 80), (25003, 80), (28999, 80), (29000, 80), (29999, 80), (30000, 80),
        (30000, 443), (30000, 8079), (30000, 8080), (30000, 8082), (30000, 8083), (30000, 16), (30000, 24),
    ]

    def route(family, target, protocol, source, destination, *options):
        return ip_json(
            family, "route", "get", target, *options, "ipproto", protocol,
            "sport", str(source), "dport", str(destination),
        )[0]["dev"]

    with network(lan_return=True) as (port, port6), forwarded_client() as namespace:
        endpoints = ((4, IPV4, port, "10.92.0.2"), (6, IPV6, port6, "fd92::2"))
        named = tun | {
            "name": "PortTun", "type": "tun", "inet4-address": ["198.18.0.1/30"],
            "inet6-address": ["fdfe:dcba:9876::1/126"],
        }
        for label, config in (
            ("default", settings | {"tun": tun}),
            ("named", settings | {"tun": {"enable": False}, "listeners": [named]}),
        ):
            with run.running_service(binary, json.dumps(config), mixed):
                wait_for_controller(controller)
                wait_for_routes(2022, 9100)
                for family, target, _, source in endpoints:
                    key = f"port-filter-{label}-ipv{family}"
                    result[key + "-priorities"] = routing(2022, 9100)[str(family)]["rule-priorities"]
                    for protocol in ("tcp", "udp"):
                        result[key + "-" + protocol] = [
                            f"{sp}:{dp}" for sp, dp in probes
                            if route(family, target, protocol, sp, dp) == "wan0"
                        ]
                        result[key + "-" + protocol + "-forwarded"] = [
                            route(family, target, protocol, sp, dp, "from", source, "iif", "lan0")
                            for sp, dp in ((25001, 80), (30000, 80), (30000, 8082))
                        ]
                if label == "default":
                    blocked = sorted({port, port6})
                    for stage, ports, mtu in (
                        ("only-ports", blocked, 0), ("exclude", blocked, 1500),
                        ("only-clear", [], 1500), ("clear", [], 1550),
                    ):
                        updated = tun | {"exclude-dst-port": ports, "mtu": mtu}
                        response = update(controller, payload=json.dumps(settings | {"tun": updated}))
                        assert response["status"] == 204, response
                        wait_for_routes(2022, 9100)
                        active = request(controller, "/configs")["body"]["tun"]
                        saved = active.get("exclude-dst-port", [])
                        result[f"port-filter-reload-{stage}-config"] = "echo" if saved == blocked else saved
                        for family, target, service, _ in endpoints:
                            prefix = f"port-filter-reload-{stage}-ipv{family}"
                            result[prefix + "-priorities"] = routing(2022, 9100)[str(family)]["rule-priorities"]
                            for protocol in ("tcp", "udp"):
                                result[prefix + "-" + protocol] = forwarded_echo(namespace, target, service, protocol)
                    together = tun | {"exclude-uid-range": ["0_0:0x_0"]}
                    response = update(controller, payload=json.dumps(settings | {"tun": together}))
                    assert response["status"] == 204, response
                    state = wait_for_routes(2022, 9100)
                    for family, target, _, _ in endpoints:
                        prefix = f"port-filter-uid-ipv{family}"
                        result[prefix + "-priorities"] = state[str(family)]["rule-priorities"]
                        result[prefix + "-local"] = route(family, target, "tcp", 30000, 80, "uid", "0")
                response = update(controller, payload=json.dumps(settings | {"tun": {"enable": False}}))
                assert response["status"] == 204, response
            result["port-filter-" + label + "-cleanup"] = all(
                not state["rule-priorities"] and not state["routes"]
                for state in routing(2022, 9100).values()
            )
    return result


def combined_route_cases(binary, settings, mixed, controller):
    """静态网段和动态规则集同时配置。只有进入 TUN 的连接才从 wan1 发往回显服务。"""
    import run

    match = [f"{IPV4}/32", f"{IPV6}/128"]
    miss = ["203.0.113.4/32", "2001:db8:1::4/128"]
    result = {}
    before = nft_tables()
    with network(lan_return=True) as (port, port6), forwarded_client() as namespace:
        command("ip", "route", "add", "default", "via", "10.91.0.2", "dev", "wan1", "metric", "200")
        command("ip", "-6", "route", "add", "default", "via", "fd91::2", "dev", "wan1", "metric", "2000")

        def observe(label):
            for family, target, service in ((4, IPV4, port), (6, IPV6, port6)):
                for protocol in ("tcp", "udp"):
                    key = f"mark-combined-{label}-ipv{family}-{protocol}"
                    result[key] = {
                        "local": echo(target, service, protocol),
                        "forwarded": forwarded_echo(namespace, target, service, protocol),
                    }

        for label, addresses, excluded, excluded_set in (
            ("both", match, [], miss),
            ("provider-only", miss, [], miss),
            ("static-exclusion", [], match, miss),
            ("provider-exclusion", match, [], match),
        ):
            tun = settings["tun"] | {
                "auto-redirect": True, "route-address": addresses, "route-exclude-address": excluded,
                "route-address-set": ["include"], "route-exclude-address-set": ["exclude"],
            }
            config = settings | {
                "tun": tun, "proxies": [{"name": "via", "type": "direct", "interface-name": "wan1"}],
                "rules": ["MATCH,via"],
                "rule-providers": {
                    "include": {"type": "file", "behavior": "ipcidr", "format": "text", "path": "include.txt"},
                    "exclude": {"type": "inline", "behavior": "ipcidr", "payload": excluded_set},
                },
            }
            with run.running_process(
                binary, json.dumps(config), mixed, files={"include.txt": "\n".join(match) + "\n"},
            ) as (directory, _):
                wait_for_controller(controller)
                wait_for_redirect_table(before)
                _, table = (nft_tables() - before).pop()
                for family, address in ((4, IPV4), (6, IPV6)):
                    wait_for_redirect_set(table, f"inet{family}_route_address_set", [address])
                if label == "both":
                    first_redirect_tcp([], IPV4, port, controller)
                observe(label)
                if label == "both":
                    (directory / "include.txt").write_text("\n".join(miss) + "\n", encoding="utf-8")
                    request(controller, "/providers/rules/include", "PUT")
                    for family, prefix in zip((4, 6), miss):
                        wait_for_redirect_set(table, f"inet{family}_route_address_set", [prefix.split("/")[0]])
                    observe("static-only-after-refresh")
    return result


def auto_redirect_mark_cases(binary, settings, mixed, controller):
    import run

    marks = {
        "auto-redirect-input-mark": 0x2300, "auto-redirect-output-mark": 0x2301,
        "auto-redirect-iproute2-fallback-rule-index": 32770,
    }
    tun = settings["tun"] | marks | {
        "auto-redirect": True, "iproute2-rule-index": 9100,
        "route-address-set": ["include"], "route-exclude-address-set": ["exclude"],
    }
    providers = {
        "include": {"type": "file", "behavior": "ipcidr", "format": "text", "path": "include.txt"},
        "exclude": {"type": "inline", "behavior": "ipcidr", "payload": ["203.0.113.3/32"]},
    }
    contents = json.dumps(settings | {"tun": tun, "rule-providers": providers})
    result = {}
    before = nft_tables()
    with network() as (port, port6), forwarded_client() as namespace:
        with run.running_process(
            binary, contents, mixed, files={"include.txt": f"{IPV4}/32\n{IPV6}/128\n"},
        ) as (directory, process):
            wait_for_controller(controller)
            wait_for_redirect_table(before)
            _, table = (nft_tables() - before).pop()
            result["mark-included-ipv4"] = wait_for_redirect_set(table, "inet4_route_address_set", [IPV4])
            result["mark-included-ipv6"] = wait_for_redirect_set(table, "inet6_route_address_set", [IPV6])
            first_redirect_tcp([], IPV4, port, controller)
            for label, address, service in (("ipv4", IPV4, port), ("ipv6", IPV6, port6)):
                result[f"mark-{label}-local-tcp"] = redirect_tcp([], address, service, controller)
                result[f"mark-{label}-forwarded-tcp"] = redirect_tcp(namespace, address, service, controller)
                result[f"mark-{label}-local-udp"] = echo(address, service, "udp")
                result[f"mark-{label}-forwarded-udp"] = forwarded_echo(namespace, address, service, "udp")
            result["mark-controller"] = {
                key: value for key, value in request(controller, "/configs")["body"]["tun"].items()
                if key in marks or key in ("route-address-set", "route-exclude-address-set")
            }
            result["mark-routing"] = {
                str(family): [
                    [rule["priority"], rule.get("fwmark"), rule.get("goto"), rule.get("table")]
                    for rule in ip_json(family, "rule", "show")
                    if rule["priority"] in (9100, 9101, 9102, 32770)
                ]
                for family in (4, 6)
            }
            result["mark-local-dns"] = exchange_dns(None, ("203.0.113.53", 53), "A", "udp")
            result["mark-excluded-set"] = redirect_set(table, "inet4_route_exclude_address_set")
            replacement = directory / "replacement.txt"
            replacement.write_text(f"{IPV6}/128\n", encoding="utf-8")
            replacement.replace(directory / "include.txt")
            result["mark-provider-refresh"] = request(controller, "/providers/rules/include", "PUT")
            result["mark-refreshed-ipv4"] = wait_for_redirect_set(
                table, "inet4_route_address_set", [{"prefix": {"addr": "0.0.0.0", "len": 0}}],
            )
            result["mark-refreshed-ipv6"] = redirect_set(table, "inet6_route_address_set")
            response = update(controller, payload=json.dumps(settings | {"tun": tun | {"enable": False}}))
            result["mark-disable"] = response
            assert response["status"] == 204, response
            result["mark-tables-after-reload"] = nft_tables() == before
            result["mark-rules-after-reload"] = all(
                rule["priority"] not in (9100, 9101, 9102, 32770)
                for family in (4, 6) for rule in ip_json(family, "rule", "show")
            )
        assert process.returncode == 0, f"Redirect service exited with {process.returncode}"
        result["mark-tables-after-exit"] = nft_tables() == before
        result["mark-rules-after-exit"] = all(
            rule["priority"] not in (9100, 9101, 9102, 32770)
            for family in (4, 6) for rule in ip_json(family, "rule", "show")
        )
        default_tun = settings["tun"] | {
            "auto-redirect": True, "route-exclude-address-set": ["exclude"],
        }
        default_providers = providers | {
            "exclude": {"type": "inline", "behavior": "ipcidr", "payload": [f"{IPV4}/32"]},
        }
        with run.running_process(
            binary, json.dumps(settings | {
                "tun": default_tun, "rule-providers": default_providers,
                "rules": [f"IP-CIDR6,{IPV6}/128,DIRECT", "MATCH,REJECT"],
            }), mixed,
            files={"include.txt": f"{IPV4}/32\n{IPV6}/128\n"},
        ) as (_, process):
            wait_for_controller(controller)
            wait_for_redirect_table(before)
            _, table = (nft_tables() - before).pop()
            wait_for_redirect_set(table, "inet4_route_exclude_address_set", [IPV4])
            result["mark-default-routing"] = {
                str(family): [
                    [rule["priority"], rule.get("fwmark"), rule.get("goto"), rule.get("table")]
                    for rule in ip_json(family, "rule", "show")
                    if rule["priority"] in (9000, 9001, 9002, 32768)
                ]
                for family in (4, 6)
            }
            result["mark-excluded-tcp"] = echo(IPV4, port, "tcp")
            result["mark-default-udp"] = echo(IPV4, port, "udp")
            assert first_redirect_tcp([], IPV6, port6, controller)["egress"] == f"{EGRESS6} echo"
        assert process.returncode == 0, f"Redirect service exited with {process.returncode}"
    return result


def run_cases(binary, *, restore=False):
    import run

    mixed, controller = available_ports(2)
    tun = {"enable": True, "device": DEVICE, "stack": "gvisor"}
    settings = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}",
        "log-level": "debug", "ipv6": True, "tun": tun,
        "dns": {
            "enable": True, "enhanced-mode": "redir-host", "ipv6": True,
            "nameserver": [IPV4],
        },
        "rules": ["MATCH,DIRECT"],
    }
    if restore:
        return restore_cases(binary, settings, mixed, controller)
    # 在任何虚拟广域网接口出现之前验证无 IPv6 的场景。
    result = system_ipv6_cases(binary, settings, mixed, controller)
    with network() as (port, port6):
        unrelated_routes = routing(100, 100)
        with run.running_service(binary, json.dumps(settings), mixed):
            wait_for_controller(controller)
            result["default-routes"] = wait_for_routes(2022, 9000)
            controller_tun = request(controller, "/configs")["body"]["tun"]
            result["controller-defaults"] = {
                key: controller_tun[key] for key in ("auto-route", "auto-detect-interface")
            }
            for family, target, service, egress in (
                (4, IPV4, port, EGRESS4), (6, IPV6, port6, EGRESS6),
            ):
                result[f"ipv{family}-destination"] = ip_json(family, "route", "get", target)[0]["dev"]
                result[f"ipv{family}-tcp-egress"] = wait_for_egress(service, f"{egress} echo", target=target)
                result[f"ipv{family}-udp-egress"] = echo(target, service, "udp")
            result["dns-egress"] = exchange_dns(None, ("198.18.0.2", 53), "A", "udp")
            command("ip", "route", "replace", "default", "via", "10.91.0.2", "dev", "wan1")
            command("ip", "-6", "route", "replace", "default", "via", "fd91::2", "dev", "wan1")
            result["changed-egress"] = wait_for_egress(port, "10.91.0.1 echo")
            custom = tun | {
                "iproute2-table-index": 2023, "iproute2-rule-index": 9100,
                "route-address": ["192.0.2.0/24", "2001:db8::/32"],
                "route-exclude-address": ["192.0.2.128/25", "2001:db8:8000::/33"],
            }
            response = update(controller, payload=json.dumps(settings | {"tun": custom}))
            result["reload"] = response
            assert response["status"] == 204, response
            result["original-table-after-reload"] = routing(2022, 9000)
            result["custom-routes"] = wait_for_routes(2023, 9100)
            for family, inside, outside in ((4, IPV4, "192.0.2.129"), (6, IPV6, "2001:db8:8000::2")):
                for label, target in (("included", inside), ("excluded", outside)):
                    route = ip_json(family, "route", "get", target)[0]
                    result[f"ipv{family}-{label}"] = route["dev"]
            result["custom-route-egress"] = wait_for_egress(port, "10.91.0.1 echo")
            disabled = settings | {"tun": tun | {"enable": False}}
            response = update(controller, payload=json.dumps(disabled))
            result["disable"] = response
            assert response["status"] == 204, response
            result["disabled-routes"] = routing(2023, 9100)
            response = update(controller, payload=json.dumps(settings))
            assert response["status"] == 204, response
            wait_for_routes(2022, 9000)
        result["routes-after-exit"] = routing(2022, 9000)
        result.update(gateway_cases(binary, settings, mixed, controller))
        result.update(route_filter_cases(binary, settings, mixed, controller))
        result["unrelated-routes-preserved"] = routing(100, 100) == unrelated_routes
    result.update(port_filter_cases(binary, settings, mixed, controller))
    result.update(descriptor_cases(binary, settings, mixed, controller))
    result.update(loopback_cases(binary, settings, mixed, controller))
    result.update(auto_redirect_cases(binary, settings, mixed, controller))
    result.update(auto_redirect_mark_cases(binary, settings, mixed, controller))
    result.update(combined_route_cases(binary, settings, mixed, controller))
    result.update(iptables_cases(binary, settings, mixed, controller))
    result.update(killed_cases(binary, settings, mixed, controller))
    result.update(occupied_cases(binary, settings, mixed, controller))
    result.update(rejected_cases(binary, settings, mixed, controller))
    result.update(icmp_cases(binary, settings, mixed, controller))
    result.update(manual_ipv6_cases(binary, settings, mixed, controller))
    return result


if __name__ == "__main__":
    if sys.argv[1] == "--origin":
        origin()
    elif sys.argv[1] == "--redirect-client":
        redirect_tcp_client(sys.argv[2], int(sys.argv[3]))
    elif sys.argv[1] == "--ping":
        print(json.dumps(ping(sys.argv[2])))
    elif sys.argv[1] == "--loopback":
        print(json.dumps(loopback_tcp(sys.argv[2])))
    elif sys.argv[1] == "--echo":
        print(echo(sys.argv[2], int(sys.argv[3]), sys.argv[4]))
    elif sys.argv[1] == "--redirect-dns":
        print(json.dumps(exchange_dns(None, (sys.argv[2], 53), "A", sys.argv[3])))
    else:
        print(json.dumps(run_cases(sys.argv[1], restore="--restore" in sys.argv)))
