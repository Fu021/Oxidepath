from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
import select
import socket
import subprocess
import sys
import time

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


@contextmanager
def network():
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
            yield json.loads(server.stdout.readline())
        finally:
            server.stdin.close()
            server.wait(timeout=10)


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
    deadline = time.monotonic() + 5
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


def wait_for_egress(port, expected):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            response = echo(IPV4, port, "tcp", timeout=1)
        except OSError:
            continue
        if response == expected:
            return response
        time.sleep(0.05)
    raise TimeoutError(f"TUN did not switch egress to {expected}")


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
        assert routing(2022, 9100) == {
            family: {"routes": [], "rule-priorities": []} for family in ("4", "6")
        }
    return result


def run_cases(binary):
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
    result = {}
    with network() as (port, port6):
        unrelated_routes = routing(100, 100)
        with run.running_service(binary, json.dumps(settings), mixed):
            wait_for_controller(controller)
            result["default-routes"] = wait_for_routes(2022, 9000)
            controller_tun = request(controller, "/configs")["body"]["tun"]
            result["controller-defaults"] = {
                key: controller_tun[key] for key in ("auto-route", "auto-detect-interface")
            }
            for family, target, service in ((4, IPV4, port), (6, IPV6, port6)):
                result[f"ipv{family}-destination"] = ip_json(family, "route", "get", target)[0]["dev"]
                for protocol in ("tcp", "udp"):
                    result[f"ipv{family}-{protocol}-egress"] = echo(target, service, protocol)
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
        result.update(route_filter_cases(binary, settings, mixed, controller))
        result["unrelated-routes-preserved"] = routing(100, 100) == unrelated_routes
    return result


if __name__ == "__main__":
    if sys.argv[1] == "--origin":
        origin()
    else:
        print(json.dumps(run_cases(sys.argv[1])))
