from contextlib import ExitStack
import errno
import json
from pathlib import Path
from random import randrange
import socket
import time

from connection_cases import UP, DOWN
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from dns_cases import dns_config, dns_query, dns_upstream


def update(port, **kwargs):
    return request(port, "/configs", "PUT", value=kwargs)


def local_port_ranges():
    # Between releasing a reservation and starting a listener, outbound traffic
    # can claim its port if the kernel uses the same range for temporary ports.
    try:
        first, last = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    except (OSError, ValueError):
        return ()
    return tuple(ports for ports in (range(1024, first), range(last + 1, 65536)) if ports)


LISTENER_PORT_RANGES = local_port_ranges()
ALLOCATED_PORTS = set()


def listener_port():
    if not LISTENER_PORT_RANGES:
        return 0
    offset = randrange(sum(map(len, LISTENER_PORT_RANGES)))
    for ports in LISTENER_PORT_RANGES:
        if offset < len(ports):
            return ports[offset]
        offset -= len(ports)
    raise AssertionError("invalid listener port range")


def available_ports(count, *, udp=True, dualstack=False):
    family, host = (socket.AF_INET6, "::") if dualstack else (socket.AF_INET, LOOPBACK)
    with ExitStack() as stack:
        ports = []
        if count == 0:
            return ports
        for _ in range(1000):
            port = listener_port()
            if port and port in ALLOCATED_PORTS:
                continue
            with ExitStack() as pair:
                try:
                    reservation = pair.enter_context(socket.socket(family))
                    if dualstack:
                        reservation.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                    reservation.bind((host, port))
                    port = reservation.getsockname()[1]
                    if port in ALLOCATED_PORTS:
                        continue
                    if udp:
                        datagram = pair.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                        if dualstack:
                            datagram.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                        datagram.bind((host, port))
                except OSError as error:
                    if error.errno != errno.EADDRINUSE:
                        raise
                    continue
                stack.enter_context(pair.pop_all())
                ALLOCATED_PORTS.add(port)
                ports.append(port)
                if len(ports) == count:
                    return ports
        raise RuntimeError(f"could not reserve {count} listener ports on {host}")


def payload(proxy, ready, policy):
    return (
        f"mixed-port: {proxy}\n"
        "log-level: debug\n"
        f"rules:\n  - DST-PORT,{ready},DIRECT\n  - MATCH,{policy}\n"
    )


def wait_for_controller(port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            status = request(port, "/version")["status"]
            assert status == 200, f"Controller on port {port} returned HTTP {status}"
            break
        except ConnectionRefusedError:
            time.sleep(0.02)
    else:
        raise TimeoutError("Controller did not start")
    # 控制器先于订阅加载开始响应，`geo-update-interval` 在加载完成后才写入。订阅被用例有意阻塞时不再多等。
    deadline = time.monotonic() + 2
    while not request(port, "/configs")["body"].get("geo-update-interval") and time.monotonic() < deadline:
        time.sleep(0.01)


def applied_configs(controller):
    """固定版在应用配置前就启动控制器，`geo-update-interval` 在应用流程最后才写入，等它变为默认的 24。"""
    for _ in range(100):
        body = request(controller, "/configs")["body"]
        if body.get("geo-update-interval") == 24:
            return body
        time.sleep(0.05)
    raise TimeoutError("Controller did not finish applying the initial configuration")


def is_closed(port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=0.2):
                pass
        except ConnectionRefusedError:
            return True
        time.sleep(0.02)
    return False


def exercise_reload(binary, running_service, echo_origin, wait_for_forwarding, probe, open_local, socks_request):
    old_port, new_port, controller, replacement_controller = available_ports(4)
    with echo_origin() as target, echo_origin() as ready, socket.socket() as established:
        target_port = target.server_address[1]
        ready_port = ready.server_address[1]
        established.bind((LOOPBACK, 0))
        established.listen()
        established.settimeout(TIMEOUT)
        starting = payload(old_port, ready_port, "DIRECT")
        starting += f"external-controller: '{LOOPBACK}:{controller}'\nsecret: {json.dumps(SECRET)}\n"
        with running_service(binary, starting, old_port) as directory:
            wait_for_controller(controller)
            wait_for_forwarding(old_port, "socks5", LOOPBACK, ready_port)
            client = open_local(old_port)
            with client, client.makefile("rb") as client_stream:
                handshake = socks_request(
                    client, client_stream, 1, LOOPBACK, established.getsockname()[1], UP
                )
                assert handshake["header"] == "05000001"
                peer, _ = established.accept()
                with peer, peer.makefile("rb") as peer_stream:
                    peer.settimeout(TIMEOUT)
                    assert peer_stream.read(len(UP)) == UP
                    offered = payload(new_port, ready_port, "REJECT")
                    offered += f"external-controller: '{LOOPBACK}:{replacement_controller}'\nsecret: 'different'\n"
                    results = {"reload-payload": update(controller, payload=offered)}
                    config = request(controller, "/configs")["body"]
                    results["reload-unforced-inbound"] = config["mixed-port"] == old_port
                    rejected = probe(old_port, LOOPBACK, target_port, "socks5", "REJECT")
                    results["reload-new-connections-use-new-rules"] = not rejected["payload"]
                    peer.sendall(DOWN)
                    results["reload-existing-stream-survives"] = client_stream.read(len(DOWN)) == DOWN
                    invalid = update(controller, payload="rules: [")
                    results["reload-invalid-payload"] = {"status": invalid["status"], "has-error": bool(invalid["body"]["message"])}
                    rejected = probe(old_port, LOOPBACK, target_port, "socks5", "REJECT")
                    results["reload-invalid-keeps-policy"] = not rejected["payload"]

            part_path = directory / "new-config.yaml"
            part_path.write_text(payload(new_port, ready_port, "DIRECT"), encoding="utf-8")
            results["reload-relative-path"] = update(controller, path=part_path.name)
            results["reload-file-force"] = request(
                controller, "/configs?force=true", "PUT", value={"path": str(part_path)}
            )
            wait_for_forwarding(new_port, "socks5", LOOPBACK, ready_port)
            results["reload-force-inbound"] = request(controller, "/configs")["body"]["mixed-port"] == new_port
            results["reload-old-inbound-closed"] = is_closed(old_port)
            results["reload-controller-unchanged"] = (
                request(controller, "/version")["status"] == 200 and is_closed(replacement_controller)
            )
            results["reload-default-file"] = request(controller, "/configs?force=true", "PUT", value={})
            wait_for_forwarding(old_port, "socks5", LOOPBACK, ready_port)
            results["reload-default-restores-inbound"] = request(controller, "/configs")["body"]["mixed-port"] == old_port

    proxy, controller = available_ports(2)
    with dns_upstream() as upstream, dns_upstream() as replacement, dns_config(
        upstream, False, settings="  enhanced-mode: fake-ip\n  fake-ip-filter: ['forward.test']\n"
    ) as (dns, dns_port):
        extras = f"external-controller: '{LOOPBACK}:{controller}'\nsecret: {json.dumps(SECRET)}\n"
        starting = f"mixed-port: {proxy}\n{dns}{extras}"
        with running_service(binary, starting, proxy):
            wait_for_controller(controller)
            dns_query(dns_port, "first.test.", "A")
            previous = dns_query(dns_port, "second.test.", "A")
            dns_query(dns_port, "forward.test.", "A")
            changed = starting.replace(
                f":{upstream.server_address[1]}'", f":{replacement.server_address[1]}'"
            )
            assert changed != starting
            results["reload-dns"] = update(controller, payload=changed)
            current = dns_query(dns_port, "second.test.", "A")
            dns_query(dns_port, "forward.test.", "A")
            results["reload-fake-ip-preserved"] = previous == current
            results["reload-dns-upstream-changed"] = replacement.queries[("udp", "forward.test.", 1)] == 1
    return results
