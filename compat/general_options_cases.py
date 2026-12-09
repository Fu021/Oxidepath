from contextlib import ExitStack, contextmanager
import json
import math
import socket
import time

from controller_cases import LOOPBACK, SECRET, request
from outbound_cases import socks_upstream
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream


FIELDS = (
    "unified-delay", "tcp-concurrent", "keep-alive-idle", "keep-alive-interval",
    "disable-keep-alive", "interface-name", "routing-mark",
)
CONFIGURED = {
    "unified-delay": True, "tcp-concurrent": True, "keep-alive-idle": 30,
    "keep-alive-interval": 20, "disable-keep-alive": True, "interface-name": "lo",
    "routing-mark": 6666,
}


def tcp_sockets():
    """Returns (local port, remote port, timer kind, seconds) for loopback IPv4 sockets."""
    sockets = []
    with open("/proc/net/tcp", encoding="ascii") as table:
        next(table)
        for line in table:
            fields = line.split()
            local, remote, state = fields[1], fields[2], fields[3]
            if state != "01":
                continue
            timer, when = fields[5].split(":")
            sockets.append((
                int(local.split(":")[1], 16), int(remote.split(":")[1], 16),
                int(timer, 16), math.ceil(int(when, 16) / 100),
            ))
    return sockets


def keep_alive_timers(proxy, origin):
    target = f"{LOOPBACK}:{origin}"
    with socket.create_connection((LOOPBACK, proxy), 5) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        assert stream.readline().split()[1:2] == [b"200"]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        client.sendall(b"ping")
        assert stream.read(4) == b"ping"
        time.sleep(0.3)
        client_port = client.getsockname()[1]
        sockets = tcp_sockets()
        inbound = [list(entry[2:]) for entry in sockets if entry[:2] == (proxy, client_port)]
        outbound = [list(entry[2:]) for entry in sockets if entry[1] == origin and entry[0] != proxy]
        return {"inbound": inbound, "outbound": outbound}


@contextmanager
def stalled_listener(host, port):
    """A listener whose accept queue is full, so further SYNs are dropped."""
    with ExitStack() as stack:
        family = socket.AF_INET6 if ':' in host else socket.AF_INET
        listener = stack.enter_context(socket.socket(family))
        listener.bind((host, port))
        listener.listen(0)
        # Linux admits one pending connection when listen's backlog is zero.
        stack.enter_context(socket.create_connection((host, port), 2))
        yield


def connect_result(proxy, host, port):
    try:
        return stream_probe(proxy, host, port, b"dial", timeout=2)
    except (ConnectionError, TimeoutError):
        return False


def exercise_general_options(binary, running_service, check_config):
    results = {}
    for label, value in (("empty", ""), ("set", "chrome"), ("unknown", "does-not-exist")):
        results[f"global-client-fingerprint-{label}"] = check_config(
            binary, json.dumps({"global-client-fingerprint": value}),
            diagnostic="The `global-client-fingerprint` configuration is removed",
        )
    with ExitStack() as stack:
        origin = stack.enter_context(stream_origin())
        upstream = stack.enter_context(socks_upstream(host="127.0.0.3"))
        second = upstream.server_address[1]
        stack.enter_context(stalled_listener("127.0.0.2", second))
        for label, options in (
            ("default", {}),
            ("configured", CONFIGURED),
            ("keep-alive-idle", {"keep-alive-idle": 30, "keep-alive-interval": 5}),
            ("tcp-concurrent", {"tcp-concurrent": True}),
            ("interface-missing", {"interface-name": "oxidepath-missing0"}),
            ("routing-mark", {"routing-mark": 6666}),
        ):
            proxy, controller = available_ports(2, udp=True)
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET, "hosts": {"stalled.test": ["127.0.0.2", "127.0.0.3"]},
                "proxies": [{
                    "name": "Stalled", "type": "socks5", "server": "stalled.test", "port": second,
                }],
                "rules": ["DOMAIN,via-stalled.test,Stalled", "MATCH,DIRECT"],
            } | options
            with running_service(binary, json.dumps(config), proxy):
                wait_for_controller(controller)
                wait_for_stream(proxy, origin)
                body = request(controller, "/configs")["body"]
                result = {"configs": {field: body.get(field) for field in FIELDS}}
                result["direct"] = connect_result(proxy, LOOPBACK, origin)
                if label in ("default", "configured", "keep-alive-idle"):
                    result["keep-alive"] = keep_alive_timers(proxy, origin)
                if label in ("default", "tcp-concurrent"):
                    result["stalled-first-address"] = connect_result(proxy, "via-stalled.test", 9)
                if label == "default":
                    patched = {}
                    for patch in (
                        {"tcp-concurrent": True}, {"interface-name": "lo"},
                        {"unified-delay": True}, {"keep-alive-idle": 9},
                        {"disable-keep-alive": True}, {"routing-mark": 7},
                    ):
                        status = request(controller, "/configs", "PATCH", value=patch)["status"]
                        current = request(controller, "/configs")["body"]
                        patched[next(iter(patch))] = [status, current.get(next(iter(patch)))]
                    result["patch"] = patched
                    result["ignored-patch-types"] = request(
                        controller, "/configs", "PATCH",
                        value={"unified-delay": "invalid", "keep-alive-idle": [], "routing-mark": {}},
                    )["status"]
                    result["patched-stalled-first-address"] = connect_result(
                        proxy, "via-stalled.test", 9,
                    )
                    request(controller, "/configs", "PATCH", value={"interface-name": "oxidepath-missing0"})
                    result["patched-interface-missing"] = connect_result(proxy, LOOPBACK, origin)
                results[f"general-options-{label}"] = result
    return results
