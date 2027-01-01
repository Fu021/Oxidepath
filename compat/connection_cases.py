from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import base64
import hashlib
import http.client
import json
import mmap
import re
import select
import socket
import struct
import threading
import time
from urllib.parse import urlencode

from controller_cases import AUTH, LOOPBACK, SECRET, TIMEOUT, controller_proxy, request
from udp_cases import round_trip, udp_socket


UP = b"measure\x00upload"
DOWN = b"\xffdownload"


def snapshot(port):
    outcome = request(port, "/connections")
    assert outcome["status"] == 200, outcome
    return outcome["body"]


def wait_snapshot(port, predicate):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        current = snapshot(port)
        if predicate(current):
            return current
        time.sleep(0.02)
    raise AssertionError(f"Connection snapshot didn't converge: {current}")


def udp_chain(controller, sender):
    port = str(sender.getsockname()[1])

    def entries(state):
        return [entry for entry in state["connections"] or [] if entry["metadata"]["network"] == "udp"
                and str(entry["metadata"]["sourcePort"]) == port]

    entry, = entries(wait_snapshot(controller, entries))
    return entry["chains"]


def wait_stream_closed(port, host):
    # A client can read EOF before the proxy finishes returning the stream's
    # transport to its pool. Keep the next reuse probe strictly sequential.
    wait_snapshot(port, lambda state: not any(
        entry["metadata"]["network"] == "tcp" and entry["metadata"]["host"] == host
        for entry in state["connections"] or []
    ))


def counted_connection(port, transfers):
    return wait_snapshot(port, lambda state: (
        state["uploadTotal"] >= transfers * len(UP)
        and state["downloadTotal"] >= transfers * len(DOWN)
        and any(
            entry["upload"] >= len(UP) and entry["download"] >= len(DOWN)
            for entry in state["connections"] or []
        )
    ))


@contextmanager
def websocket(port, path, token=None, headers=None):
    if token is not None:
        path += ("&" if "?" in path else "?") + urlencode({"token": token})
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as client:
        key = base64.b64encode(bytes(range(16))).decode("ascii")
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {LOOPBACK}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        lines.extend(f"{name}: {value}" for name, value in (headers or {}).items())
        client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        with client.makefile("rb") as stream:
            status = int(stream.readline().split()[1])
            response_headers = {}
            while (line := stream.readline()) not in (b"\r\n", b""):
                name, value = line.decode().split(":", 1)
                response_headers[name.lower()] = value.strip()
            if status == 101:
                guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                expected = base64.b64encode(hashlib.sha1((key + guid).encode()).digest()).decode()
                assert response_headers["sec-websocket-accept"] == expected
            yield status, stream


def read_frame(stream):
    first, length = stream.read(2)
    assert first == 0x81 and length < 128
    if length == 126:
        length, = struct.unpack("!H", stream.read(2))
    elif length == 127:
        length, = struct.unpack("!Q", stream.read(8))
    return json.loads(stream.read(length))


def memory_sample(report, port):
    rss = report["inuse"]
    return {
        **report,
        "inuse": type(rss) is int and rss > 0 and rss % mmap.PAGESIZE == 0,
        "same-as-connections": snapshot(port)["memory"] == rss,
    }


def exercise_memory(binary, running_proxy):
    with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy) as (_, port):
        results = {
            "controller-memory-before-subscription": snapshot(port)["memory"],
            "controller-memory-unauthorized": request(port, "/memory", headers={}),
            "controller-memory-http-query-token": request(port, f"/memory?token={SECRET}", headers={}),
        }
        connection = http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
        try:
            start = time.monotonic()
            connection.request("GET", "/memory?interval=1", headers=AUTH)
            response = connection.getresponse()
            first = json.loads(response.readline())
            first_delayed = time.monotonic() - start >= 0.8
            second = json.loads(response.readline())
            results["controller-memory-http"] = {
                "status": response.status,
                "content-type": response.getheader("Content-Type"),
                "first": first,
                "second": memory_sample(second, port),
                "first-delayed": first_delayed,
                "second-delayed": time.monotonic() - start >= 1.8,
            }
        finally:
            connection.close()

    with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy) as (_, port):
        with websocket(port, "/memory", token="wrong", headers=AUTH) as (status, _):
            results["controller-memory-websocket-bad-token"] = status
        with websocket(port, "/memory", token=SECRET) as (status, stream):
            assert status == 101, status
            results["controller-memory-websocket"] = {
                "status": status,
                "first": read_frame(stream),
                "second": memory_sample(read_frame(stream), port),
            }
    return results


def log_message(payload, target):
    payload = payload.replace(f"{LOOPBACK}:{target}", "<target>")
    return re.sub(r"127\.0\.0\.1:[0-9]+ --> ", "<client> --> ", payload)


def structured_log(event, target):
    return {
        **event,
        "time": bool(re.fullmatch(r"[0-9]{2}:[0-9]{2}:[0-9]{2}", event["time"])),
        "message": log_message(event["message"], target),
    }


@contextmanager
def emit_logs_until_observed(emit):
    # HTTP upgrade can finish before mihomo registers the log subscription.
    observed = threading.Event()

    def trigger():
        while not observed.is_set():
            emit()
            observed.wait(0.05)

    with ThreadPoolExecutor(max_workers=1) as worker:
        emitting = worker.submit(trigger)
        try:
            yield
        finally:
            observed.set()
            emitting.result()


def exercise_logs(binary, running_proxy, echo_origin, wait_for_forwarding, probe, socks_address):
    with (
        echo_origin() as origin, socket.socket() as unavailable,
        udp_socket() as udp_origin, udp_socket() as udp_client,
    ):
        target = origin.server_address[1]
        unavailable.bind((LOOPBACK, 0))
        refused = unavailable.getsockname()[1]
        with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy) as (proxy, port):
            wait_for_forwarding(proxy, "1.1", LOOPBACK, target)
            outcome = request(port, "/configs", "PATCH", value={"log-level": "silent"})
            assert outcome["status"] == 204, outcome
            results = {
                "controller-logs-unauthorized": request(port, "/logs", headers={}),
                "controller-logs-invalid-level": request(port, "/logs?level=INFO"),
            }
            with websocket(port, "/logs", token="wrong", headers=AUTH) as (status, _):
                results["controller-logs-websocket-bad-token"] = status
            for label, first, headers in (
                ("empty", "token=", None), ("empty-header", "token=", AUTH),
                ("earlier", "tok%65n=wrong", AUTH), ("other", "format=plain", AUTH),
            ):
                with websocket(port, "/logs?" + first, token=SECRET, headers=headers) as (status, _):
                    results["controller-logs-query-token-" + label] = status
            for label, query in (
                ("bad-escape", "level=%zz&level=info"), ("semicolon", "level=x;y&level=debug"),
                ("escaped-semi", "level=x%3By&level=debug"), ("encoded", "l%65vel=info&level=INFO"),
                ("empty", "level=&level=INFO"), ("duplicate", "level=INFO&level=info"),
            ):
                with websocket(port, "/logs?" + query, headers=AUTH) as (status, _):
                    results["controller-logs-query-" + label] = status
            with websocket(port, "/logs?level=&format=unknown", token=SECRET) as (status, stream):
                assert status == 101, status
                with emit_logs_until_observed(lambda: probe(proxy, LOOPBACK, target, "1.1", "DIRECT")):
                    event = read_frame(stream)
                results["controller-logs-websocket"] = {
                    "status": status, **event, "payload": log_message(event["payload"], target),
                }
                udp_target = udp_origin.getsockname()[1]
                address = socks_address(LOOPBACK, udp_target)
                round_trip(udp_client, proxy, udp_origin, address, address)
                event = read_frame(stream)
                while (
                    event["payload"].startswith("[TCP] ") and f"{LOOPBACK}:{target}" in event["payload"]
                ):
                    event = read_frame(stream)
                results["controller-logs-udp"] = {
                    **event, "payload": log_message(event["payload"], udp_target),
                }
            with websocket(port, "/logs?format=structured", headers=AUTH) as (status, stream):
                assert status == 101, status
                with emit_logs_until_observed(lambda: probe(proxy, LOOPBACK, target, "1.1", "DIRECT")):
                    event = read_frame(stream)
                results["controller-logs-websocket-structured"] = {
                    "status": status, **structured_log(event, target),
                }

            def rejected_destination():
                assert not probe(proxy, LOOPBACK, refused, "1.1", "REJECT")["payload"]

            connection = http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
            try:
                connection.request("GET", "/logs?level=warning&format=structured", headers=AUTH)
                probe(proxy, LOOPBACK, target, "1.1", "DIRECT")
                with emit_logs_until_observed(rejected_destination):
                    response = connection.getresponse()
                    event = json.loads(response.readline())
                results["controller-logs-http-warning"] = {
                    "status": response.status,
                    "content-type": response.getheader("Content-Type"),
                    **structured_log(event, refused),
                }
            finally:
                connection.close()

            # mihomo 的每条日志都推给 /logs，包括重载配置时的启动日志。
            with websocket(port, "/logs?level=info", headers=AUTH) as (status, stream):
                assert status == 101, status
                with emit_logs_until_observed(lambda: probe(proxy, LOOPBACK, target, "1.1", "DIRECT")):
                    read_frame(stream)
                outcome = request(port, "/configs", "PUT", value={"path": ""})
                assert outcome["status"] == 204, outcome
                probe(proxy, LOOPBACK, target, "1.1", "DIRECT")
                event = read_frame(stream)
                while event["payload"].startswith("[TCP] "):
                    event = read_frame(stream)
                reload = []
                while not event["payload"].startswith("[TCP] "):
                    payload = re.sub(r"total time: [0-9.]+[a-zµ]+", "total time: <duration>", event["payload"])
                    reload.append({**event, "payload": re.sub(r"127\.0\.0\.1:[0-9]+", "<address>", payload)})
                    event = read_frame(stream)
                results["controller-logs-reload"] = reload
    return results


def observe_entry(info, source, target, inbound):
    metadata = info["metadata"]
    return {
        "network": metadata["network"],
        "type": metadata["type"],
        "sourceIP": metadata["sourceIP"],
        "destinationIP": metadata["destinationIP"],
        "host": metadata["host"],
        "source-port-match": str(metadata["sourcePort"]) == str(source),
        "destination-port-match": str(metadata["destinationPort"]) == str(target),
        "inbound-port-match": str(metadata["inboundPort"]) == str(inbound),
        "inboundName": metadata["inboundName"],
        "remoteDestination": metadata["remoteDestination"],
        "dnsMode": metadata["dnsMode"],
        "sniffHost": metadata["sniffHost"],
        "chains": info["chains"],
        "providerChains": info["providerChains"],
        "rule": info["rule"],
        "rulePayload": info["rulePayload"],
        "upload": info["upload"],
        "download": info["download"],
        "has-id": bool(info["id"]),
        "has-start": bool(info["start"]),
    }


def close_udp_batch(controller, proxy, origin, address):
    """收到 DELETE 的 204 后立即回包，不能先轮询列表而错过关闭窗口。"""
    header = b"\0\0\0" + address
    with ExitStack() as stack:
        clients = [stack.enter_context(udp_socket()) for _ in range(64)]
        # 每个客户端对应独立的映射，先核对一轮完整收发。
        peers = [round_trip(client, proxy, origin, address, address) for client in clients]
        before = wait_snapshot(controller, lambda row: (
            len(row["connections"] or []) == len(clients)
            and all(item["upload"] and item["download"] for item in row["connections"])
        ))
        closed = request(controller, "/connections", "DELETE")
        for peer in reversed(peers):
            origin.sendto(DOWN, peer)
        ready, _, _ = select.select(clients, [], [], 0.25)
        for client in ready:
            assert client.recv(65535) == header + DOWN
        after = wait_snapshot(controller, lambda row: not row["connections"])
        return {
            "status": closed["status"], "sessions": len(set(peers)),
            "forwarded": bool(ready), "empty": after["connections"] is None,
            "extra-download": after["downloadTotal"] - before["downloadTotal"],
        }


def exercise_connections(binary, running_proxy, open_local, socks_request, socks_address):
    with socket.socket() as origin, udp_socket() as udp_origin:
        origin.bind((LOOPBACK, 0))
        origin.listen()
        origin.settimeout(0.25)
        target = origin.getsockname()[1]
        udp_target = udp_origin.getsockname()[1]
        with controller_proxy(binary, ["MATCH,DIRECT"], running_proxy) as (proxy, controller):
            idle = snapshot(controller)
            results = {
                "connections-idle": idle,
                "connections-rest-ignores-interval": request(controller, "/connections?interval=invalid"),
            }
            for label, query in (
                ("empty", "interval="), ("bare", "interval"), ("empty-first", "interval=&interval=x"),
                ("semicolon", "interval=a;b&interval=50"), ("bad-escape", "interval=%&interval=50"),
                ("encoded", "int%65rval=50&interval=x"), ("bad-other", "x=a;b&interval=50"),
            ):
                with websocket(controller, "/connections?" + query, headers=AUTH) as (status, stream):
                    results["connections-interval-" + label] = {
                        "status": status, "snapshot-identical": status == 101 and read_frame(stream) == idle,
                    }
            deadline = time.monotonic() + TIMEOUT
            while True:
                client = open_local(proxy)
                try:
                    with client.makefile("rb") as stream:
                        handshake = socks_request(client, stream, 1, LOOPBACK, target, UP)
                    assert handshake.get("header") == "05000001", handshake
                    peer, _ = origin.accept()
                    break
                except TimeoutError:
                    client.close()
                    if time.monotonic() >= deadline:
                        raise
            with client, peer:
                peer.settimeout(TIMEOUT)
                with peer.makefile("rb") as stream:
                    assert stream.read(len(UP)) == UP
                peer.sendall(DOWN)
                with client.makefile("rb") as stream:
                    assert stream.read(len(DOWN)) == DOWN
                active = counted_connection(controller, 1)
                assert len(active["connections"]) == 1, active
                info = active["connections"][0]
                results["connections-tcp"] = observe_entry(info, client.getsockname()[1], target, proxy)
                results["connections-total-tcp"] = {
                    "upload": active["uploadTotal"], "download": active["downloadTotal"]
                }
                with websocket(controller, "/connections?interval=50", token=SECRET) as (status, stream):
                    assert status == 101
                    first = read_frame(stream)
                    second = read_frame(stream)
                    results["connections-websocket"] = {
                        "status": status,
                        "snapshot-identical": first == active,
                        "repeats": second == first,
                    }
                with websocket(controller, "/connections", token="wrong", headers=AUTH) as (status, _):
                    results["connections-websocket-bad-token"] = {"status": status}
                with websocket(controller, "/connections", headers=AUTH) as (status, stream):
                    results["connections-websocket-bearer"] = {
                        "status": status, "snapshot-identical": read_frame(stream) == active,
                    }
                results["connections-delete-one"] = request(controller, f"/connections/{info['id']}", "DELETE")
                results["connections-closed-tcp"] = {
                    "client-eof": client.recv(1) == b"",
                    "origin-eof": peer.recv(1) == b"",
                    "empty": wait_snapshot(controller, lambda state: not state["connections"])["connections"] is None,
                }
                results["connections-delete-missing"] = request(controller, "/connections/missing", "DELETE")

            with udp_socket() as udp_client:
                address = socks_address(LOOPBACK, udp_target)
                udp_client.sendto(b"\0\0\0" + address + UP, (LOOPBACK, proxy))
                data, udp_peer = udp_origin.recvfrom(65535)
                assert data == UP
                udp_origin.sendto(DOWN, udp_peer)
                assert udp_client.recv(65535) == b"\0\0\0" + address + DOWN
                active = counted_connection(controller, 2)
                assert len(active["connections"]) == 1, active
                results["connections-udp"] = observe_entry(active["connections"][0], udp_client.getsockname()[1], udp_target, proxy)
                results["connections-total-udp"] = {
                    "upload": active["uploadTotal"], "download": active["downloadTotal"]
                }
                results["connections-delete-all"] = request(controller, "/connections", "DELETE")
                final = wait_snapshot(controller, lambda state: not state["connections"])
                udp_origin.sendto(DOWN, udp_peer)
                try:
                    udp_client.recv(65535)
                    dropped = False
                except TimeoutError:
                    dropped = True
                results["connections-closed-udp"] = {
                    "empty": final["connections"] is None, "old-socket-closed": dropped,
                }

            connection = http.client.HTTPConnection(LOOPBACK, controller, timeout=TIMEOUT)
            try:
                connection.request("GET", "/traffic", headers=AUTH)
                response = connection.getresponse()
                traffic = json.loads(response.readline())
                results["controller-traffic-http"] = {
                    "status": response.status,
                    "up-total": traffic["upTotal"],
                    "down-total": traffic["downTotal"],
                    "rates": isinstance(traffic["up"], int) and isinstance(traffic["down"], int),
                }
            finally:
                connection.close()
            with websocket(controller, "/traffic", token=SECRET) as (status, stream):
                traffic = read_frame(stream)
                results["controller-traffic-websocket"] = {
                    "status": status, "up-total": traffic["upTotal"], "down-total": traffic["downTotal"],
                }
            results["connections-closed-udp-batch"] = close_udp_batch(controller, proxy, udp_origin, address)
    return results
