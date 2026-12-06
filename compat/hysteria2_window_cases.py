from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import re
from select import select
import tempfile
from threading import Barrier, Event, Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from hysteria2_cases import PASSWORD
from hysteria2_handshake_cases import BASE, SNI, client_config, start_connect
from reload_cases import available_ports
from shadowsocks_cases import StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket
from vless_xhttp_h3_cases import forwarder


STREAM = "initial-stream-receive-window"
CONNECTION = "initial-connection-receive-window"
MAX_STREAM = "max-stream-receive-window"
MAX_CONNECTION = "max-connection-receive-window"
PAYLOAD = bytes(range(256)) * 768
RELAY_DELAY = 0.04


class DownloadOrigin(StreamingOrigin):
    greeting = PAYLOAD


def exercise_hysteria2_windows(binary, reference, fixture, running_service, check_config):
    results = {}
    for label, options in (
        ("negative-number", {STREAM: -1}),
        ("negative-text", {STREAM: "-1"}),
        ("positive-sign", {CONNECTION: "+8192"}),
        ("uint64-text", {CONNECTION: "0xffff_ffff_ffff_ffff"}),
        ("overflow-text", {CONNECTION: "18446744073709551616"}),
        ("bool", {STREAM: True}),
        ("list", {CONNECTION: [8192]}),
        ("max-text-float", {MAX_STREAM: "0x4000", MAX_CONNECTION: 32768.5}),
        ("max-invalid-bool", {MAX_STREAM: True}),
        ("max-invalid-text", {MAX_CONNECTION: "32 KiB"}),
    ):
        results[f"hysteria2-window-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [BASE | {"port": 443} | options]}),
        )

    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin() as origin:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "hysteria2-windows",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        for label, options in (
            ("default", {}),
            ("null-zero", {STREAM: None, CONNECTION: 0}),
            ("stream-only", {STREAM: 8192}),
            ("connection-only", {CONNECTION: 12288}),
            ("max-only", {MAX_STREAM: 16384, MAX_CONNECTION: 32768}),
            ("string-float", {STREAM: "0x40_00", CONNECTION: 43008.5}),
            ("quic-varint-limit", {STREAM: (1 << 62) - 1, CONNECTION: (1 << 62) - 1}),
        ):
            with tempfile.NamedTemporaryFile(dir=directory) as capture, forwarder(
                fixture, ready, certificate, key, "transport-parameters", capture=capture,
            ) as upstream:
                proxy, = available_ports(1, udp=True)
                node = BASE | {"port": upstream} | options
                config = client_config(proxy, [node], ready)
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    with start_connect(proxy, "target.invalid:80"):
                        results[f"hysteria2-window-wire-{label}"] = read_windows(Path(capture.name))

        upstream, server_ready, proxy = available_ports(3, udp=True)
        server = {
            "mixed-port": server_ready,
            "listeners": [{
                "type": "hysteria2", "name": "Upstream", "listen": "127.0.0.1",
                "port": upstream, "users": {"fixture": PASSWORD},
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            }],
            "rules": ["MATCH,DIRECT"],
        }
        node = BASE | {"port": upstream, STREAM: 8192, CONNECTION: 12288}
        config = client_config(proxy, [node], ready)
        with running_service(reference, json.dumps(server), server_ready):
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                results["hysteria2-window-small-stream-forwarding"] = stream_probe(
                    proxy, LOOPBACK, origin, PAYLOAD,
                )

        with stream_origin(handler=DownloadOrigin) as download:
            results.update(exercise_window_growth(
                binary, reference, running_service, server, upstream, server_ready, ready, download,
            ))
            results["hysteria2-window-multistream-loss"] = exercise_window_loss(
                binary, reference, running_service, server, upstream, server_ready, ready, download,
            )
    return results


def exercise_window_growth(binary, reference, running_service, server, upstream, server_ready, ready, origin):
    results = {}
    initial_stream, initial_connection = 8192, 12288
    for label, stream_cap, connection_cap in (
        ("growth", 16384, 24576),
        ("below-initial", 4096, 8192),
    ):
        stream_limit = max(initial_stream, stream_cap)
        connection_limit = max(initial_connection, connection_cap)
        with (
            running_service(
                reference, json.dumps(server), server_ready, environment={"QUIC_GO_LOG_LEVEL": "debug"},
            ) as service,
            delayed_download(upstream) as relay,
        ):
            proxy, = available_ports(1, udp=True)
            node = BASE | {
                "port": relay, STREAM: initial_stream, CONNECTION: initial_connection,
                MAX_STREAM: stream_cap, MAX_CONNECTION: connection_cap,
            }
            config = client_config(proxy, [node], ready)
            with running_service(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                with start_connect(proxy, f"{LOOPBACK}:{origin}") as client, client.makefile("rb") as response:
                    status = response.readline().split()[1:2]
                    while response.readline() not in (b"", b"\r\n"):
                        pass
                    forwarded = status == [b"200"] and response.read(len(PAYLOAD) + 5) == PAYLOAD + b"probe"
                    minimum = (len(PAYLOAD) + 3 * connection_limit // 4, len(PAYLOAD) + 3 * stream_limit // 4)
                    connection, stream, sent = read_window_offsets(service / "proxy.log", minimum)
        connection_window = connection - sum(sent.values())
        stream_window = stream - sent[4]
        results[f"hysteria2-window-wire-{label}"] = {
            "connection-grew": connection_window > initial_connection,
            "stream-grew": stream_window > initial_stream,
            "connection-within-cap": 0 < connection_window <= connection_limit,
            "stream-within-cap": 0 < stream_window <= stream_limit,
            "forwarded": forwarded,
        }
        if not 0 < connection_window <= connection_limit or not 0 < stream_window <= stream_limit:
            results[f"hysteria2-window-wire-{label}"]["observed-windows"] = [connection_window, stream_window]
    return results


def exercise_window_loss(binary, reference, running_service, server, upstream, server_ready, ready, origin):
    drop_packet = Event()
    with (
        running_service(reference, json.dumps(server), server_ready),
        delayed_download(upstream, drop_packet=drop_packet) as relay,
    ):
        proxy, = available_ports(1, udp=True)
        node = BASE | {
            "port": relay, STREAM: 4096, CONNECTION: 6144,
            MAX_STREAM: 12288, MAX_CONNECTION: 24576,
        }
        config = client_config(proxy, [node], ready)
        with running_service(binary, json.dumps(config), proxy):
            wait_for_stream(proxy, ready)
            drop_packet.set()
            started = Barrier(2)

            def download():
                with start_connect(proxy, f"{LOOPBACK}:{origin}") as client, client.makefile("rb") as response:
                    status = response.readline().split()[1:2]
                    while response.readline() not in (b"", b"\r\n"):
                        pass
                    started.wait(timeout=TIMEOUT)
                    return status == [b"200"] and response.read(len(PAYLOAD) + 5) == PAYLOAD + b"probe"

            with ThreadPoolExecutor(max_workers=2) as workers:
                first = workers.submit(download)
                second = workers.submit(download)
                forwarded = [first.result(), second.result()]
    return {"dropped-packet": not drop_packet.is_set(), "forwarded": forwarded}


@contextmanager
def delayed_download(upstream, *, drop_packet=None):
    with udp_socket() as incoming, udp_socket() as outgoing:
        stopped = Event()

        def forward():
            peer = None
            pending = deque()
            while not stopped.is_set():
                now = time.monotonic()
                while pending and pending[0][0] <= now:
                    _, packet, destination = pending.popleft()
                    incoming.sendto(packet, destination)
                wait = min(0.05, max(0, pending[0][0] - now)) if pending else 0.05
                readable, _, _ = select([incoming, outgoing], [], [], wait)
                for source in readable:
                    packet, sender = source.recvfrom(65535)
                    if source is incoming:
                        peer = sender
                        outgoing.sendto(packet, (LOOPBACK, upstream))
                    elif peer is not None:
                        if drop_packet is not None and drop_packet.is_set() and len(packet) >= 1000:
                            drop_packet.clear()
                            continue
                        pending.append((time.monotonic() + RELAY_DELAY, packet, peer))

        worker = Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield incoming.getsockname()[1]
        finally:
            stopped.set()
            worker.join()


def read_window_offsets(log, minimum):
    deadline = time.monotonic() + TIMEOUT
    with log.open(encoding="utf-8") as source:
        connection = stream = 0
        sent = {}
        partial = ""
        while time.monotonic() < deadline:
            contents, _, partial = (partial + source.read()).rpartition("\n")
            data = re.findall(r"<- &wire\.MaxDataFrame\{MaximumData: (\d+)\}", contents)
            streams = re.findall(r"<- &wire\.MaxStreamDataFrame\{StreamID: 4, MaximumStreamData: (\d+)\}", contents)
            sent_frames = re.findall(
                r"-> &wire\.StreamFrame\{StreamID: (\d+), [^\n]+Offset \+ Data length: (\d+)\}",
                contents,
            )
            for identifier, end in sent_frames:
                identifier, end = int(identifier), int(end)
                sent[identifier] = max(sent.get(identifier, 0), end)
            connection = max(connection, *map(int, data)) if data else connection
            stream = max(stream, *map(int, streams)) if streams else stream
            if connection >= minimum[0] and stream >= minimum[1] and sent.get(4, 0) >= len(PAYLOAD) + 5:
                return connection, stream, sent
            time.sleep(0.01)
    raise TimeoutError(f"QUIC offsets {(connection, stream)} did not reach {minimum}; sent {sent}")


def read_windows(capture):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        observed = capture.read_text(encoding="utf-8")
        if "\n" in observed:
            return json.loads(observed.splitlines()[0])
        time.sleep(0.01)
    raise TimeoutError("Hysteria2 QUIC transport parameters were not observed")
