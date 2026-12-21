import base64
from contextlib import contextmanager
import json
from pathlib import Path
import queue
import re
import subprocess
import tempfile
from threading import Thread
import time

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trusttunnel_cases import PASSWORD, SERVER_NAME, USERNAME, node
from udp_cases import udp_socket


WIRE_TARGET = "wire.trusttunnel.invalid"
# mihomo resets its health-check timer to seven seconds after each successful request.
HEALTH_WINDOW = 9.5


@contextmanager
def recorder(fixture, certificate, key, *arguments):
    # TCP 与 QUIC 共用端口。若 UDP 端口已占用，让夹具重新分配，其他启动错误直接报告。
    for attempt in range(3):
        with tempfile.TemporaryFile(mode="w+") as errors:
            process = subprocess.Popen(
                [fixture, certificate, key, *arguments], stdout=subprocess.PIPE, stderr=errors, text=True,
            )
            line = process.stdout.readline()
            if line:
                break
            process.stdout.close()
            status = process.wait(timeout=TIMEOUT)
            errors.seek(0)
            detail = errors.read()
            if "AddrInUse" not in detail or attempt == 2:
                raise RuntimeError(f"{fixture} exited before reporting its port ({status}): {detail}")
    try:
        port = int(line)
        records = queue.Queue()

        def drain():
            for line in process.stdout:
                records.put(json.loads(line))

        Thread(target=drain, daemon=True).start()
        yield port, records
    finally:
        process.terminate()
        process.wait(timeout=TIMEOUT)


def collect(records, wait=0.0):
    deadline = time.monotonic() + wait
    collected = []
    while True:
        try:
            collected.append(records.get(timeout=max(0.05, deadline - time.monotonic())))
        except queue.Empty:
            if time.monotonic() >= deadline:
                return collected


def describe(record, tcp_peer):
    authorization = "Basic " + base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode()
    headers = dict(record["headers"])
    headers["proxy-authorization"] = headers.get("proxy-authorization") == authorization
    if "user-agent" in headers:
        # 客户端标识为“平台 程序名/版本”，程序名与版本各取自身。
        headers["user-agent"] = re.sub(
            r"^(\S+) (?:mihomo|oxidepath)/\S+$", r"\1 <core>/<version>", headers["user-agent"]
        )
    return {
        "method": record["method"], "authority": record["authority"], "headers": headers,
        "tcp-connection": record["peer"] == tcp_peer,
    }


def exercise_trusttunnel_wire(binary, trusttunnel_fixture, running_service, socks_address):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "trusttunnel-wire",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        for label, carrier in (("h2", {}), ("h3", {"quic": True})):
            for health in (False, True):
                prefix = f"trusttunnel-wire-{label}-{'health' if health else 'plain'}-"
                with recorder(trusttunnel_fixture, certificate, key) as (port, records):
                    (proxy,) = available_ports(1, udp=True)
                    config = {
                        "mixed-port": proxy,
                        "proxies": [node(port, **{"health-check": health}, **carrier)],
                        "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                    }
                    with (
                        running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority[0])}),
                        udp_socket(timeout=1) as sender,
                    ):
                        wait_for_stream(proxy, ready)
                        results[prefix + "tcp"] = stream_probe(proxy, WIRE_TARGET, 80, b"trusttunnel-wire")
                        sender.sendto(b"\0\0\0" + socks_address("192.0.2.1", 9) + b"wire", (LOOPBACK, proxy))
                        opened = collect(records, 1.0)
                        tcp_peer = next((record["peer"] for record in opened if record["authority"] != "_udp2"), None)
                        results[prefix + "requests"] = sorted(
                            (describe(record, tcp_peer) for record in opened), key=lambda entry: entry["authority"],
                        )
                        idle = collect(records, HEALTH_WINDOW)
                        results[prefix + "idle"] = [describe(record, tcp_peer) for record in idle]
    return results
