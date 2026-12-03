"""Check AnyTLS relay prefixes, traffic counters, reuse, and controller cancellation."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import time

from bench import (
    IPv6TcpServer, LOOPBACK, TIMEOUT, TcpOrigin, available_ports, http_connect, install_reference,
    origin, running_process, socks_request,
)
from bench_anytls import anytls_server, client_config, upstream_sockets
from controller_cases import request


PAYLOAD = bytes(range(256)) * 3


@contextmanager
def pipelined_echo(proxy, target, inbound):
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as stream:
        if inbound == "socks5":
            reply = socks_request(client, stream, 1, "::1", target, b"E" + PAYLOAD)
            if reply.get("header") != "05000001":
                raise RuntimeError(f"SOCKS5 CONNECT failed: {reply}")
        else:
            reply = http_connect(client, stream, "::1", target, "1.1", payload=b"E" + PAYLOAD)
            if not reply or reply[0].split()[1:2] != ["200"]:
                raise RuntimeError(f"HTTP CONNECT failed: {reply}")
        if stream.read(len(PAYLOAD)) != PAYLOAD:
            raise RuntimeError(f"{inbound} echo lost or altered its pipelined prefix")
        yield client, stream


def traffic(controller, source_port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        listing = request(controller, "/connections")["body"]["connections"]
        for connection in listing or ():
            if int(connection["metadata"]["sourcePort"]) != source_port:
                continue
            upload, download = connection["upload"], connection["download"]
            if upload >= len(PAYLOAD) + 1 and download >= len(PAYLOAD):
                return connection["id"], upload, download
        time.sleep(0.01)
    raise RuntimeError("no traffic counters for the live connection")


def smoke(binary, reference, directory):
    proxy, controller = available_ports(2)
    with anytls_server(reference, directory) as fixture, origin(IPv6TcpServer, TcpOrigin) as server:
        upstream, authority, _, _ = fixture
        target = server.server_address[1]
        config = json.loads(client_config(proxy, upstream))
        config["external-controller"] = f"{LOOPBACK}:{controller}"
        with running_process(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority)}):
            result = {}
            for inbound in ("socks5", "http-connect"):
                with pipelined_echo(proxy, target, inbound) as (client, stream):
                    _, uploaded, downloaded = traffic(controller, client.getsockname()[1])
                    if (uploaded, downloaded) != (len(PAYLOAD) + 1, len(PAYLOAD)):
                        raise RuntimeError(f"{inbound} counters: {uploaded} up, {downloaded} down")
                    before, observed = upstream_sockets(upstream)
                    result[inbound] = {"uploaded": uploaded, "downloaded": downloaded}
                    client.shutdown(socket.SHUT_WR)
                    if stream.read(1):
                        raise RuntimeError(f"{inbound} sent data after echo completion")
                    result[inbound]["half_close_eof"] = True
                time.sleep(0.05)
                with pipelined_echo(proxy, target, inbound) as (client, stream):
                    after, current = upstream_sockets(upstream)
                    if len(before) != 1 or after != before or current - observed:
                        raise RuntimeError(f"{inbound} did not reuse the same upstream session")
                    client.shutdown(socket.SHUT_WR)
                    if stream.read(1):
                        raise RuntimeError(f"{inbound} sent data after reused echo completion")
                    result[inbound]["reuse_verified"] = True
            with pipelined_echo(proxy, target, "socks5") as (client, stream):
                identifier, _, _ = traffic(controller, client.getsockname()[1])
                reply = request(controller, f"/connections/{identifier}", "DELETE")
                if reply["status"] != 204 or stream.read(1):
                    raise RuntimeError(f"controller did not close the client socket: {reply}")
                result["socks5"]["controller_cancel_eof"] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    binary = args.candidate.resolve(strict=True)
    with binary.open("rb") as source:
        sha256 = hashlib.file_digest(source, "sha256").hexdigest()
    with TemporaryDirectory(prefix="oxidepath-anytls-relay-smoke-") as temporary:
        directory = Path(temporary)
        reference = install_reference(args.reference_archive, directory)
        result = smoke(binary, reference, directory)
    print(json.dumps({"candidate_sha256": sha256, "cases": result}, indent=2))


if __name__ == "__main__":
    main()
