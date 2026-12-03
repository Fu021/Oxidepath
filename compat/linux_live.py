"""Probe an installed Linux client through one explicitly configured upstream."""

import argparse
from contextlib import contextmanager
import ipaddress
import json
from pathlib import Path
import platform
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from dns_cases import decode_dns_reply, wire_name
from linux_daily_cases import PASSWORD, upstream_config
from linux_soak import positive_integer, resources
from reload_cases import available_ports
from run import LOOPBACK, install_reference, running_process, running_service, socks_address, socks_request
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket


NODE = "LiveTrial"


class ProbeFailure(RuntimeError):
    pass


def probe_url(value, scheme):
    try:
        url = urlsplit(value)
        valid = url.scheme == scheme and url.hostname and url.username is None and url.port != 0
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a valid {scheme.upper()} URL") from None
    if not valid:
        raise argparse.ArgumentTypeError(f"expected a {scheme.upper()} URL without credentials")
    return value


def client_config(port, node):
    return json.dumps({
        "mixed-port": port,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "silent",
        "proxies": [node | {"name": NODE}],
        "rules": [f"MATCH,{NODE}", "MATCH,REJECT"],
    })


def http_probe(curl, port, mode, url, timeout, authority):
    scheme = "socks5h" if mode == "socks5-tcp" else "http"
    command = [
        curl, "--disable", "--silent", "--noproxy", "",
        "--proxy", f"{scheme}://{LOOPBACK}:{port}",
        "--max-time", str(timeout), "--globoff",
        "--output", "/dev/null", "--write-out", "%{response_code}",
    ]
    if mode == "http-connect":
        command.append("--proxytunnel")
    if authority is not None:
        command.extend(("--cacert", authority))
    result = subprocess.run(
        [*command, "--", url], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=timeout + 2, check=False,
    )
    if result.returncode:
        raise ProbeFailure(f"curl exit {result.returncode}")
    status = int(result.stdout)
    if not 200 <= status < (400 if mode == "http-forward" else 300):
        raise ProbeFailure(f"HTTP status {status}")


def udp_dns_probe(port, server, target_port, name, timeout):
    identifier = secrets.randbelow(65536)
    query = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 0)
    query += wire_name(name) + struct.pack("!HH", 1, 1)
    header = b"\x00\x00\x00" + socks_address(str(server), target_port)
    with (
        udp_socket(timeout=timeout) as client,
        socket.create_connection((LOOPBACK, port), timeout=timeout) as control,
        control.makefile("rb") as stream,
    ):
        reply = socks_request(control, stream, 3, *client.getsockname())
        if not reply.get("header", "").startswith("050000"):
            raise ProbeFailure("SOCKS5 UDP ASSOCIATE rejected")
        client.connect((LOOPBACK, port))
        client.send(header + query)
        datagram = client.recv(65535)
        if not datagram.startswith(header):
            raise ProbeFailure("unexpected SOCKS5 UDP source")
        response = decode_dns_reply(datagram[len(header):], name, "A", identifier)
        flags = int(response["flags"], 16)
        if flags & 0xfa0f != 0x8000 or not any(
            record[1:3] == [1, 1] for record in response["answers"]
        ):
            raise ProbeFailure("DNS returned no successful A answer")


def emit(record):
    print(json.dumps(record), flush=True)


def exercise(args, curl, node, *, upstream_ca=None):
    proxy = available_ports(1, udp=args.dns_server is not None)[0]
    authority = upstream_ca or args.ca_file
    environment = {"SSL_CERT_FILE": str(authority)} if authority else None
    probes = [
        ("http-connect", args.https_url),
        ("socks5-tcp", args.https_url),
    ]
    if args.http_url:
        probes.insert(0, ("http-forward", args.http_url))
    if args.dns_server is not None:
        probes.append(("socks5-udp-dns", None))

    failed = 0
    with running_process(
        args.candidate, client_config(proxy, node), proxy, environment=environment
    ) as (_, process):
        for iteration in range(1, args.rounds + 1):
            for mode, url in probes:
                started = time.monotonic()
                record = {"round": iteration, "probe": mode, "ok": True}
                try:
                    if url is None:
                        udp_dns_probe(
                            proxy, args.dns_server, args.dns_port, args.dns_name, args.timeout
                        )
                    else:
                        http_probe(curl, proxy, mode, url, args.timeout, args.ca_file)
                except ProbeFailure as error:
                    record.update(ok=False, error=str(error))
                except (OSError, subprocess.TimeoutExpired, ValueError, AssertionError,
                        IndexError, struct.error) as error:
                    record.update(ok=False, error=type(error).__name__)
                record["elapsed_ms"] = round(1000 * (time.monotonic() - started))
                failed += int(not record["ok"])
                emit(record)
            emit({"round": iteration, "resources": resources(process.pid)})
            if iteration < args.rounds:
                time.sleep(args.interval)
    emit({"architecture": platform.machine(), "probes": len(probes) * args.rounds,
          "failed": failed})
    return int(failed > 0)


@contextmanager
def fixture_node():
    with tempfile.TemporaryDirectory(prefix="oxidepath-live-fixture-") as temporary:
        directory = Path(temporary)
        reference = install_reference(None, directory)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "anytls-live",
            "subjectAltName=DNS:anytls.test\nextendedKeyUsage=serverAuth\n",
        )
        port = available_ports(1)[0]
        config = upstream_config(port, certificate.read_text(), key.read_text())
        with running_service(reference, config, port):
            yield {
                "type": "anytls", "server": LOOPBACK, "port": port, "password": PASSWORD,
                "sni": "anytls.test", "udp": True,
            }, authority[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--node-file", type=Path, help="JSON object for one proxy")
    source.add_argument("--fixture", action="store_true", help="start the locked reference on loopback")
    parser.add_argument("--https-url", required=True, type=lambda value: probe_url(value, "https"))
    parser.add_argument("--http-url", type=lambda value: probe_url(value, "http"))
    parser.add_argument("--dns-server", type=ipaddress.ip_address)
    parser.add_argument("--dns-port", type=positive_integer, default=53)
    parser.add_argument("--dns-name", default="example.com.")
    parser.add_argument("--ca-file", type=Path)
    parser.add_argument("--rounds", type=positive_integer, default=1)
    parser.add_argument("--interval", type=positive_integer, default=300)
    parser.add_argument("--timeout", type=positive_integer, default=15)
    args = parser.parse_args()
    if sys.platform != "linux" or (curl := shutil.which("curl")) is None:
        parser.error("requires Linux /proc and curl")
    if args.dns_port > 65535:
        parser.error("--dns-port must be at most 65535")
    try:
        args.dns_name = args.dns_name.rstrip(".").encode("idna").decode("ascii").lower() + "."
        packed = wire_name(args.dns_name)
        if len(packed) > 255 or args.dns_name == ".":
            raise ValueError
    except ValueError:
        parser.error("--dns-name must be a DNS name")
    if args.node_file is not None:
        try:
            node = json.loads(args.node_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            parser.error("--node-file must be a readable JSON file")
        if not isinstance(node, dict) or not all(field in node for field in ("type", "server", "port")):
            parser.error("--node-file must contain one proxy object with type, server, and port")
    try:
        args.candidate = args.candidate.resolve(strict=True)
        if args.ca_file is not None:
            args.ca_file = args.ca_file.resolve(strict=True)
        if args.node_file is not None:
            return exercise(args, curl, node)
        with fixture_node() as (node, upstream_ca):
            return exercise(args, curl, node, upstream_ca=upstream_ca)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        emit({"error": "could not start or sample the client"})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
