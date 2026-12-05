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
DEVICE = "oxide-tun0"
UP = b"tun\x00up"
DOWN = b"\xfftun down"


def exercise_tun(binary, stack="gvisor"):
    result = subprocess.run(
        ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()),
         "--inside", str(Path(binary).resolve()), "--stack", stack],
        capture_output=True, text=True, timeout=180, cwd=Path(__file__).resolve().parent,
    )
    if result.returncode:
        raise RuntimeError(f"TUN cases failed:\n{result.stdout}\n{result.stderr}")
    return json.loads(result.stdout.strip().splitlines()[-1])


def command(*arguments):
    subprocess.run(arguments, check=True, capture_output=True, text=True)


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
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if subprocess.run(["ip", "link", "show", "dev", DEVICE], capture_output=True).returncode == 0:
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("TUN device was not created")
            command("ip", "rule", "add", "from", f"{CLIENT}/32", "lookup", "101")
            command("ip", "route", "add", "198.18.0.0/16", "dev", DEVICE, "table", "101")
            query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
            query += b"\x0atun-origin\x04test\0" + struct.pack("!HH", 1, 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as resolver:
                resolver.settimeout(5)
                resolver.sendto(query, (LOOPBACK, dns))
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
    if args.observe:
        print(json.dumps(observations, ensure_ascii=False, indent=2))
    total = sum(map(len, observations.values()))
    if args.candidate:
        print(f"Candidate matches reference on {total} TUN scenarios.")
    else:
        print(f"Reference repeated consistently on {total} TUN scenarios.")


if __name__ == "__main__":
    main()
