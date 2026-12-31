#!/usr/bin/env python3
"""测量隧道内 TCP 的单流吞吐：Tailscale 与 ZeroTier 出站访问官方对端，两个方向各加固定时延和随机丢包。

每次测量都在新的 `unshare -rnm` 命名空间中启动控制端、官方对端和被测程序，不改动宿主网络。
链路就绪后先下载再上传，各持续固定秒数。需要 `ip`、`tc`、`nft` 和 compat 中锁定的 Tailscale、Headscale、ZeroTier。
"""

import argparse
import hashlib
from ipaddress import ip_address
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import socket
from statistics import median
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "compat"))

PORT = 7777
QUEUE = 20_000
SERVER = f"""
import random, socket, threading
BLOCKS = {{b"d": bytes(1 << 16), b"r": random.Random(1234).randbytes(1 << 16)}}
def serve(client):
    with client:
        mode = client.recv(1)
        if mode in BLOCKS:
            block = BLOCKS[mode]
            try:
                while True:
                    client.sendall(block)
            except OSError:
                pass
        elif mode == b"u":
            total = 0
            while data := client.recv(1 << 16):
                total += len(data)
            client.sendall(str(total).encode() + b"\\n")
listener = socket.create_server(("0.0.0.0", {PORT}))
while True:
    threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()
"""


def transfer(port, host, mode, seconds, body="zero"):
    """上传按对端实际收到的字节数和它确认收齐的时刻计算。"""
    with socket.create_connection(("127.0.0.1", port), timeout=30) as client:
        client.sendall(f"CONNECT {host}:{PORT} HTTP/1.1\r\nHost: bench\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            data = client.recv(1)
            if not data:
                raise EOFError("proxy closed the connection")
            head += data
        if b" 200" not in head.split(b"\r\n")[0]:
            raise ConnectionError(head.decode(errors="replace"))
        if mode == "u":
            block = random.Random(1234).randbytes(1 << 16) if body == "random" else bytes(1 << 16)
        client.sendall(b"r" if mode == "d" and body == "random" else mode.encode())
        start, total = time.monotonic(), 0
        if mode == "d":
            while time.monotonic() - start < seconds:
                data = client.recv(1 << 18)
                if not data:
                    raise EOFError("download ended early")
                total += len(data)
        else:
            while time.monotonic() - start < seconds:
                client.sendall(block)
                total += len(block)
            client.shutdown(socket.SHUT_WR)
            client.settimeout(90)
            # TCP can split the decimal receipt across multiple reads.
            with client.makefile("rb") as reply:
                receipt = reply.readline(64)
            if not receipt.endswith(b"\n"):
                raise EOFError("incomplete upload receipt")
            received = int(receipt)
            if received != total:
                raise ValueError(f"peer received {received} of {total} bytes")
        return round(total * 8 / 1e6 / (time.monotonic() - start), 2)


def command(mode, port, host, seconds, body):
    return [sys.executable, "-B", Path(__file__).resolve(), "--transfer", mode, str(port), host, str(seconds),
            "--body", body]


def usage(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    rss = {line.split(":")[0]: round(int(line.split()[1]) / 1024, 1)
           for line in status.splitlines() if line.startswith(("VmHWM:", "VmRSS:"))}
    return {
        "rss_mib": rss["VmRSS"],
        "peak_rss_mib": rss["VmHWM"],
        "cpu_seconds": (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
    }


def counters(pid, interfaces):
    packets = {}
    for device, prefix in interfaces.items():
        data = subprocess.check_output([*prefix, "tc", "-s", "-j", "qdisc", "show", "dev", device], text=True)
        queue, = (entry for entry in json.loads(data) if entry["kind"] == "netem")
        for key in ("bytes", "packets", "drops"):
            packets[f"{device}_{key}"] = queue[key]
    threads = {}
    for path in Path(f"/proc/{pid}/task").glob("*/stat"):
        try:
            fields = path.read_text().rpartition(")")[2].split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        threads[path.parent.name] = int(fields[11]) + int(fields[12])
    return packets, threads


UDP_FIELDS = ("InDatagrams", "OutDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors")


def udp_counters(namespaces):
    """各网络命名空间内的 UDPv4 计数，区分内核收发缓冲区溢出与 netem 丢包。"""
    stats = {}
    for label, pid in namespaces.items():
        snmp = Path(f"/proc/{pid}/net/snmp").read_text()
        names, values = (row.split()[1:] for row in snmp.splitlines() if row.startswith("Udp:"))
        fields = dict(zip(names, values, strict=True))
        stats.update({f"{label}_{field}": int(fields[field]) for field in UDP_FIELDS})
    return stats


def round_seed(first, number):
    """每轮保留四个种子，两次传输各有两条单向队列。"""
    if type(first) is not int or first <= 0 or first + 4 * number - 1 > 0xffffffff:
        raise ValueError("netem seeds must fit positive 32-bit integers for all rounds")
    return first + 4 * (number - 1)


def seed_plan(seed, devices):
    return {
        direction: {dev: seed + offset + index for index, dev in enumerate(sorted(devices))}
        for direction, offset in (("download", 0), ("upload", 2))
    }


def reset_netem(interfaces, rtt, loss, seeds):
    """在预热之后、取传输前计数器之前重设实验队列，逐个读回内核实际使用的种子。"""
    for dev, prefix in interfaces.items():
        location = ["parent", "1:2", "handle", "20:"] if dev == "lo" else ["root"]
        subprocess.run([*prefix, "tc", "qdisc", "change", "dev", dev, *location, "netem", "limit", str(QUEUE),
                        "delay", f"{rtt / 2}ms", "loss", f"{loss}%", "seed", str(seeds[dev])], check=True)
        state = subprocess.check_output([*prefix, "tc", "-d", "-j", "qdisc", "show", "dev", dev], text=True)
        queue, = (item for item in json.loads(state) if item["kind"] == "netem")
        if queue.get("options", {}).get("seed") != seeds[dev]:
            raise RuntimeError(f"netem seed was not applied to {dev}")


def measure(run, pid, options, interfaces, *, path=None, peer_pid=None, link=None):
    namespaces = {"edge": pid, "peer": peer_pid} if peer_pid is not None else {"both": pid}
    initial_path = path() if path else None
    # On Linux an observed VmHWM can be lower on a later read. Do not
    # discard any transfer sample or include the post-transfer idle period.
    peak = 0

    def sample():
        nonlocal peak
        current = usage(pid)
        peak = max(peak, current["peak_rss_mib"], current["rss_mib"])
        return current

    before = sample()
    result = {"idle_rss_mib": before["rss_mib"]}
    if options.netem_seed is not None:
        result["netem_seeds"] = seed_plan(options.netem_seed, interfaces)
    for mode, label in (("d", "download"), ("u", "upload")):
        if options.netem_seed is not None:
            reset_netem(interfaces, *link, result["netem_seeds"][label])
        if options.diagnostics:
            udp = udp_counters(namespaces)
            wire, threads = counters(pid, interfaces)
            cpu = sample()["cpu_seconds"]
            start = time.monotonic()
        result[label + "_mbps"] = run(mode, options.seconds)
        if options.diagnostics:
            elapsed = time.monotonic() - start
        finished = sample()
        if options.diagnostics:
            used = finished["cpu_seconds"] - cpu
            current, tasks = counters(pid, interfaces)
            # The process total also includes threads that exited during this transfer.
            ticks = os.sysconf("SC_CLK_TCK")
            costs = sorted((value - threads.get(tid, 0) for tid, value in tasks.items()), reverse=True)
            result[label + "_diagnostics"] = {
                "seconds": round(elapsed, 3), "cpu_seconds": round(used, 3),
                "rss_mib": finished["rss_mib"], "peak_rss_mib": finished["peak_rss_mib"],
                "top_thread_seconds": [round(value / ticks, 3) for value in costs[:6]],
                "udp": {key: value - udp[key] for key, value in udp_counters(namespaces).items()},
                "netem": {key: value - wire[key] for key, value in current.items()},
            }
        # Read the local status outside each timed direction. An idle path may
        # disappear before the post-transfer RSS sample.
        if path and mode == "d":
            result["path_before"] = initial_path
            result["path_after_download"] = path()
    after = sample()
    if path:
        result["path"] = path()
    if options.settle_seconds:
        time.sleep(options.settle_seconds)
        result["settled_rss_mib"] = usage(pid)["rss_mib"]
    return result | {
        "idle_peak_rss_mib": before["peak_rss_mib"],
        "final_hwm_mib": after["peak_rss_mib"],
        "peak_rss_mib": peak,
        "cpu_seconds": round(after["cpu_seconds"] - before["cpu_seconds"], 2),
    }


def segment_before_netem(inside):
    """只改测试网络的 veth，避免 netem 将一批 UDP 分段当成一次丢包机会。"""
    for namespace in ("edge", "peer"):
        subprocess.run(inside(namespace, "ethtool", "-K", "up0", "tx-udp-segmentation", "off"),
                       stdout=subprocess.DEVNULL, check=True)
        output = subprocess.check_output(inside(namespace, "ethtool", "-k", "up0"), text=True)
        if not re.search(r"^\s*tx-udp-segmentation: off\b", output, re.MULTILINE):
            raise RuntimeError(f"UDP segmentation is still enabled in {namespace}")
    for device in ("up0", "down0"):
        subprocess.run(inside("nat", "ethtool", "-K", device, "gro", "off"),
                       stdout=subprocess.DEVNULL, check=True)
        output = subprocess.check_output(inside("nat", "ethtool", "-k", device), text=True)
        if not re.search(r"^\s*generic-receive-offload: off\b", output, re.MULTILINE):
            raise RuntimeError(f"receive offload is still enabled on {device}")


def tailscale(binary, rtt, loss, options):
    import tailscale_cases as base
    import tailscale_direct_cases as direct
    from reload_cases import available_ports
    from tls_fixtures import certificate_authority

    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
    direct.links("open")
    if options.segment_before_netem:
        segment_before_netem(direct.inside)
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        env = os.environ | {"SSL_CERT_FILE": str(authority[0]), "HOME": temporary}
        with base.coordination(directory, authority, host=direct.HUB) as (control, url, cli, daemon):
            state = directory / "peer-state"
            state.mkdir()
            sock = state / "s"
            with (
                direct.process(direct.inside("peer", sys.executable, "-c", SERVER), directory / "server.log") as server,
                direct.process(
                    direct.inside("peer", daemon, "--tun=userspace-networking", f"--statedir={state}",
                                  f"--socket={sock}", "--port=0"),
                    directory / "peer.log", env=env),
            ):
                peer = direct.Peer(cli, sock)
                base.wait_for(sock.exists, 30, "peer socket")
                subprocess.run([*peer.cli, "up", f"--login-server={url}", f"--authkey={control.key()}",
                                "--hostname=peer", "--timeout=60s"], check=True, capture_output=True, env=env)
                address = subprocess.check_output([*peer.cli, "ip", "-4"], text=True).strip()
                mixed, api, dns = available_ports(3)
                config = base.proxy_config(mixed, api, dns, authority,
                                           **{"auth-key": control.key(), "control-url": url})
                home = directory / "home"
                home.mkdir()
                (home / "config.yaml").write_text(json.dumps(config))
                for device in ("up0", "down0"):
                    subprocess.run(direct.inside("nat", "tc", "qdisc", "add", "dev", device, "root", "netem",
                                                 "limit", QUEUE, "delay", f"{rtt / 2}ms", "loss", f"{loss}%"), check=True)
                with direct.process(direct.inside("edge", binary, "-d", home), directory / "proxy.log", env=env) as proxy:
                    def run(mode, duration):
                        client = command(mode, mixed, address, duration, options.body)
                        completed = subprocess.run(direct.inside("edge", *client),
                                                   capture_output=True, text=True, timeout=duration + 120)
                        if completed.returncode:
                            raise RuntimeError(completed.stderr[-400:])
                        return json.loads(completed.stdout)

                    ready(lambda: run("d", 0.5), lambda: peer.path() != "relay")
                    children = subprocess.run(["pgrep", "-P", str(proxy.pid)], capture_output=True, text=True).stdout.split()
                    interfaces = {dev: direct.inside("nat") for dev in ("up0", "down0")}
                    pid = int(children[0]) if children else proxy.pid
                    return measure(run, pid, options, interfaces, path=peer.path, peer_pid=server.pid, link=(rtt, loss))


def zerotier(binary, rtt, loss, options):
    import zerotier_transport_cases as cases

    with cases.setting(binary) as (program, _, _, _, echo):
        server = subprocess.Popen([sys.executable, "-c", SERVER])
        try:
            with program() as mixed:
                assert cases.reach(mixed, echo, 60), "peer is unreachable"
                # 只让两个节点之间的 UDP 经过时延队列，本机的代理连接不受影响。
                for line in (
                    "qdisc add dev lo root handle 1: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
                    f"qdisc add dev lo parent 1:2 handle 20: netem limit {QUEUE} delay {rtt / 2}ms loss {loss}%",
                    "filter add dev lo protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff flowid 1:2",
                ):
                    subprocess.run(["tc", *line.split()], check=True)

                def run(mode, duration):
                    return transfer(mixed, cases.base.PEER_IP, mode, duration, options.body)

                ready(lambda: run("d", 0.5), lambda: True)
                return measure(run, program.process.pid, options, {"lo": []}, link=(rtt, loss))
        finally:
            server.kill()
            server.wait()


def ready(probe, settled):
    """等到能传数据。直连在 15 秒内没有建立时，按实际走的中继测量。"""
    deadline, connected = time.monotonic() + 60, None
    while True:
        try:
            probe()
            connected = connected or time.monotonic()
            if settled() or time.monotonic() > connected + 15:
                return
        except (OSError, EOFError, RuntimeError, subprocess.TimeoutExpired):
            pass
        assert time.monotonic() < deadline, "tunnel did not become ready"
        time.sleep(0.3)


NETWORKS = {"tailscale": tailscale, "zerotier": zerotier}


def parse_links(specs):
    pairs = []
    for spec in specs:
        try:
            rtt, loss = map(float, spec.split(":"))
        except ValueError as error:
            raise ValueError(f"expected RTT_MS:LOSS_PERCENT, got {spec!r}") from error
        if not math.isfinite(rtt) or rtt < 0 or not 0 <= loss <= 100:
            raise ValueError(f"invalid delay or loss: {spec!r}")
        if (rtt, loss) in pairs:
            raise ValueError(f"duplicate link: {spec!r}")
        pairs.append((rtt, loss))
    return pairs


def check_complete(header, rows, *, networks=None, links=None, direct=False):
    """Check every scheduled cell, including a whole missing link or program."""
    networks = networks or header.get("networks")
    links = links or header.get("links")
    if not networks or not links:
        raise ValueError("older files require explicit --networks and --links")
    if not header["programs"] or len(networks) != len(set(networks)):
        raise ValueError("empty programs or duplicate networks")
    if any(network not in NETWORKS for network in networks):
        raise ValueError(f"unknown network in {networks!r}")
    rounds = header["rounds"]
    if type(rounds) is not int or rounds <= 0:
        raise ValueError(f"invalid round count: {rounds!r}")
    pairs = parse_links(links)
    expected = len(networks) * len(pairs) * len(header["programs"]) * rounds
    if len(rows) != expected:
        raise ValueError(f"expected {expected} measurements, found {len(rows)}")
    pending = {
        (network, rtt, loss, name, number)
        for network in networks for rtt, loss in pairs
        for name in header["programs"] for number in range(1, rounds + 1)
    }
    for row in rows:
        key = tuple(row[k] for k in ("network", "rtt_ms", "loss_percent", "name", "round"))
        if key not in pending or type(row["round"]) is not int:
            raise ValueError(f"duplicate or unexpected measurement: {key}")
        pending.remove(key)
        if "error" in row:
            raise ValueError(f"{key} failed: {row['error']}")
        if header.get("netem_seed") is not None:
            devices = ("up0", "down0") if row["network"] == "tailscale" else ("lo",)
            expected_seeds = seed_plan(round_seed(header["netem_seed"], row["round"]), devices)
            if row.get("netem_seeds") != expected_seeds:
                raise ValueError(f"{key} missing or inconsistent netem seeds")
        elif "netem_seeds" in row:
            raise ValueError(f"{key} unexpected netem seeds")
        if direct and row["network"] == "tailscale":
            points = ("path_before", "path_after_download", "path") if "networks" in header else ("path",)
            for point in points:
                value = row.get(point)
                try:
                    ip_address(value.strip("[]") if isinstance(value, str) else "")
                except ValueError as error:
                    raise ValueError(f"{key} missing a direct Tailscale path at {point}") from error
        fields = ["download_mbps", "upload_mbps", "idle_rss_mib", "peak_rss_mib"]
        if header.get("settle_seconds"):
            fields.append("settled_rss_mib")
        fields.extend(key for key in ("idle_peak_rss_mib", "final_hwm_mib") if key in row)
        for field in fields:
            value = row.get(field)
            if type(value) not in (float, int) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{key} invalid {field}: {value!r}")
        if any(row.get(field, 0) > row["peak_rss_mib"]
               for field in ("idle_rss_mib", "idle_peak_rss_mib", "final_hwm_mib")):
            raise ValueError(f"{key} peak RSS below an observed sample")
        if header.get("diagnostics"):
            for direction in ("download", "upload"):
                sample = row.get(direction + "_diagnostics") or {}
                elapsed, used = sample.get("seconds"), sample.get("cpu_seconds")
                netem = sample.get("netem") or {}
                devices = ("up0", "down0") if row["network"] == "tailscale" else ("lo",)
                counters = [netem.get(f"{dev}_{metric}") for dev in devices for metric in ("bytes", "packets", "drops")]
                if header.get("udp_namespace_stats"):
                    udp = sample.get("udp") or {}
                    namespaces = ("edge", "peer") if row["network"] == "tailscale" else ("both",)
                    counters.extend(udp.get(f"{ns}_{field}") for ns in namespaces for field in UDP_FIELDS)
                if header.get("direction_rss"):
                    rss, peak = sample.get("rss_mib"), sample.get("peak_rss_mib")
                    if (any(type(v) not in (float, int) or not math.isfinite(v) or v <= 0 for v in (rss, peak))
                            or rss > peak or peak > row["peak_rss_mib"]):
                        raise ValueError(f"{key} invalid {direction} RSS")
                if (type(elapsed) not in (float, int) or not math.isfinite(elapsed) or elapsed <= 0
                        or type(used) not in (float, int) or not math.isfinite(used) or used < 0
                        or any(type(count) is not int or count < 0 for count in counters)):
                    raise ValueError(f"{key} invalid {direction} diagnostics")


def summarize(path, *, require=False, direct=False, networks=None, links=None):
    groups = {}
    header, *rows = (json.loads(line) for line in path.read_text().splitlines())
    if require or direct:
        check_complete(header, rows, networks=networks, links=links, direct=direct)
    for row in rows:
        groups.setdefault((row["network"], row["rtt_ms"], row["loss_percent"]), {}).setdefault(row["name"], []).append(row)
    names = list(header["programs"])
    print("| 隧道 | 往返时延 | 每向丢包 | " + " | ".join(names) + " |")
    print("| --- | ---: | ---: |" + " ---: |" * len(names))
    for (network, rtt, loss), programs in groups.items():
        cells = []
        for name in names:
            rows = [row for row in programs.get(name, []) if "error" not in row]
            failed = len(programs.get(name, [])) - len(rows)
            value = " / ".join(f"{median(row[key] for row in rows):.1f}"
                               for key in ("download_mbps", "upload_mbps", "peak_rss_mib")) if rows else "—"
            cells.append(value + (f"（失败 {failed}）" if failed else ""))
        print(f"| {network} | {rtt:g} ms | {loss:g}% | " + " | ".join(cells) + " |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("programs", nargs="*", metavar="NAME=PATH")
    parser.add_argument("--networks", nargs="+", choices=NETWORKS)
    parser.add_argument("--links", nargs="+", metavar="RTT_MS:LOSS_PERCENT")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--seconds", type=float, default=8)
    parser.add_argument("--body", choices=("zero", "random"), default="zero", help="固定全零块或可复现的伪随机块")
    parser.add_argument("--diagnostics", action="store_true", help="分方向记录 CPU、RSS、活跃线程、UDP 和 netem 队列计数")
    parser.add_argument("--netem-seed", type=int, help="固定每轮两次传输的起始丢包种子，要求内核和 tc 支持 seed")
    parser.add_argument("--segment-before-netem", action="store_true",
                        help="仅 Tailscale，在模拟链路前分开 UDP 分段，需要 ethtool")
    parser.add_argument("--settle-seconds", type=float, default=0, help="传输结束后等待指定秒数再读 RSS")
    parser.add_argument("--summarize", type=Path, metavar="FILE", help="print medians: download / upload Mbit/s / peak RSS MiB")
    parser.add_argument("--require-complete", action="store_true", help="汇总时检查每种程序、网络、链路和轮次")
    parser.add_argument("--require-direct", action="store_true", help="要求完整汇总且 Tailscale 路径为直连")
    parser.add_argument("--inside", nargs=3, help=argparse.SUPPRESS)
    parser.add_argument("--transfer", nargs=4, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if (not math.isfinite(args.seconds) or args.seconds <= 0 or args.rounds <= 0
            or not math.isfinite(args.settle_seconds) or args.settle_seconds < 0):
        parser.error("seconds and rounds must be positive and settle-seconds must be nonnegative")
    if args.transfer:
        mode, port, host, seconds = args.transfer
        print(transfer(int(port), host, mode, float(seconds), args.body))
        return
    if args.inside:
        network, binary, link = args.inside
        rtt, loss = map(float, link.split(":"))
        print(json.dumps(NETWORKS[network](Path(binary), rtt, loss, args)))
        return
    if args.summarize:
        if args.segment_before_netem or args.netem_seed is not None:
            parser.error("--segment-before-netem and --netem-seed are measurement options")
        try:
            summarize(args.summarize, require=args.require_complete, direct=args.require_direct,
                      networks=args.networks, links=args.links)
        except (ValueError, KeyError) as error:
            parser.error(str(error))
        return
    if args.require_complete or args.require_direct:
        parser.error("coverage checks require --summarize")
    args.networks = args.networks or list(NETWORKS)
    args.links = args.links or ["0:0", "50:0", "170:0", "170:0.5"]
    if args.segment_before_netem and args.networks != ["tailscale"]:
        parser.error("--segment-before-netem requires --networks tailscale")
    if len(args.networks) != len(set(args.networks)):
        parser.error("each network must appear only once")
    try:
        parse_links(args.links)
        if args.netem_seed is not None:
            round_seed(args.netem_seed, args.rounds)
    except ValueError as error:
        parser.error(str(error))
    if not args.programs:
        parser.error("at least one NAME=PATH is required")
    programs = {}
    for item in args.programs:
        name, _, path = item.partition("=")
        if not name or not path or name in programs:
            parser.error(f"invalid or duplicate program: {item!r}")
        programs[name] = Path(path).resolve(strict=True)
    print(json.dumps({
        "machine": platform.machine(), "rounds": args.rounds, "seconds": args.seconds,
        "networks": args.networks, "links": args.links,
        "udp_namespace_stats": args.diagnostics, "direction_rss": args.diagnostics,
        "segment_before_netem": args.segment_before_netem,
        "netem_seed": args.netem_seed,
        "body": args.body, "diagnostics": args.diagnostics, "settle_seconds": args.settle_seconds,
        "programs": {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in programs.items()},
    }), flush=True)
    names = list(programs)
    options = ["--seconds", str(args.seconds), "--body", args.body, "--settle-seconds", str(args.settle_seconds)]
    if args.diagnostics:
        options.append("--diagnostics")
    if args.segment_before_netem:
        options.append("--segment-before-netem")
    for index in range(args.rounds):
        order = names[index % len(names):] + names[:index % len(names)]
        seed_args = [] if args.netem_seed is None else ["--netem-seed", str(round_seed(args.netem_seed, index + 1))]
        for network in args.networks:
            for link in args.links:
                rtt, loss = map(float, link.split(":"))
                for name in order:
                    row = {"round": index + 1, "network": network, "rtt_ms": rtt, "loss_percent": loss, "name": name}
                    completed = subprocess.run(
                        ["unshare", "-rnm", sys.executable, "-B", Path(__file__).resolve(), "--inside",
                         network, programs[name], link, *options, *seed_args], capture_output=True, text=True,
                        timeout=600 + args.settle_seconds)
                    lines = completed.stdout.strip().splitlines()
                    if completed.returncode or not lines:
                        # 被测程序的日志可能排在异常之后。
                        errors = [line for line in completed.stderr.splitlines() if re.match(r"[\w.]*(Error|Expired|timeout)\b", line)]
                        row["error"] = (errors or ["no output"])[-1][-300:]
                    else:
                        row |= json.loads(lines[-1])
                    print(json.dumps(row), flush=True)


if __name__ == "__main__":
    main()
