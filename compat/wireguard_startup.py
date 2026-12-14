"""对照普通 WireGuard 冷启动与 TCP 预热后的 UDP 回显，不把时序比例用作固定断言。"""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from run import install_reference, running_service, socks_address
import wireguard_cases as wg
from wireguard_worker_cases import worker_groups


MODES = ("immediate", "wait", "tcp")
EVENTS = {
    "Routine: TUN reader - started": "reader",
    "Interface up requested": "up",
    "UDP bind has been updated": "bind",
    " - Starting": "start",
    "Interface state was Down, requested Up, now Up": "ready",
    "Sending handshake initiation": "init",
    "[UDP]": "udp",
    "[TCP]": "tcp",
}


def attempt(binary, fixture, mode, delay, *, debug=False, udp_ready=False, workers=None):
    trace = []
    with wg.wireguard_echo(fixture, udp_trace=trace) as (peer, echo), wg.capture_datagrams(peer) as (port, wire):
        proxy, = wg.available_ports(1, udp=True)
        node = {
            "name": "Relay", "type": "wireguard", "server": wg.LOOPBACK, "port": port,
            "private-key": wg.b64(wg.PRIVATE), "public-key": wg.b64(wg.PUBLIC),
            "ip": "10.88.0.2", "ipv6": "fd88::2", "udp": True,
        }
        if workers is not None:
            node["workers"] = workers
        config = {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,Relay"]}
        if debug:
            config["log-level"] = "debug"
        if udp_ready:
            config["rules"].insert(0, f"IP-CIDR,{wg.LOOPBACK}/32,DIRECT,no-resolve")
        with running_service(binary, json.dumps(config), proxy) as root, wg.udp_socket(timeout=1.5) as client:
            if udp_ready:
                # 用独立源端口检查混合监听器，不触发隧道的首次拨号。
                with wg.udp_socket() as check, wg.udp_socket() as origin:
                    wg.wait_for_udp(check, proxy, origin, socks_address(*origin.getsockname()))
                assert not wire, "UDP readiness traffic reached the WireGuard peer"
            begin = time.monotonic()
            if mode == "tcp":
                wg.wait_for_wireguard(proxy, echo)
            if mode != "immediate":
                time.sleep(max(0, delay - (time.monotonic() - begin)))
            elapsed = time.monotonic() - begin
            observations = []
            for index, host in enumerate((wg.IPV4, wg.IPV4, wg.IPV6)):
                # 同一个套接字逐次发送不同长度的载荷，以区分迟到的报文和后续回显。
                payload = b"probe-" + bytes([index]) + b"." * index
                first = len(wire)
                start = time.monotonic()
                status = wg.probe_udp(client, proxy, socks_address(host, echo), payload)
                observations.append({
                    "host": host, "size": len(payload), "status": status,
                    "elapsed_ms": round((time.monotonic() - start) * 1000, 2),
                    "datagrams": [[direction, len(frame)] for direction, frame in wire[first:]],
                })
                if debug:
                    # 在下一次发送前截取已写入的事件，保留顺序，省略节点信息。
                    lines = (root / "proxy.log").read_text(encoding="utf-8").splitlines()
                    observations[-1]["events"] = [
                        tag for line in lines if "using DIRECT" not in line
                        for marker, tag in EVENTS.items() if marker in line
                    ]
    row = {"mode": mode, "delay_ms": round(elapsed * 1000, 2), "probes": observations, "peer": trace}
    if debug:
        row["worker_groups"] = worker_groups("\n".join(lines), workers)
    return row


def observe(label, binary, args):
    groups = ("default", 0, 1, 4, 8) if args.worker_sweep else MODES
    counts = {group: [Counter() for _ in range(3)] for group in groups}
    for index in range(args.samples):
        offset = index % len(groups)
        for group in groups[offset:] + groups[:offset]:
            if args.worker_sweep:
                row = attempt(binary, args.wireguard_fixture, "immediate", 0, debug=True, udp_ready=True,
                              workers=None if group == "default" else group)
                row["workers"] = group
            else:
                row = attempt(binary, args.wireguard_fixture, group, args.delay,
                              debug=args.debug, udp_ready=args.udp_ready)
            for counter, result in zip(counts[group], row["probes"]):
                counter[result["status"]] += 1
            print(json.dumps({"run": label, "sample": index + 1, **row}), flush=True)
    print(json.dumps({"run": label, "summary": counts}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--candidate", type=Path)
    default = Path(__file__).resolve().parent.parent / "target/debug/wireguard_fixture"
    parser.add_argument("--wireguard-fixture", type=Path, default=default)
    parser.add_argument("--samples", type=int, default=6, help="每轮每组的独立启动次数")
    parser.add_argument("--delay", type=float, default=1.2, help="等待组和预热组首次发包前的最短秒数")
    parser.add_argument("--debug", action="store_true", help="开启调试日志，记录每次探测结束时已出现的固定版事件")
    parser.add_argument("--udp-ready", action="store_true", help="先用独立套接字直连回环，确认混合端口可转发 UDP")
    parser.add_argument("--worker-sweep", action="store_true",
                        help="开启调试日志并确认 UDP 就绪，按 workers 分组测试立即发包，不运行等待和预热组")
    args = parser.parse_args()
    if args.samples < 1 or not 0 <= args.delay < float("inf"):
        parser.error("采样次数必须为正数，等待时长必须是有限的非负数")
    if not args.wireguard_fixture.is_file():
        parser.error("请先构建 wireguard_fixture 或指定 --wireguard-fixture")
    args.wireguard_fixture = args.wireguard_fixture.resolve()
    with TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory), loopback_fixture=True)
        for label, binary in (("reference", reference), ("candidate", args.candidate)):
            if binary is not None:
                for number in (1, 2):
                    observe(f"{label}-{number}", binary.resolve(), args)


if __name__ == "__main__":
    main()
