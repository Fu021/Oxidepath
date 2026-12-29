"""在私有 Linux 网络中验证 IPv6 链路本地 DNS 的网卡、端口和 UDP 截断重试。"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
from threading import Thread

from controller_cases import LOOPBACK, SECRET
from dns_cases import TcpUpstream, UdpUpstream, dns_query, upstream_response
from reload_cases import available_ports, wait_for_controller
from tun_resolved_smoke import command, namespaces


IP = "fe80::53"


class Udp(socketserver.UDPServer):
    address_family = socket.AF_INET6


class Tcp(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    daemon_threads = True


def inspect(binary, endpoint, queries, policy):
    from run import running_service

    controller, port = available_ports(2, udp=True)
    config = {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "ipv6": True,
        "proxies": [{"name": "Node", "type": "direct"}],
        "proxy-groups": [{"name": "Via", "type": "select", "proxies": ["Node"]},
                         {"name": "Deny", "type": "select", "proxies": ["REJECT"]}],
        "rules": [f"MATCH,{policy}"],
        "dns": {"enable": True, "ipv6": True, "listen": f"{LOOPBACK}:{port}", "nameserver": [endpoint],
                "enhanced-mode": "redir-host", "use-system-hosts": False},
    }
    queries.clear()
    try:
        with running_service(binary, json.dumps(config), controller):
            wait_for_controller(controller)
            replies = []
            for name in ("forward.test.", "truncated.test."):
                response = dns_query(port, name, "A")
                replies.append([r[-1] for r in response["answers"]] or response["flags"])
    except RuntimeError as error:
        if "DNS NameServer[0] format error" in str(error):
            return "config-error"
        raise
    if replies == ["8102", "8102"] and not queries:
        return "servfail"
    if replies == [["203.0.113.7"], ["203.0.113.10"]]:
        sent = {(protocol, name) for protocol, name, _ in queries}
        if sent == {("udp", "forward.test."), ("udp", "truncated.test."), ("tcp", "truncated.test.")}:
            return "udp"
        if sent == {("tcp", "forward.test."), ("tcp", "truncated.test.")}:
            return "tcp"
    return {"answers": replies, "upstream": sorted(queries)}


def inside(settings):
    if (os.getpid() != 1 or os.getuid() != 0 or socket.if_nameindex() != [(1, "lo")]
            or any(a == b for a, b in zip(namespaces(), settings["parent"], strict=True))
            or command("findmnt", "-n", "-o", "PROPAGATION", "/") != "private"):
        raise RuntimeError("缺少独立用户、进程、网络或私有挂载命名空间")
    source = Path(settings["resolv"])
    source.write_text(f"nameserver {IP}%wan0\n")
    command("mount", "--bind", source, "/etc/resolv.conf")
    if not source.samefile("/etc/resolv.conf"):
        raise RuntimeError("未隔离 /etc/resolv.conf")
    command("ip", "link", "set", "lo", "up")
    command("ip", "link", "add", "wan0", "type", "dummy")
    command("ip", "link", "set", "wan0", "up")
    command("ip", "address", "add", f"{IP}/64", "dev", "wan0", "nodad")
    index = socket.if_nametoindex("wan0")
    cases = [
        ("system", "system", "udp"),
        ("no-scheme", f"[{IP}%25wan0]:53", "udp"),
        ("named", f"udp://[{IP}%25wan0]", "udp"),
        ("numeric", f"udp://[{IP}%25{index}]:53", "udp"),
        ("escaped-name", f"udp://[{IP}%25w%61n0]:0053", "udp"),
        ("tcp", f"tcp://[{IP}%25wan0]:53", "tcp"),
        ("tcp-numeric", f"tcp://[{IP}%25{index}]", "tcp"),
        ("tcp-direct", f"tcp://[{IP}%25wan0]#DIRECT", "tcp"),
        ("tcp-node", f"tcp://[{IP}%25wan0]#Node", "tcp"),
        ("direct-group", f"udp://[{IP}%25wan0]#Via", "udp"),
        ("reject-group", f"udp://[{IP}%25wan0]#Deny", "servfail"),
        ("rules", f"udp://[{IP}%25wan0]#RULES", "udp"),
        ("tcp-rules", f"tcp://[{IP}%25wan0]#RULES", "tcp"),
        ("reject", f"udp://[{IP}%25wan0]#REJECT", "servfail"),
        ("tcp-reject", f"tcp://[{IP}%25wan0]#REJECT", "servfail"),
        ("reject-rule", f"tcp://[{IP}%25wan0]#RULES", "servfail"),
        ("no-zone", f"udp://[{IP}]:53", "servfail"),
        ("no-device", f"udp://[{IP}%25missing]:53", "servfail"),
        ("zero", f"udp://[{IP}%250]:53", "servfail"),
        ("overflow", f"udp://[{IP}%254294967296]:53", "servfail"),
        ("raw-name", f"udp://[{IP}%wan0]:53", "config-error"),
        ("raw-number", f"udp://[{IP}%{index}]:53", "config-error"),
        ("empty", f"udp://[{IP}%25]:53", "config-error"),
        ("nul", f"udp://[{IP}%25wan0%00]:53", "config-error"),
        ("empty-port", f"udp://[{IP}%25wan0]:", "servfail"),
        ("port-overflow", f"udp://[{IP}%25wan0]:65536", "servfail"),
        ("invalid-port", f"udp://[{IP}%25wan0]:+53", "config-error"),
        # 固定版会把找不到的 2x 当成 2，候选不能把查询发给另一张网卡。
        ("number-prefix", f"udp://[{IP}%25{index}x]:53", "udp" if settings["reference"] else "servfail"),
        ("raw-resolv", "system", "servfail"),
        ("missing-resolv", "system", "servfail"),
    ]
    address = (IP, 53, 0, index)
    with Udp(address, UdpUpstream) as udp, Tcp(address, TcpUpstream) as tcp:
        udp.respond = tcp.respond = upstream_response
        queries = udp.queries = tcp.queries = Counter()
        threads = [Thread(target=s.serve_forever, args=(0.02,), daemon=True) for s in (udp, tcp)]
        for thread in threads:
            thread.start()
        try:
            results = {}
            for label, endpoint, _ in cases:
                if label == "raw-resolv":
                    source.write_text(f"nameserver {IP}%25wan0\n")
                elif label == "missing-resolv":
                    source.write_text(f"nameserver {IP}\n")
                policy = "REJECT" if label == "reject-rule" else "DIRECT"
                results[label] = inspect(Path(settings["binary"]), endpoint, queries, policy)
        finally:
            for server in (udp, tcp):
                server.shutdown()
            for thread in threads:
                thread.join()
    failed = [label for label, _, expected in cases if results[label] != expected]
    print(json.dumps({"reference": settings["reference"], "results": results, "failed": failed}), flush=True)
    return int(bool(failed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not (args.candidate or args.reference_archive):
        parser.error("请提供 --candidate 或 --reference-archive")
    temporary = Path(__file__).resolve().parents[1] / "tmp"
    temporary.mkdir(exist_ok=True)
    failed = False
    with tempfile.TemporaryDirectory(dir=temporary) as directory:
        binaries = []
        if args.reference_archive:
            from run import install_reference
            binaries.append((True, install_reference(args.reference_archive, Path(directory))))
        if args.candidate:
            binaries.append((False, args.candidate.resolve(strict=True)))
        for reference, binary in binaries:
            settings = {"binary": str(binary), "reference": reference, "parent": namespaces(),
                        "resolv": str(Path(directory) / "resolv.conf")}
            proc = subprocess.run(
                ["unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork",
                 "--kill-child", "--mount-proc", "--propagation", "private", sys.executable, "-B",
                 __file__, "--inside", json.dumps(settings)],
                timeout=90, env={**os.environ, "TMPDIR": directory},
            )
            failed |= proc.returncode != 0
    return int(failed)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--inside":
        raise SystemExit(inside(json.loads(sys.argv[2])))
    raise SystemExit(main())
