"""让应用入站与代理出站共享源地址和端口，检查 TCP 回环检测和进程识别。"""

import argparse
import json
from pathlib import Path
import platform
import socket
import struct
import tempfile

from connection_cases import wait_snapshot
from controller_cases import SECRET
from loopback_cases import WAIT, echo_after, http_hop, read_exact, tcp_echo
from reload_cases import available_ports, wait_for_controller
from run import LOOPBACK, install_reference, running_service


def reuse(sock, port):
    # Linux 6.3+，只限定当前套接字的临时端口。旧版 Python 没有导出此常量。
    option = getattr(socket, "IP_LOCAL_PORT_RANGE", 51)
    ports = struct.pack("=HH", port, port)
    try:
        sock.setsockopt(socket.IPPROTO_IP, option, ports)
        actual = sock.getsockopt(socket.IPPROTO_IP, option, 4)
    except OSError as error:
        raise RuntimeError(f"需要 Linux 6.3+ 的 IP_LOCAL_PORT_RANGE，当前为 {platform.release()}") from error
    assert actual == ports, (actual, ports)


def owner(controller, source, mixed, binary):
    def clients(state):
        return [entry["metadata"] for entry in state["connections"] or []
                if int(entry["metadata"]["sourcePort"]) == source
                and int(entry["metadata"]["inboundPort"]) == mixed]

    entries = clients(wait_snapshot(controller, clients))
    assert len(entries) == 1, entries
    metadata = entries[0]
    if not metadata["process"] and not metadata["processPath"]:
        return "unknown"
    for label, path in (("client", Path("/proc/self/exe").readlink()), ("proxy", binary)):
        if metadata["process"] == path.name and metadata["processPath"] == str(path):
            return label
    raise AssertionError((metadata["process"], metadata["processPath"]))


def forwarded(sock, echo, contacts):
    before = len(contacts)
    try:
        echoed = http_hop(sock, echo) == "200" and echo_after(sock)
    except (ConnectionResetError, BrokenPipeError):
        echoed = False
    assert len(contacts) - before == int(echoed), (contacts, before, echoed)
    return echoed


def config(mixed, controller):
    return json.dumps({
        "mixed-port": mixed, "rules": ["MATCH,DIRECT"], "find-process-mode": "always",
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
    })


def mapped_client(binary):
    # 代理看到 IPv4 客户端地址，但内核把发起连接的套接字记在 IPv6 表里。
    mixed, controller = available_ports(2)
    with (
        running_service(binary, config(mixed, controller), mixed),
        tcp_echo() as (echo, contacts),
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client,
    ):
        wait_for_controller(controller)
        client.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        client.settimeout(WAIT)
        client.connect((f"::ffff:{LOOPBACK}", mixed))
        assert forwarded(client, echo, contacts)
        return owner(controller, client.getsockname()[1], mixed, binary)


def observe(binary, same_port, disabled):
    mixed, controller = available_ports(2)
    environment = {"DISABLE_LOOPBACK_DETECTOR": str(disabled).lower()}
    with (
        running_service(binary, config(mixed, controller), mixed, environment=environment) as root,
        socket.create_server(("127.0.0.2", mixed) if same_port else (LOOPBACK, 0)) as origin,
        tcp_echo() as (echo, contacts),
        socket.socket() as first,
    ):
        wait_for_controller(controller)
        # 第一条连接保持活跃，获取代理连向源站的实际本地端点。
        first.settimeout(WAIT)
        first.bind((LOOPBACK, 0))
        first.connect((LOOPBACK, mixed))
        host, port = origin.getsockname()
        assert http_hop(first, port, host) == "200"
        first.sendall(b"1")
        origin.settimeout(WAIT)
        peer, source = origin.accept()
        with peer, socket.socket() as second:
            peer.settimeout(WAIT)
            assert read_exact(peer, 1) == b"1"
            peer.sendall(b"1")
            assert read_exact(first, 1) == b"1"
            # 第二条连接必须与第一条的出站共享来源，但目的地是代理监听端口。
            reuse(second, source[1])
            second.settimeout(WAIT)
            second.connect((LOOPBACK, mixed))
            assert second.getsockname() == source, (second.getsockname(), source)
            shared = forwarded(second, echo, contacts)
            process = owner(controller, source[1], mixed, binary) if shared else None
            first.sendall(b"2")
            assert read_exact(peer, 1) == b"2"
            peer.sendall(b"2")
            assert read_exact(first, 1) == b"2"
        # 真正的自连接仍须拒绝，不能用 CONNECT 请求中的源站地址代替监听地址。
        with socket.create_connection((LOOPBACK, mixed), timeout=WAIT) as nested:
            assert http_hop(nested, mixed) == "200"
            loop = forwarded(nested, echo, contacts)
        if not (shared and loop):
            logs = (root / "proxy.log").read_text(encoding="utf-8")
            assert "reject loopback connection" in logs, logs
        return {"shared": shared, "process": process, "nested": loop}


def exercise(binary, reference):
    results = {}
    failed = []
    for case, same_port in (("distinct-ports", False), ("distinct-ips", True)):
        for disabled in (False, True):
            name = f"{case}-{'disabled' if disabled else 'default'}"
            actual = results[name] = observe(binary, same_port, disabled)
            # 固定版只按来源匹配，进程取决于内核枚举顺序。候选只允许实际客户端。
            shared = disabled or not reference
            owners = {"proxy", "client"} if reference else {"client"}
            if (actual["shared"] != shared or actual["nested"] != disabled
                    or actual["process"] not in (owners if shared else {None})):
                failed.append(name)
    results["ipv4-mapped"] = mapped_client(binary)
    if not reference and results["ipv4-mapped"] != "client":
        failed.append("ipv4-mapped")
    print(json.dumps({"reference": reference, "results": results, "failed": failed}, sort_keys=True))
    return bool(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not (args.candidate or args.reference_archive):
        parser.error("请提供 --candidate 或 --reference-archive")
    failed = False
    if args.reference_archive:
        with tempfile.TemporaryDirectory() as directory:
            reference = install_reference(args.reference_archive, Path(directory))
            failed |= exercise(reference, True)
    if args.candidate:
        failed |= exercise(args.candidate.resolve(strict=True), False)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
