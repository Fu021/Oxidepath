"""Linux 上的 Shadowsocks UDP 路径 MTU 发现与超长数据报。

客户端经 MTU 9000 的链路发给路由器，再经 MTU 1500 的链路到固定版服务端。
源站先扣住三份回包，等到大包触发路径更新再回复。直连与 SOCKS5 前级分别验证。
另测封装后超过 UDP 长度
上限的包。两种错误都不能连带丢弃之前的小包，也不能改变后续请求的源端口。
所有虚拟网卡和路由都在临时网络命名空间里。
"""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from controller_cases import LOOPBACK, SECRET
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import PASSWORD
from shadowsocks_inbound_cases import KEY_128
from udp_cases import round_trip, udp_socket, wait_for_udp

HERE = str(Path(__file__).resolve())
OPTIONS = {
    "ss": {"cipher": "aes-128-gcm", "password": PASSWORD},
    "ss2022": {"cipher": "2022-blake3-aes-128-gcm", "password": KEY_128},
}
SIZES = (512, 1200, 1360)


@contextmanager
def namespace():
    with subprocess.Popen(
        ["unshare", "-n", "sh", "-c", "printf 'ready\\n'; exec cat >/dev/null"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            if process.stdout.readline().strip() != "ready":
                raise RuntimeError("cannot create UDP fixture namespace")
            yield str(process.pid)
        finally:
            process.stdin.close()
            process.wait(timeout=5)


def inside(pid):
    return ["nsenter", "-t", pid, "-n"] if pid else []


def network(router, client):
    def ip(pid, *args):
        subprocess.run([*inside(pid), "ip", *args], check=True)

    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("an empty network namespace is required")
    for name, endpoint, mtu, subnet in (
        ("small", None, "1500", "198.51.100"),
        ("jumbo", client, "9000", "192.0.2"),
    ):
        peer = name + "r"
        ip(None, "link", "add", name, "type", "veth", "peer", "name", peer)
        ip(None, "link", "set", peer, "netns", router)
        if endpoint:
            ip(None, "link", "set", name, "netns", endpoint)
        for dev, ns, suffix in ((name, endpoint, 2), (peer, router, 1)):
            ip(ns, "link", "set", "dev", dev, "mtu", mtu, "up")
            ip(ns, "addr", "add", f"{subnet}.{suffix}/24", "dev", dev)
        ip(endpoint, "link", "set", "lo", "up")
        ip(endpoint, "route", "add", "default", "via", f"{subnet}.1")
    subprocess.run([*inside(router), "sysctl", "-qw", "net.ipv4.ip_forward=1"], check=True)


def exchange(proxy, origin, target, fault):
    from run import socks_address

    address = socks_address(*origin.getsockname())
    header = b"\0\0\0" + address
    with udp_socket(timeout=2) as client:
        peer = wait_for_udp(client, proxy, origin, address)
        pending = {}
        for size in SIZES:
            data = bytes([size % 251]) * size
            client.sendto(header + data, (LOOPBACK, proxy))
            packet, source = origin.recvfrom(65535)
            assert (packet, source) == (data, peer)
            pending[header + data] = size
        # 1472 字节加上封装后刚好超过下游 MTU。65496 字节加上 SOCKS
        # 头能进本地监听器，经过 Shadowsocks 封装就超出 IPv4 UDP 上限。
        client.sendto(header + bytes(1472 if fault == "mtu" else 65496), (LOOPBACK, proxy))
        if fault == "mtu":
            deadline = time.monotonic() + 3
            while "mtu 1500" not in subprocess.check_output(["ip", "route", "get", target], text=True):
                if time.monotonic() >= deadline:
                    raise RuntimeError("did not observe the path MTU update")
                time.sleep(0.01)
        # 后一个请求抵达源站，确认客户端已处理完大包，随后再释放积压的回包。
        marker = b"after"
        client.sendto(header + marker, (LOOPBACK, proxy))
        data, current = origin.recvfrom(65535)
        assert data == marker
        for packet in pending:
            origin.sendto(packet[len(header):], peer)
        received = []
        try:
            while pending:
                received.append(pending.pop(client.recv(65535)))
        except TimeoutError:
            pass
        final = round_trip(client, proxy, origin, address, address, payload=b"last")
        return {"received": sorted(received), "stable-peer": peer == current == final}


def cases():
    for i, (name, options) in enumerate(OPTIONS.items()):
        for j, fault in enumerate(("mtu", "limit", "socks5")):
            # 各用例独立学习路径 MTU。
            target = f"198.51.100.{2 + i * 3 + j}"
            relay = f"198.51.100.{10 + i}" if fault == "socks5" else None
            yield f"{name}-{fault}", target, options, "mtu" if relay else fault, relay


def as_client(binary, ports, origin):
    from run import running_service

    result = {}
    for (name, target, options, fault, relay), port in zip(cases(), ports, strict=True):
        proxy, controller = available_ports(2, udp=True)
        node = {"name": "node", "type": "ss", "server": target, "port": port, "udp": True, **options}
        config = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "mixed-port": proxy,
            "rules": ["MATCH,node"], "proxies": [node],
        }
        if relay:
            node["dialer-proxy"] = "via"
            config["proxies"].append({"name": "via", "type": "socks5", "server": relay, "port": port, "udp": True})
        with running_service(binary, json.dumps(config), controller):
            wait_for_controller(controller)
            result[name] = exchange(proxy, origin, relay or target, fault)
    return result


def as_server(candidate, reference):
    from run import running_service

    with namespace() as router, namespace() as client:
        network(router, client)
        controller, via, *ports = available_ports(2 + len(list(cases())), udp=True)
        config = {
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "listeners": [], "rules": ["MATCH,DIRECT"],
        }
        # 两个进程分别监听前级和末端，避免把本机转发误判为拨向自身。
        first = config | {"external-controller": f"{LOOPBACK}:{via}", "listeners": []}
        for (name, target, options, _, relay), port in zip(cases(), ports, strict=True):
            for address in (target, relay):
                if address and address != "198.51.100.2":
                    subprocess.run(["ip", "addr", "add", f"{address}/24", "dev", "small"], check=True)
            config["listeners"].append({
                "type": "shadowsocks", "listen": target, "port": port, "name": name, "udp": True, **options,
            })
            if relay:
                first["listeners"].append({"type": "socks", "listen": relay, "port": port, "name": name, "udp": True})
        # 源站套接字留在服务端网络。两端在同一线程收发，避免根据固定延时猜测包的到达顺序。
        with (
            running_service(reference, json.dumps(config), controller),
            running_service(reference, json.dumps(first), via),
            udp_socket(timeout=3) as origin,
        ):
            wait_for_controller(controller)
            wait_for_controller(via)
            fd = origin.fileno()
            return subprocess.check_output([
                *inside(client), sys.executable, "-B", HERE, "--client", candidate, str(fd), *map(str, ports),
            ], text=True, pass_fds=(fd,), timeout=60)


def observe(binary, reference):
    return json.loads(subprocess.check_output([
        "unshare", "-rn", sys.executable, "-B", HERE, "--server", binary, reference,
    ], text=True, timeout=90))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-archive", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--observe", action="store_true")
    mode.add_argument("--candidate", type=Path)
    mode.add_argument("--server", nargs=2, help=argparse.SUPPRESS)
    mode.add_argument("--client", nargs="+", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.client:
        binary, fd, *ports = args.client
        with socket.socket(fileno=int(fd)) as origin:
            origin.settimeout(3)
            print(json.dumps(as_client(binary, list(map(int, ports)), origin)))
        return
    if args.server:
        print(as_server(*args.server))
        return
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        expected = observe(reference, reference)
        print("reference", expected, flush=True)
        if not all(row == {"received": list(SIZES), "stable-peer": True} for row in expected.values()):
            raise SystemExit("incomplete reference UDP exchange")
        if args.candidate:
            actual = observe(args.candidate.resolve(), reference)
            print("candidate", actual, flush=True)
            if actual != expected:
                raise SystemExit("Shadowsocks UDP behavior differs")


if __name__ == "__main__":
    main()
