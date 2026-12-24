"""未启用 `dns` 时的系统解析，以及 `system` 上游，与固定版对比。

用例在独立的用户、网络和挂载命名空间里替换 `/etc/resolv.conf` 与 `/etc/hosts`，经 HTTP 代理访问各个域名，
记录应答状态码，以及每台 DNS 服务器收到的问题和次数。覆盖没有可用服务器时改用的默认服务器、带接口后缀的
链路本地服务器、`search` 与 `/etc/hosts`、缓存与清空、并发查询的合并，以及重载关闭 `dns` 之后的表现。
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Lock, Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

EXPECTED = Path(__file__).resolve().parent / "system_dns_expected.json"
LOOPBACK = "127.0.0.1"
PROXY, API, ORIGIN = 7990, 7991, 7999
CONFIGURED, LINK_LOCAL = "192.0.2.53", "fe80::53"
DEFAULTS = "114.114.114.114", "8.8.8.8"
SYSTEM = {"dns": {"enable": True, "nameserver": ["system"]}}
TYPES = {1: "A", 28: "AAAA"}


class Servers:
    """各地址的 53 端口。`nx` 开头的域名和单标签域名不存在，`slow` 开头的延迟应答，`ttl1` 开头的 TTL 为一秒。"""

    def __init__(self):
        self.seen, self.lock = Counter(), Lock()
        for address in (*DEFAULTS, CONFIGURED):
            self.listen(socket.AF_INET, address, (address, 53))
        self.listen(socket.AF_INET6, "link-local", (LINK_LOCAL, 53, 0, socket.if_nametoindex("dns0")))

    def listen(self, family, label, address):
        endpoint = socket.socket(family, socket.SOCK_DGRAM)
        endpoint.bind(address)
        Thread(target=self.serve, args=(endpoint, label), daemon=True).start()

    def serve(self, endpoint, label):
        while True:
            packet, peer = endpoint.recvfrom(4096)
            Thread(target=self.answer, args=(endpoint, label, packet, peer), daemon=True).start()

    def answer(self, endpoint, label, packet, peer):
        end, labels = 12, []
        while packet[end]:
            labels.append(packet[end + 1:end + 1 + packet[end]].decode())
            end += packet[end] + 1
        end += 5
        kind, name = struct.unpack(">H", packet[end - 4:end - 2])[0], ".".join(labels)
        with self.lock:
            self.seen[f"{label} {name} {TYPES[kind]}"] += 1
        if name.startswith("slow"):
            time.sleep(.5)
        missing = name.startswith("nx") or len(labels) == 1
        record = b""
        if kind == 1 and not missing:
            ttl = 1 if name.startswith("ttl1") else 60
            record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, ttl, 4) + socket.inet_aton(LOOPBACK)
        head = packet[:2] + bytes([0x81, 0x83 if missing else 0x80]) + struct.pack(">HHHH", 1, bool(record), 0, 0)
        endpoint.sendto(head + packet[12:end] + record, peer)

    def take(self):
        # AAAA 查询不影响应答，可能稍晚发出。
        time.sleep(.4)
        with self.lock:
            seen, self.seen = self.seen, Counter()
        return dict(sorted(seen.items()))


def serve_origin():
    listener = socket.create_server((LOOPBACK, ORIGIN), backlog=64)
    while True:
        stream, _ = listener.accept()
        with stream:
            stream.recv(4096)
            stream.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")


def fetch(host):
    with socket.create_connection((LOOPBACK, PROXY), 5) as client:
        client.settimeout(15)
        client.sendall(f"GET http://{host}:{ORIGIN}/ HTTP/1.1\r\nHost: {host}:{ORIGIN}\r\n\r\n".encode())
        return int(client.recv(64).split()[1])


def configuration(extra):
    return json.dumps({
        "mixed-port": PROXY, "external-controller": f"{LOOPBACK}:{API}", "rules": ["MATCH,DIRECT"],
    } | extra)


def observe(binary, directory):
    from controller_cases import request
    from reload_cases import wait_for_controller
    from run import running_service

    for command in (
        ("link", "set", "lo", "up"), ("link", "add", "dns0", "type", "dummy"), ("link", "set", "dns0", "up"),
        ("addr", "add", f"{LINK_LOCAL}/64", "dev", "dns0", "nodad"),
        *(("addr", "add", f"{address}/32", "dev", "lo") for address in (*DEFAULTS, CONFIGURED)),
    ):
        subprocess.run(("ip", *command), check=True)
    files = {}
    for target in ("/etc/resolv.conf", "/etc/hosts"):
        files[target] = directory / Path(target).name
        files[target].touch()
        subprocess.run(("mount", "--bind", files[target], os.path.realpath(target)), check=True)
    resolv, hosts = files.values()
    hosts.write_text(f"{LOOPBACK} localhost\n{LOOPBACK} listed.test short\n")
    servers = Servers()
    Thread(target=serve_origin, daemon=True).start()
    results = {}

    @contextmanager
    def running(extra):
        with running_service(binary, configuration(extra), PROXY):
            wait_for_controller(API)
            servers.take()
            yield

    def record(name, *names):
        results[name] = {"status": [fetch(host) for host in names], "queries": servers.take()}

    def reload(extra):
        payload = {"payload": configuration(extra)}
        return request(API, "/configs?force=true", "PUT", value=payload)["status"]

    for label, contents in {
        "empty": "", "commented": f"#nameserver {CONFIGURED}\n;nameserver {CONFIGURED}\n",
        "invalid": "nameserver dns.test\nnameserver\n", "configured": f"\tnameserver {CONFIGURED} trailing\n",
        "zoned": f"nameserver {LINK_LOCAL}%dns0\n", "unknown-zone": f"nameserver {LINK_LOCAL}%missing0\n",
    }.items():
        resolv.write_text(contents)
        for section, extra in (("disabled", {}), ("system", SYSTEM)):
            with running(extra):
                record(f"{label}-{section}", "a.lab.test")

    resolv.write_text(f"nameserver {CONFIGURED}\nsearch corp.test\noptions ndots:2\n")
    with running({}):
        record("first", "a.lab.test")
        record("cached", "a.lab.test")
        record("other-case", "A.lab.test")
        record("short-ttl", "ttl1.lab.test")
        time.sleep(1.5)
        record("expired", "ttl1.lab.test")
        record("single-label", "single")
        record("missing", "nx.lab.test")
        record("hosts-file", "listed.test", "short")
        record("localhost", "localhost")
        with ThreadPoolExecutor(6) as pool:
            results["shared"] = {
                "status": list(pool.map(fetch, ["slow.lab.test"] * 6)), "queries": servers.take(),
            }
        results["reload"] = reload({})
        record("cached-after-reload", "a.lab.test")
        results["flush"] = request(API, "/cache/dns/flush", "POST")["status"]
        record("flushed", "a.lab.test")
    with running({"ipv6": False}):
        record("ipv4-only", "a.lab.test")
    with running({"hosts": {"mapped.test": LOOPBACK, "alias.test": "a.lab.test"}}):
        record("mapped", "mapped.test")
        record("alias", "alias.test")
    for label, extra in (("default", {}), ("unused", {"use-system-hosts": False})):
        with running({"dns": SYSTEM["dns"] | extra}):
            record(f"hosts-{label}", "listed.test")
            results[f"disable-{label}"] = reload({})
            record(f"hosts-{label}-after-disabling", "listed.test")
    return results


def exercise(binary):
    with tempfile.TemporaryDirectory() as directory:
        command = [
            "unshare", "-Urnm", sys.executable, "-B", str(Path(__file__).resolve()),
            "--worker", str(Path(binary).resolve()), directory,
        ]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=300)
    if completed.returncode:
        raise RuntimeError(f"system DNS cases failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite system_dns_expected.json.")
    parser.add_argument("--worker", nargs=2, type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        print(json.dumps(observe(*args.worker)))
        return
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate)
        failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
        for name in sorted(failures):
            print(f"{name}: expected {expected.get(name)}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"system-dns: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
