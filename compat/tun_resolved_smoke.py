"""Linux 专项检查。用真实 TUN 与私有 systemd-resolved 验证系统 DNS 回环及按域分流。

需要 /dev/net/tun、ip、unshare、mount、findmnt、dbus-daemon、busctl、resolvectl 与 systemd-resolved。
仅在独立的用户、进程、挂载和网络命名空间运行。固定版需显式传入本地官方压缩包。
不纳入 behavior.py 的默认测试。示例命令如下。

python3 -B compat/tun_resolved_smoke.py --candidate target/debug/oxidepath --diagnostics
"""

import argparse
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from controller_cases import LOOPBACK, SECRET
from dns_cases import dns_query, read_name, upstream_response
from reload_cases import available_ports, wait_for_controller
from tun_cases import DEVICE, wait_for_device


ROOT = Path(__file__).resolve().parents[1]
RESOLVE = Path("/run/systemd/resolve")
STUB = "127.0.0.53"
WAN = "192.0.2.53"
CORP = "198.51.100.53"
ANSWERS = {WAN: "203.0.113.11", CORP: "203.0.113.22"}
TUN_ANSWER = "203.0.113.33"
ENDPOINTS = ("system", "system://", "dhcp://system")


def command(*args):
    return subprocess.check_output(args, text=True, timeout=4).strip()


def namespaces():
    return [os.readlink(f"/proc/self/ns/{kind}") for kind in ("user", "mnt", "pid", "net")]


def isolate(work, parent):
    # 所有写操作都在隔离检查之后。覆盖整个 /run 和 /etc，连宿主的 D-Bus、stub 和配置也不可见。
    if (os.getpid() != 1 or os.getuid() != 0 or any(a == b for a, b in zip(namespaces(), parent, strict=True))
            or socket.if_nameindex() != [(1, "lo")] or command("findmnt", "-n", "-o", "PROPAGATION", "/") != "private"):
        raise RuntimeError("缺少独立的用户、进程、网络或私有挂载命名空间")
    os.umask(0o022)
    for name in ("run", "etc"):
        source = work / name
        source.mkdir()
        command("mount", "--bind", source, "/" + name)
        if not source.samefile("/" + name):
            raise RuntimeError(f"未隔离 /{name}")
    for directory in ("run/dbus", "run/user/0", "run/systemd/resolve", "etc/systemd"):
        (work / directory).mkdir(parents=True)
    (work / "etc/resolv.conf").symlink_to(RESOLVE / "stub-resolv.conf")
    (work / "etc/machine-id").write_text("0123456789abcdef0123456789abcdef\n")
    (work / "etc/passwd").write_text(
        "root:x:0:0:root:/:/bin/sh\nsystemd-resolve:x:991:991:resolved:/:/usr/sbin/nologin\n"
    )
    (work / "etc/group").write_text("root:x:0:\nsystemd-resolve:x:991:\n")
    (work / "etc/systemd/resolved.conf").write_text(
        "[Resolve]\nDNS=\nFallbackDNS=\nLLMNR=no\nMulticastDNS=no\nDNSSEC=no\nDNSOverTLS=no\n"
        "Cache=no\nReadEtcHosts=no\nDNSStubListener=yes\n"
    )
    bus = "unix:path=/run/dbus/system_bus_socket"
    (work / "bus.conf").write_text(
        f'<busconfig><type>system</type><listen>{bus}</listen><policy context="default">'
        '<allow user="*"/><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/>'
        '</policy></busconfig>'
    )
    os.environ.update(DBUS_SYSTEM_BUS_ADDRESS=bus, DBUS_SESSION_BUS_ADDRESS=bus, XDG_RUNTIME_DIR="/run/user/0",
                      SYSTEMD_LOG_TARGET="console", SYSTEMD_LOG_LEVEL="warning", HOME=str(work))
    command("ip", "link", "set", "lo", "up")
    for device, address in (("wan0", WAN), ("corp0", CORP)):
        command("ip", "link", "add", device, "type", "dummy")
        command("ip", "address", "add", f"{address}/24", "dev", device)
        command("ip", "link", "set", device, "up")
    command("ip", "route", "add", "default", "dev", "wan0")
    # 仅本次网络命名空间。独立用户命名空间中的 resolved 需要绑定 53 端口。
    Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").write_text("53\n")


@contextmanager
def service(ready, *args):
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 4
        while not ready():
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"启动失败 {args}")
            time.sleep(0.02)
        yield
    finally:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def resolved_ready():
    # 写入 stub 文件和注册 D-Bus 名称可能不是同时完成的。
    if not (RESOLVE / "stub-resolv.conf").exists():
        return False
    result = subprocess.run(["resolvectl", "dns"], capture_output=True, timeout=3)
    return result.returncode == 0


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        ip = self.server.server_address[0]
        name, _ = read_name(packet, 12)
        answers = {(name.lower(), 1): (ANSWERS[ip], 60)}
        sock.sendto(upstream_response(packet, self.server.queries, ip, answers), self.client_address)


@contextmanager
def upstream(ip, queries):
    with socketserver.UDPServer((ip, 53), Handler) as server:
        server.queries = queries
        worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
            worker.join()


def diagnostics():
    for args in (["domain"], ["dns"], ["default-route"], ["-j", "domain"], ["-j", "dns"]):
        print("resolvectl", *args)
        print(command("resolvectl", *args))
    for name in ("resolv.conf", "stub-resolv.conf"):
        print(name, [line for line in (RESOLVE / name).read_text().splitlines() if line.startswith("nameserver")])
    bus = ("busctl", "--system", "--json=short", "get-property", "org.freedesktop.resolve1")
    manager = "/org/freedesktop/resolve1"
    try:
        print(command(*bus, manager, "org.freedesktop.resolve1.Manager",
                      "Domains", "DNSEx", "DNSOverTLS", "DNSSEC"))
        for device in ("wan0", "corp0", DEVICE):
            index = socket.if_nametoindex(device)
            digits = str(index)
            path = f"{manager}/link/_{ord(digits[0]):02x}{digits[1:]}"
            print(device, command(*bus, path, "org.freedesktop.resolve1.Link",
                                  "DefaultRoute", "DNSOverTLS", "DNSSEC"))
    except (OSError, subprocess.SubprocessError) as error:
        print("无法读取 resolve1 属性", error)
    # netif 是 resolved 的私有存储，仅输出供诊断，不用来判定结果。
    for path in sorted((RESOLVE / "netif").glob("*")):
        if path.is_file():
            print(path, path.read_text(), sep="\n")


def versions():
    result = {}
    for name in ("resolv.conf", "stub-resolv.conf", "netif", f"netif/{socket.if_nametoindex('corp0')}"):
        path = RESOLVE / name
        if path.exists():
            info = path.stat()
            result[name] = (info.st_ino, info.st_mtime_ns)
    return result


def exercise(binary, endpoint, reference, details, observe):
    from run import running_service

    queries = Counter()
    results = {}
    failures = []

    def query(host, expected, port=53):
        name = host + "."
        try:
            answer = dns_query(port, name, "A", address=STUB if port == 53 else LOOPBACK, timeout=2)
            result = [record[-1] for record in answer["answers"] if record[1] == 1] or answer["flags"]
        except TimeoutError:
            result = "timeout"
        results[host] = {"answer": result}
        if expected is None:
            # 固定版把普通查询交回 stub，再进入 TUN。不同系统可能超时或返回 SERVFAIL。
            if result not in ("timeout", "8102"):
                failures.append(host)
        elif result != [ANSWERS.get(expected, expected)]:
            failures.append(host)

    def pair(prefix, suffix, expected):
        for via, port in (("stub", 53), ("internal", dns_port)):
            query(f"{prefix}-{via}.{suffix}.test", expected, port)

    def record_servers():
        # 即使回答正确，同时向另一个上游查询也应报错。切换域时 resolved 会重投尚未完成的
        # 查询，所以在切换前记录首轮去向，切换后只检查新主机名。
        for host, result in results.items():
            if "servers" in result:
                continue
            result["servers"] = [ip for ip in ANSWERS if queries[ip, host + ".", 1]]
            wanted = [ip for ip, value in ANSWERS.items() if result["answer"] == [value]]
            if result["servers"] != wanted:
                failures.append(host)

    controller, dns_port = available_ports(2)
    config = {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "ipv6": False,
        "hosts": {"owned.test": TUN_ANSWER}, "rules": ["MATCH,DIRECT"],
        "tun": {"enable": True, "device": DEVICE, "stack": "gvisor", "auto-route": True,
                "auto-detect-interface": False, "dns-hijack": [], "inet6-address": []},
        "dns": {"enable": True, "listen": f"{LOOPBACK}:{dns_port}", "enhanced-mode": "redir-host",
                "use-system-hosts": False, "nameserver": [endpoint]},
    }
    with upstream(WAN, queries), upstream(CORP, queries):
        for device, ip, default in (("wan0", WAN, "true"), ("corp0", CORP, "false")):
            command("resolvectl", "dns", device, ip)
            command("resolvectl", "default-route", device, default)
        command("resolvectl", "domain", "corp0", "~corp.test")
        query("before.switch.test", WAN)
        query("before.corp.test", CORP)
        if failures:
            raise AssertionError(f"接管前 DNS 分流异常 {results}")
        with running_service(binary, json.dumps(config), controller):
            wait_for_controller(controller)
            wait_for_device()
            deadline = time.monotonic() + 4
            while "198.18.0.2" not in command("resolvectl", "dns"):
                if time.monotonic() > deadline:
                    raise AssertionError("没有设置 TUN DNS")
                time.sleep(0.05)
            query("owned.test", TUN_ANSWER)
            pair("previous", "corp", CORP)
            pair("previous", "switch", None if reference else WAN)
            before = versions()
            if details:
                diagnostics()
            record_servers()
            command("resolvectl", "domain", "corp0", "~corp.test", "~switch.test")
            after = versions()
            # 换新主机名，避免命中先前的 DNS 缓存。普通上游不能收到已经属于公司网络的查询。
            pair("new", "switch", CORP)
            if details:
                diagnostics()
                print("网卡路由域变化前后的 inode 与 mtime_ns", json.dumps([before, after]))
            record_servers()
            # corp0 即使仍是 DefaultRoute=no，也能用 ~. 处理所有普通查询。此时它的地址
            # 可能不在 resolved 导出的 resolv.conf 中。两个入口都必须收到公司 DNS 的回答。
            command("resolvectl", "domain", "corp0", "~corp.test", "~.")
            pair("root", "ordinary", CORP)
            if details:
                diagnostics()
            record_servers()
            # 撤掉公司的 ~. 后只剩 TUN 接管根域。换新名字确认没有沿用旧上游或再次陷入回环。
            command("resolvectl", "domain", "corp0", "~corp.test")
            pair("unrooted", "ordinary", None if reference else WAN)
            record_servers()
        query("restored.test", WAN)
        query("restored.corp.test", CORP)

    record_servers()
    print(json.dumps({"upstream": endpoint, "reference": reference, "queries": results,
                      "changed": [key for key in before if before[key] != after.get(key)],
                      "failed": sorted(set(failures))}, ensure_ascii=False), flush=True)
    return observe or not failures


def inside(settings):
    work = Path(settings["work"])
    isolate(work, settings["parent"])
    # 内层用户命名空间以非 root 身份运行 resolved。它和私有总线只共享本次测试的 /run。
    with (
        service(lambda: Path("/run/dbus/system_bus_socket").is_socket(),
                "dbus-daemon", "--nofork", "--nopidfile", f"--config-file={work / 'bus.conf'}"),
        service(resolved_ready,
                "unshare", "--user", "--map-user=991", "--map-group=991", "--keep-caps",
                "/usr/lib/systemd/systemd-resolved"),
    ):
        return exercise(Path(settings["binary"]), settings["endpoint"], settings["reference"],
                        settings["diagnostics"], settings["observe"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--candidate", type=Path, help="待验证的 Linux 可执行文件")
    parser.add_argument("--reference-archive", type=Path, help="本地固定版官方 .gz 压缩包")
    parser.add_argument("--upstream", choices=ENDPOINTS, help="默认逐一检查全部三种写法")
    parser.add_argument("--observe", action="store_true", help="仅打印观测值，不因结果差异退出")
    parser.add_argument("--diagnostics", action="store_true", help="额外打印 resolved 路由和文件状态")
    args = parser.parse_args()
    if not args.candidate and not args.reference_archive:
        parser.error("需指定 --candidate 或 --reference-archive")
    endpoints = [args.upstream] if args.upstream else ENDPOINTS
    (ROOT / "tmp").mkdir(exist_ok=True)
    failed = False
    with tempfile.TemporaryDirectory(prefix="tun-resolved-", dir=ROOT / "tmp") as folder:
        binaries = []
        if args.reference_archive:
            from run import install_reference
            binaries.append((True, install_reference(args.reference_archive, Path(folder))))
        if args.candidate:
            binaries.append((False, args.candidate.resolve(strict=True)))
        for reference, binary in binaries:
            for endpoint in endpoints:
                work = Path(tempfile.mkdtemp(dir=folder))
                settings = {"work": str(work), "parent": namespaces(), "binary": str(binary),
                            "reference": reference, "endpoint": endpoint, "diagnostics": args.diagnostics,
                            "observe": args.observe}
                child = subprocess.run(
                    ["unshare", "--user", "--map-root-user", "--mount", "--net", "--ipc", "--pid", "--fork",
                     "--mount-proc", "--kill-child", "--propagation", "private", sys.executable, "-B",
                     str(Path(__file__).resolve()), "--inside", json.dumps(settings)],
                    env={**os.environ, "TMPDIR": str(work)}, timeout=45,
                )
                failed |= child.returncode != 0
    return int(failed)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--inside":
        raise SystemExit(0 if inside(json.loads(sys.argv[2])) else 1)
    raise SystemExit(main())
