#!/usr/bin/env python3
"""用同一份配置比较固定版 mihomo、meow-rs 与各 Oxidepath 构建的常驻内存。

规则场景使用固定随机种子生成的规则集与节点，记录空闲、1,000 条连接、下载、断开以及连续重载后的 RSS 和匿名内存。
连接场景经每种协议保持 500 条空闲连接，Naive 使用测试 CA，其余协议按各自场景配置，按匿名内存的增量计算每条连接的开销。
单独指定 UDP 场景时，跟踪 500 个 SOCKS5 UDP 会话从建立、收发到过期的内存。mapping 场景依次查询 8192 个不同地址。
只在 Linux 上运行，读取 `smaps_rollup`。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import platform
import random
import re
import resource
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))

from anytls_cases import server_credentials  # noqa: E402
from backpressure_cases import transfer_protocols  # noqa: E402
from bench import udp_client  # noqa: E402
from bench_udp import add_udp_routes, udp_hop_counts, udp_route, udp_selection  # noqa: E402
from dns_cases import dns_query, dns_upstream, upstream_response  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from run import install_reference, running_process, socks_request  # noqa: E402
from udp_cases import udp_socket  # noqa: E402

LOOPBACK = "127.0.0.1"
UUID = "6b0c2b7e-0f7a-4a5d-9a53-3a1f1d0c0001"
CONNECTIONS = 1000
TUNNELS = 500
UDP_PASSES = 16
UDP_PAYLOAD = 1200
MAPPING_QUERIES = 8192
DOWNLOAD = 2_000_000
BLOCK = b"x" * 65536
DEFAULT_PROTOCOLS = ("direct", "anytls", "trojan", "vless", "hysteria2")
# meow-rs 的入站默认只接受 256 条并发连接；Oxidepath alpha.3 会拒绝未知字段，因此只传给 meow-rs。
EXTRA = {"meow": {"max-connections": 0}}


def executable_pages(lines, binary):
    """只记录主程序可执行段的合计页量和对齐情况，不输出映射地址或路径。"""
    totals = {"Rss": 0, "FilePmdMapped": 0, "Anonymous": 0, "Private_Clean": 0}
    aligned = None
    selected = False
    for line in lines:
        if re.match(r"^[0-9a-f]+-", line):
            fields = line.rstrip().split(maxsplit=5)
            selected = len(fields) == 6 and "x" in fields[1] and fields[5] == str(binary)
            if selected and aligned is None:
                start = int(fields[0].split("-")[0], 16)
                aligned = (start - int(fields[2], 16)) % (2 << 20) == 0
        elif selected:
            name, _, value = line.partition(":")
            if name in totals:
                totals[name] += int(value.split()[0])
    if aligned is None:
        raise ValueError("no executable mapping of the child binary")
    return {"aligned_2m": aligned, "code_kib": totals}


def memory(pid):
    rollup = dict(re.findall(r"(\w+):\s+(\d+) kB", Path(f"/proc/{pid}/smaps_rollup").read_text()))
    status = Path(f"/proc/{pid}/status").read_text()
    return {
        "rss_mib": round(int(rollup["Rss"]) / 1024, 1),
        "anonymous_mib": round(int(rollup["Anonymous"]) / 1024, 1),
        "peak_rss_mib": round(int(re.search(r"VmHWM:\s+(\d+)", status)[1]) / 1024, 1),
    }


def rule_files():
    generator = random.Random(1)

    def domain():
        label = "".join(generator.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(generator.randint(5, 14)))
        return f"{label}.{generator.choice(['com', 'net', 'org', 'cn', 'io'])}"

    def network():
        return f"{generator.randint(1, 126)}.{generator.randint(0, 255)}.{generator.randint(0, 255)}.0/24"

    lists = {
        "domain": [f"'+.{domain()}'" for _ in range(100_000)],
        "ipcidr": [f"'{network()}'" for _ in range(20_000)],
        "classical": [f"DOMAIN-SUFFIX,{domain()}" for _ in range(20_000)],
    }
    return {f"{name}.yaml": "payload:\n" + "".join(f"  - {entry}\n" for entry in entries) for name, entries in lists.items()}


def nodes(count):
    result = []
    for index in range(count):
        kind = ("anytls", "trojan", "vmess", "vless", "ss", "hysteria2")[index % 6]
        node = {"name": f"n{index}", "type": kind, "server": f"203.0.113.{index % 250 + 1}", "port": 443}
        if kind in ("anytls", "trojan", "hysteria2"):
            node |= {"password": f"p{index}", "sni": "node.example"}
        if kind in ("vmess", "vless"):
            node |= {"uuid": UUID, "tls": True, "servername": "node.example"}
        if kind == "vmess":
            node |= {"alterId": 0, "cipher": "auto"}
        if kind == "ss":
            node |= {"cipher": "aes-128-gcm", "password": "x"}
        elif kind != "hysteria2":
            node["client-fingerprint"] = "chrome"
        result.append(node)
    return result


def node_group():
    proxies = nodes(300)
    group = {"name": "g", "type": "select", "proxies": [node["name"] for node in proxies]}
    return {"proxies": proxies, "proxy-groups": [group]}


def scenarios(geosite):
    files = rule_files()
    providers = {name: {"type": "file", "behavior": name, "path": f"./{name}.yaml"} for name in ("domain", "ipcidr", "classical")}
    rules = ["RULE-SET,domain,DIRECT", "RULE-SET,ipcidr,DIRECT,no-resolve", "RULE-SET,classical,DIRECT"]
    group = node_group()
    result = {
        "minimal": ({}, {}),
        "nodes": (group | {"rules": ["MATCH,g"]}, {}),
        "providers": ({"rule-providers": providers, "rules": rules + ["MATCH,DIRECT"]}, files),
    }
    sites, data = [], {}
    if geosite is not None:
        sites = [f"GEOSITE,{name}" for name in ("cn,DIRECT", "geolocation-!cn,DIRECT", "category-ads-all,REJECT", "google,DIRECT")]
        data = {"geosite.dat": geosite.read_bytes()}
        result["geosite"] = ({"geodata-mode": True, "rules": sites + ["MATCH,DIRECT"]}, data)
    result["all"] = (
        group
        | {
            "geodata-mode": True,
            "dns": {"enable": True, "enhanced-mode": "fake-ip", "nameserver": [f"{LOOPBACK}:9"]},
            "rule-providers": providers,
            "rules": ["IP-CIDR,127.0.0.0/8,DIRECT"] + sites + rules + ["MATCH,g"],
        },
        files | data,
    )
    return result


def serve(connection):
    """正长度为下载，零前缀加长度为上传。完整收到上传数据后才确认。"""
    with connection:
        try:
            while header := connection.recv(4, socket.MSG_WAITALL):
                remaining = struct.unpack("!I", header)[0]
                if remaining:
                    send_bytes(connection, remaining)
                else:
                    size, = struct.unpack("!I", connection.recv(4, socket.MSG_WAITALL))
                    receive_bytes(connection, size)
                    connection.sendall(b"1")
        except (OSError, struct.error):
            pass


@contextmanager
def origin(handler=serve):
    listener = socket.create_server((LOOPBACK, 0), backlog=2048)

    def accept():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            Thread(target=handler, args=(connection,), daemon=True).start()

    thread = Thread(target=accept, daemon=True)
    with listener:
        thread.start()
        try:
            yield listener
        finally:
            listener.shutdown(socket.SHUT_RDWR)
            thread.join()


def connect(proxy, port, initial_download=0):
    # 先独占一个源端口，避免下游和上游临时端口重复而被判为回环。
    client = socket.create_connection((LOOPBACK, proxy), timeout=30, source_address=(LOOPBACK, 0))
    try:
        # 响应可能分段到达，完整读取绑定地址和端口后才开始统计下载量。
        with client.makefile("rb") as stream:
            reply = socks_request(client, stream, 1, LOOPBACK, port)
        lengths = {"05000001": 8, "05000004": 32}
        if reply.get("header") not in lengths or len(reply["bound-ip"]) != lengths[reply["header"]]:
            raise ConnectionError(f"SOCKS5 handshake failed: {reply}")
        if initial_download:
            download(client, initial_download)
    except BaseException:
        client.close()
        raise
    return client


def send_bytes(connection, size):
    while size:
        count = min(size, len(BLOCK))
        connection.sendall(BLOCK[:count])
        size -= count


def receive_bytes(client, size):
    while size:
        chunk = client.recv(min(65536, size))
        if not chunk:
            raise ConnectionError(f"transfer ended with {size} bytes missing")
        size -= len(chunk)


def download(client, size):
    client.sendall(struct.pack("!I", size))
    receive_bytes(client, size)


def upload(client, size):
    client.sendall(struct.pack("!II", 0, size))
    send_bytes(client, size)
    if client.recv(1) != b"1":
        raise ConnectionError("upload not acknowledged")


def transfer_all(clients, size, pid, transfer, *, batch=100):
    # 任何连接传输不完整都必须传回主线程，不能把部分负载当成有效样本。
    peak = memory(pid)
    with ThreadPoolExecutor(max_workers=batch) as pool:
        for start in range(0, len(clients), batch):
            pending = [pool.submit(transfer, client, size) for client in clients[start:start + batch]]
            while pending:
                done, pending = wait(pending, timeout=0.05)
                for task in done:
                    task.result()
                peak = max(peak, memory(pid), key=lambda sample: sample["rss_mib"])
    return peak


def warm_up(proxy, port):
    """端口开始监听后配置可能仍在应用，早到的连接会被关闭，因此重试到连续成功为止。"""
    deadline = time.monotonic() + 15
    passed = 0
    while passed < 5:
        time.sleep(0.5)
        try:
            with connect(proxy, port) as client:
                download(client, 1000)
            passed += 1
        except (AssertionError, OSError):
            passed = 0
            if time.monotonic() > deadline:
                raise


def measure_reloads(controller, config_path, sample, count=10, settle_seconds=0):
    """每次重载都等 3 秒。保留常规的第 1 和第 10 次，长测再按十次取样。"""
    samples = {}
    for index in range(1, count + 1):
        request = urllib.request.Request(
            f"http://{LOOPBACK}:{controller}/configs?force=true", data=json.dumps({"path": str(config_path)}).encode(),
            headers={"Content-Type": "application/json"}, method="PUT",
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            response.read()
        time.sleep(3)
        if index == 1 or index % 10 == 0 or index == count:
            samples[f"reloaded-{index}"] = sample()
    if settle_seconds:
        time.sleep(settle_seconds)
        samples["reload_settled"] = sample()
    return samples


def measure_scenario(binary, config, files, load, extra, reload_count=10, reload_settle_seconds=0):
    proxy, controller = available_ports(2)
    config = extra | {"mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}"} | config
    samples = {}
    with origin() as server, running_process(binary, json.dumps(config), proxy, files) as (directory, process):
        def sample():
            # 只在阶段边界读取完整映射，不改变传输期间的峰值采样频率。
            point = memory(process.pid)
            if reload_count != 10 or reload_settle_seconds:
                for folder, key in (("fd", "open_files"), ("task", "threads")):
                    point[key] = sum(1 for _ in Path(f"/proc/{process.pid}/{folder}").iterdir())
            with Path(f"/proc/{process.pid}/smaps").open(errors="replace") as smaps:
                return point | executable_pages(smaps, binary)

        time.sleep(8)
        samples["idle"] = sample()
        if load:
            port = server.getsockname()[1]
            with ExitStack() as connections:
                clients = [connections.enter_context(connect(proxy, port)) for _ in range(CONNECTIONS)]
                time.sleep(2)
                samples["connected"] = sample()
                samples["download_peak"] = transfer_all(clients, DOWNLOAD, process.pid, download)
                samples["downloaded"] = sample()
            time.sleep(28)
            samples["disconnected"] = sample()
            samples.update(measure_reloads(controller, directory / "config.yaml", sample, reload_count,
                                           reload_settle_seconds))
    return samples


def memory_client_options(protocol):
    # 默认单连接分别仅允许 250 / 100 条并发流。仅在 500 条长连接测量中
    # 把它们分到 5 个会话，传输基准、兼容夹具和程序默认配置都保持不变。
    if protocol in ("naive-https", "naive-quic"):
        return {"insecure-concurrency": 5}
    return {}


def tunnel_options(protocol, credentials):
    if protocol == "ss-none":
        inbound, outbound = tunnel_options("ss", credentials)
        return inbound | {"cipher": "none"}, outbound | {"cipher": "none"}
    authority, certificate, private_key = credentials
    if protocol not in DEFAULT_PROTOCOLS:
        inbound, outbound = transfer_protocols(certificate.read_text(), private_key.read_text())[protocol]
        if protocol.startswith("naive-"):
            outbound = outbound | {"sni": "anytls.test", "ca": authority[0].read_text()}
        return inbound, outbound
    server = {"type": protocol, "certificate": certificate.read_text(), "private-key": private_key.read_text()} | {
        "direct": {},
        "anytls": {"users": {"u": "p"}},
        "trojan": {"users": [{"username": "u", "password": "p"}]},
        "vless": {"users": [{"username": "u", "uuid": UUID}]},
        "hysteria2": {"users": {"u": "p"}},
    }[protocol]
    client = {
        "type": protocol, "password": "p", "uuid": UUID,
        "tls": True, "sni": "anytls.test", "servername": "anytls.test", "skip-cert-verify": True,
    }
    return server, client


def tunnel_config(protocol, credentials, extra, relay_host):
    server, server_mixed, proxy = available_ports(3, dualstack=relay_host == "::1")
    inbound, outbound = tunnel_options(protocol, credentials)
    listener = {"name": "server", "listen": relay_host, "port": server} | inbound
    node = {"name": "node", "server": relay_host, "port": server} | outbound | memory_client_options(protocol)
    if protocol == "direct":
        node = {"name": "node", "type": "direct"}
    service = {"mixed-port": server_mixed, "listeners": [] if protocol == "direct" else [listener], "rules": ["MATCH,DIRECT"]}
    config = extra | {"mixed-port": proxy, "proxies": [node], "rules": ["MATCH,node"]}
    return service, config, server_mixed, proxy


def measure_tunnels(binary, reference, protocol, credentials, extra, burst_bytes=0, relay_host=LOOPBACK):
    service, config, server_mixed, proxy = tunnel_config(protocol, credentials, extra, relay_host)
    with origin() as target, running_process(reference, json.dumps(service), server_mixed), running_process(
        binary, json.dumps(config), proxy
    ) as (_, process):
        return measure_connections(proxy, target.getsockname()[1], process.pid, TUNNELS, burst_bytes)


def unsupported_transport(name, protocol, error, *, inbound=False):
    """只在对照程序明确拒绝该协议时单独记录，连接失败本身仍要报错。"""
    kind = protocol.split("-", 1)[0]
    if name != "meow" or kind not in {"shadowquic", "naive", "sudoku"}:
        return None
    reason = f"unknown listener type '{kind}'" if inbound else f"unsupported proxy type: {kind}"
    # running_process 将启动失败写入异常，启动后发生的错误附有进程日志。
    if any(reason in text for text in (str(error), *getattr(error, "__notes__", ()))):
        return {"protocol": protocol, "binary": name, "reason": reason}
    return None


def measure_connections(proxy, port, pid, count, burst_bytes, attempts=1):
    """客户端和服务端采用相同的连接数、双向负载与采样时间。"""
    warm_up(proxy, port)
    time.sleep(1)
    before = memory(pid)
    retries = []
    burst = {}
    with ExitStack() as connections:
        clients = []
        for number in range(1, count + 1):
            for attempt in range(1, attempts + 1):
                try:
                    client = connect(proxy, port, initial_download=1000)
                    clients.append(connections.enter_context(client))
                    break
                except (AssertionError, OSError) as error:
                    if attempt == attempts:
                        raise ConnectionError(f"connection {number}/{count} attempt {attempt}: {error!r}") from error
                    retries.append({"connection": number, "attempt": attempt, "error": repr(error)[:300]})
        time.sleep(3)
        during = memory(pid)
        if burst_bytes:
            burst["bytes_per_tunnel"] = burst_bytes
            burst["download_peak"] = transfer_all(clients, burst_bytes, pid, download)
            burst["downloaded"] = memory(pid)
            time.sleep(3)
            burst["download_settled"] = memory(pid)
            burst["upload_peak"] = transfer_all(clients, burst_bytes, pid, upload)
            burst["uploaded"] = memory(pid)
            time.sleep(3)
            burst["settled"] = memory(pid)
    time.sleep(28)
    after = memory(pid)
    growth = during["anonymous_mib"] - before["anonymous_mib"]
    return {
        "before": before, "connected": during, **burst, "disconnected": after,
        "kib_per_connection": round(growth * 1024 / count, 1), "connection_retries": len(retries),
        "retry_details": retries,
    }


def udp_pass(clients, origin, step):
    """每次只有一个报文在途，核对回包的完整头部和载荷，记录源站看到的每个会话。"""
    sources = []
    padding = b"x" * (UDP_PAYLOAD - 8)
    for index, (client, header) in enumerate(clients):
        body = struct.pack("!II", index, step) + padding
        datagram = header + body
        client.send(datagram)
        data, peer = origin.recvfrom(65535)
        if data != body:
            raise RuntimeError("different UDP payload at origin")
        origin.sendto(data, peer)
        if client.recv(65535) != datagram:
            raise RuntimeError("different UDP source or payload at client")
        sources.append(peer)
    if len(set(sources)) != len(clients):
        raise RuntimeError("UDP sessions shared a source at origin")
    return sources


def measure_udp(binary, extra, reference=None, via=None, after_close=None, destination="socks5"):
    with udp_route(reference, via, destination) as (route, hops):
        proxy, = available_ports(1, udp=True)
        config = {"mixed-port": proxy, "log-level": "silent"} | route | extra
        with running_process(binary, json.dumps(config), proxy) as (_, process):
            return measure_udp_sessions(proxy, process.pid, hops, after_close)


def additional_echo(proxy):
    with udp_socket(timeout=3) as origin, udp_client(proxy, origin.getsockname()[1]) as pair:
        pair[0].settimeout(3)
        udp_pass([pair], origin, UDP_PASSES)


def observe_udp_close(proxy, sample, after_close):
    """以关闭时刻为基准采样，比较安静期和只新增一次回显的进程。"""
    closed = time.monotonic()
    schedule = (10, 57, 61, 65, 66, 68, 70, 72, 80, 86, 91) if after_close else (10, 70)
    readings = {}
    for seconds in schedule:
        time.sleep(max(0, closed + seconds - time.monotonic()))
        if after_close == "echo" and seconds == 66:
            additional_echo(proxy)
        reading = sample()
        reading["elapsed_seconds"] = round(time.monotonic() - closed, 3)
        readings[f"closed-{seconds}"] = reading
    return readings


def measure_udp_sessions(proxy, pid, hops, after_close=None):
    def sample():
        return memory(pid) | {"fds": len(list(Path(f"/proc/{pid}/fd").iterdir()))}

    time.sleep(2)
    row = {"idle": sample(), "sessions": TUNNELS, "payload_bytes": UDP_PAYLOAD, "active": []}
    with udp_socket(timeout=3) as origin, ExitStack() as stack:
        target = origin.getsockname()[1]
        clients = [stack.enter_context(udp_client(proxy, target)) for _ in range(TUNNELS)]
        for client, _ in clients:
            client.settimeout(3)
        row["associated"] = sample()
        first = None
        for step in range(UDP_PASSES):
            sources = udp_pass(clients, origin, step)
            if first is None:
                first = sources
            elif sources != first:
                raise RuntimeError("UDP session changed source during transfer")
            row["active"].append(sample())
        if hops:
            row["hop_sessions"] = udp_hop_counts(hops, target, TUNNELS)
        time.sleep(1)
        row["held"] = sample()
    row.update(observe_udp_close(proxy, sample, after_close))
    return row


def mapping_answers(count):
    return {(f"n{i}.mapping.test.", 1): (f"10.88.{i // 256}.{i % 256}", 1) for i in range(count)}


def query_mappings(port, answers, sample):
    samples = {"idle": sample()}
    ttls = {}
    for index, ((name, kind), (address, _)) in enumerate(answers.items(), 1):
        result = dns_query(port, name, kind)
        if int(result["flags"], 16) & 0xf or [(a[1], a[4]) for a in result["answers"]] != [(kind, address)]:
            raise RuntimeError(f"{name} did not return {address}: {result}")
        ttl = result["answers"][0][3]
        ttls[ttl] = ttls.get(ttl, 0) + 1
        if index % 1024 == 0 or index == len(answers):
            samples[f"queries-{index}"] = sample()
    end = time.monotonic()
    for seconds in (10, 70):
        time.sleep(max(0, end + seconds - time.monotonic()))
        samples[f"idle-{seconds}"] = sample()
    return samples, ttls


def measure_mapping(binary, config, upstream, answers):
    upstream.queries.clear()
    port = int(config["dns"]["listen"].rsplit(":", 1)[1])
    with running_process(binary, json.dumps(config), config["mixed-port"]) as (_, process):
        time.sleep(2)
        samples, ttls = query_mappings(port, answers, lambda: memory(process.pid))
        observed = {(name, kind) for _, name, kind in upstream.queries}
        if missing := answers.keys() - observed:
            raise RuntimeError(f"{len(missing)} names missing at the upstream")
        return {"samples": samples, "upstream_queries": sum(upstream.queries.values()), "reply_ttls": ttls}


def describe(binary):
    version = subprocess.run([binary, "-v"], capture_output=True, text=True, timeout=10).stdout.splitlines()
    return {"version": version[0] if version else "", "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", metavar="NAME=PATH", help="release builds to compare")
    parser.add_argument("--meow", type=Path, required=True, help="meow-rs release pinned by meow-lock.json")
    parser.add_argument("--geosite", type=Path, help="GeoSite.dat for the GeoSite scenarios")
    parser.add_argument("--suite", choices=("scenarios", "connections", "udp", "mapping", "full"),
                        help="default: scenarios and connections. full rotates programs with the complete configuration")
    parser.add_argument("--reload-count", type=int, default=10,
                        help="Reload the complete configuration this many times per round (full suite, minimum 10).")
    parser.add_argument("--reload-settle-seconds", type=int, default=0,
                        help="Wait this many additional seconds for a final sample after reloading (full suite).")
    add_udp_routes(parser)
    parser.add_argument("--udp-after-close", choices=("quiet", "echo"),
                        help="sample up to 91s after closing UDP clients, optionally send one echo at 66s")
    parser.add_argument("--protocol", nargs="+", choices=sorted(set(DEFAULT_PROTOCOLS) | transfer_protocols("", "").keys()))
    parser.add_argument("--burst-bytes", type=int, default=0, help="Download then upload this many bytes on each established tunnel.")
    parser.add_argument("--relay-host", choices=(LOOPBACK, "::1"), default=LOOPBACK,
                        help="Loopback address between the two proxies. SOCKS and the origin stay on IPv4.")
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not 0 <= args.burst_bytes <= 0xffffffff:
        parser.error("--burst-bytes must fit an unsigned 32-bit length")
    if args.suite not in (None, "connections") and (args.protocol or args.burst_bytes or args.relay_host != LOOPBACK):
        parser.error("--protocol, --burst-bytes and --relay-host require connection measurements")
    if args.suite == "full" and not args.geosite:
        parser.error("--suite full requires --geosite")
    if args.reload_count < 10 or args.reload_settle_seconds < 0:
        parser.error("--reload-count must be at least 10 and --reload-settle-seconds must be nonnegative")
    if (args.reload_count != 10 or args.reload_settle_seconds) and args.suite != "full":
        parser.error("--reload-count and --reload-settle-seconds require --suite full")
    destination, via, route_flag = udp_selection(args)
    if via and args.suite != "udp":
        parser.error(f"{route_flag} requires --suite udp")
    if args.udp_after_close and args.suite != "udp":
        parser.error("--udp-after-close requires --suite udp")
    _, limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(limit, 20_000), limit))
    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        binaries = {"mihomo": reference, "meow": args.meow.resolve(strict=True)} | {
            name: Path(path).resolve() for name, path in (binary.split("=", 1) for binary in args.binaries)
        }
        credentials = server_credentials(Path(directory))
        report = {
            "machine": platform.machine(),
            "geosite_sha256": hashlib.sha256(args.geosite.read_bytes()).hexdigest() if args.geosite else None,
            "binaries": {name: describe(path) for name, path in binaries.items()},
            "scenarios": {},
            "connections": {},
            "retried": [],
            "failures": [],
        }
        failures = report["failures"]
        if args.suite in (None, "connections"):
            report["relay_host"] = args.relay_host

        def attempt(measure, *arguments):
            """偶发断连时重测一次。两次的错误都写入报告。"""
            for record in (report["retried"], failures):
                try:
                    return measure(*arguments)
                except (AssertionError, OSError, RuntimeError) as error:
                    if skipped := unsupported_transport(name, scenario_name, error):
                        report.setdefault("skipped", []).append(skipped)
                        print(scenario_name, name, skipped["reason"], file=sys.stderr, flush=True)
                        return None
                    record.append({"scenario": scenario_name, "binary": name, "error": repr(error)})
            return None

        if args.suite == "full":
            config, files = scenarios(args.geosite)["all"]
            order = list(binaries)
            rounds = []
            report["full"] = {"connections": CONNECTIONS, "download_bytes": DOWNLOAD, "rounds": rounds}
            if args.reload_count != 10 or args.reload_settle_seconds:
                report["full"].update(reload_count=args.reload_count, reload_settle_seconds=args.reload_settle_seconds)
            for number in range(1, len(order) + 1):
                scenario_name = f"all-{number}"
                row = {}
                for name in order:
                    samples = attempt(measure_scenario, binaries[name], config, files, True, EXTRA.get(name, {}),
                                      args.reload_count, args.reload_settle_seconds)
                    if samples is not None:
                        row[name] = samples
                        print(scenario_name, name, [s["rss_mib"] for s in samples.values()], file=sys.stderr, flush=True)
                rounds.append(row)
                order = order[1:] + order[:1]
        if args.suite == "mapping":
            scenario_name = "mapping"
            answers = mapping_answers(MAPPING_QUERIES)

            def respond(packet, queries, protocol):
                return upstream_response(packet, queries, protocol, answers)

            with dns_upstream(respond) as upstream:
                mixed, dns = available_ports(2)
                config = {
                    "mixed-port": mixed, "log-level": "silent", "rules": ["MATCH,DIRECT"],
                    "dns": {"enable": True, "listen": f"{LOOPBACK}:{dns}", "ipv6": False, "use-system-hosts": False,
                            "enhanced-mode": "redir-host", "cache-max-size": 256,
                            "nameserver": [f"{LOOPBACK}:{upstream.server_address[1]}"]},
                }
                report["mapping"] = {"queries": len(answers), "config": config, "results": {}}
                for name, binary in binaries.items():
                    result = attempt(measure_mapping, binary, config, upstream, answers)
                    if result is not None:
                        report["mapping"]["results"][name] = result
                        print(name, [s["rss_mib"] for s in result["samples"].values()], file=sys.stderr, flush=True)
        if args.suite == "udp":
            scenario_name = "udp"
            report["udp"] = {}
            if args.udp_after_close:
                report["udp_after_close"] = args.udp_after_close
            if via:
                report[f"udp_{destination}_via"] = via
            for name, binary in binaries.items():
                row = attempt(measure_udp, binary, EXTRA.get(name, {}), reference, via, args.udp_after_close, destination)
                if row is not None:
                    report["udp"][name] = row
                    print(name, "peak", max(point["rss_mib"] for point in row["active"]),
                          "after 70s", row["closed-70"]["rss_mib"], "MiB", file=sys.stderr, flush=True)
        for scenario, (config, files) in scenarios(args.geosite).items() if args.suite in (None, "scenarios") else ():
            scenario_name = scenario
            for name, binary in binaries.items():
                samples = attempt(measure_scenario, binary, config, files, scenario in ("minimal", "all"), EXTRA.get(name, {}))
                if samples is None:
                    continue
                report["scenarios"].setdefault(scenario, {})[name] = samples
                print(scenario, name, {stage: sample["rss_mib"] for stage, sample in samples.items()}, file=sys.stderr, flush=True)
        for protocol in (args.protocol or DEFAULT_PROTOCOLS) if args.suite in (None, "connections") else ():
            scenario_name = protocol
            if options := memory_client_options(protocol):
                report.setdefault("relay_client_overrides", {})[protocol] = options
            for name, binary in binaries.items():
                result = attempt(measure_tunnels, binary, reference, protocol, credentials, EXTRA.get(name, {}),
                                 args.burst_bytes, args.relay_host)
                if result is None:
                    continue
                report["connections"].setdefault(protocol, {})[name] = result
                print(protocol, name, result["kib_per_connection"], "KiB per connection", file=sys.stderr, flush=True)
        print(json.dumps(report, indent=1, ensure_ascii=False))
        if failures:
            raise SystemExit(f"{len(failures)} measurements failed: {failures}")


if __name__ == "__main__":
    main()
