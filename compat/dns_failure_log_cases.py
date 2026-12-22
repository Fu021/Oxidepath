"""DNS 解析失败时的日志与错误文案，与固定版对比。

回环上游按查询域名的首个标签应答：NXDOMAIN、SERVFAIL、REFUSED、NOERROR 空应答、只有 IPv6 地址、无法解析的报文、
不匹配的事务号，或不应答；失败后固定版在后台重试一次，因此同时记录监听器查询在上游产生的查询数。另有关闭的 UDP/TCP 端口、立即断开的 TCP 上游，以及两个上游都失败的组合。每个域名经
DNS 监听器、控制器 `/dns/query` 和劫持到 `dns` 出站的 UDP 报文查询 A 记录，再经 SOCKS5 发起 TCP 连接和 UDP 数据报，规则为需要解析的 `IP-CIDR` 后接 `MATCH,DIRECT`。
比较应答码、各级日志中涉及该域名的行，端口记为 `<port>`，按集合比较。
"""

import argparse
from contextlib import closing, contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import tempfile
from threading import Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "dns_failure_log_expected.json"
LINE = re.compile(r'level=(\w+) msg="((?:[^"\\]|\\.)*)"')
# 查询自身、整批查询与调用方上下文的五秒期限同时到达，固定版报告哪一个先后不定。
TIMEOUT = re.compile(
    r"(?:all DNS requests failed, first error: )?(?:context deadline exceeded|read udp \S+: i/o timeout)|all DNS requests failed$"
)
RCODES = {"nx": 3, "servfail": 2, "refused": 5, "formerr": 1, "empty": 0, "six": 0}


def question_of(query):
    end = query.index(b"\0", 12) + 5
    return query[12:end], query[13:13 + query[12]].decode().lower(), int.from_bytes(query[end - 4:end - 2], "big")


def answer(query):
    question, label, kind = question_of(query)
    if label == "silent":
        return None
    if label == "garbage":
        return b"\x01\x02\x03"
    identifier = bytes([query[0] ^ 0xFF, query[1]]) if label == "wrongid" else query[:2]
    records = b""
    if label == "ok" and kind == 1:
        records = b"\xc0\x0c\0\x01\0\x01" + struct.pack("!IH", 60, 4) + socket.inet_aton("192.0.2.9")
    if label == "six" and kind == 28:
        records = b"\xc0\x0c\0\x1c\0\x01" + struct.pack("!IH", 60, 16) + socket.inet_pton(socket.AF_INET6, "::1")
    flags = 0x8180 | RCODES.get(label, 0)
    return identifier + struct.pack("!HHHHH", flags, 1, bool(records), 0, 0) + question + records


@contextmanager
def upstream():
    with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.create_server((LOOPBACK, 0)) as closer:
        udp.bind((LOOPBACK, 0))
        running = True
        received = []

        def serve():
            while running:
                query, peer = udp.recvfrom(4096)
                received.append(query)
                if len(query) > 12 and (reply := answer(query)) is not None:
                    udp.sendto(reply, peer)

        def close():
            while running:
                with closer.accept()[0] as connection:
                    connection.recv(4096)  # 读完查询再关闭，对端看到的是 EOF 而不是 RST。

        workers = [Thread(target=serve, daemon=True), Thread(target=close, daemon=True)]
        for worker in workers:
            worker.start()
        try:
            yield udp.getsockname()[1], closer.getsockname()[1], received
        finally:
            running = False
            with socket.socket(type=socket.SOCK_DGRAM) as wake:
                wake.sendto(b"", udp.getsockname())
            socket.create_connection(closer.getsockname()).close()
            for worker in workers:
                worker.join(5)


def encoded(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


QUERY = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0"


def query(port, name, kind=1):
    packet = QUERY + encoded(name)
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(8)
        client.sendto(packet + struct.pack("!HH", kind, 1), (LOOPBACK, port))
        try:
            reply = client.recv(4096)
        except TimeoutError:
            return "timeout"
        return {"rcode": reply[3] & 15, "answers": int.from_bytes(reply[6:8], "big")}


def api_query(controller, host):
    with closing(http.client.HTTPConnection(LOOPBACK, controller, timeout=8)) as connection:
        connection.request("GET", f"/dns/query?name={host}", headers={"Authorization": f"Bearer {SECRET}"})
        response = connection.getresponse()
        body = json.loads(response.read())
    message = re.sub(r"127\.0\.0\.1:\d+", "<address>", body.get("message", ""))
    return {"status": response.status, "rcode": body.get("Status"), "message": TIMEOUT.sub("<timeout>", message)}


def host_lines(directory, host, ports):
    """涉及该域名的日志行，按集合比较。"""
    lines = set()
    for level, message in LINE.findall((directory / "proxy.log").read_text(encoding="utf-8", errors="replace")):
        message = json.loads(f'"{message}"')
        if host in message and "cache hit" not in message:
            for name, port in ports.items():
                message = re.sub(rf":{port}\b", f":<{name}>", message)
            message = TIMEOUT.sub("<timeout>", message)
            lines.add(f"{level} " + re.sub(r"(127\.0\.0\.\d+|\]):\d+", r"\1:<port>", message))
    return sorted(lines)


def settled(directory, host, ports, wanted, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        lines = host_lines(directory, host, ports)
        if any(line.startswith(wanted) for line in lines):
            break
        time.sleep(0.05)
    time.sleep(0.2)
    return host_lines(directory, host, ports)


def exercise(binary):
    from run import running_service

    results = {}
    with upstream() as (server, closer, received):
        refused, = available_ports(1, udp=True)
        udp = f"udp://{LOOPBACK}:{server}"
        for group, nameservers, ipv6, labels in (
            ("v4", [udp], False, ("nx", "servfail", "refused", "formerr", "empty", "six", "garbage", "silent", "wrongid")),
            ("v6", [udp], True, ("nx", "servfail", "empty")),
            ("closed-udp", [f"udp://{LOOPBACK}:{refused}"], False, ("any",)),
            ("closed-tcp", [f"tcp://{LOOPBACK}:{refused}"], False, ("any",)),
            ("eof-tcp", [f"tcp://{LOOPBACK}:{closer}"], False, ("any",)),
            ("rcode", ["rcode://refused"], False, ("any",)),
            ("rcode-nx", ["rcode://name_error"], False, ("any",)),
        ):
            mixed, controller, listen = available_ports(3, udp=True)
            ports = {"upstream": server, "refused": refused, "closer": closer}
            config = {
                "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "log-level": "debug", "ipv6": ipv6,
                "dns": {
                    "enable": True, "listen": f"{LOOPBACK}:{listen}", "ipv6": ipv6, "use-system-hosts": False,
                    "nameserver": nameservers,
                },
                "proxies": [{"name": "dns-out", "type": "dns"}],
                "rules": ["DST-PORT,53,dns-out", "NETWORK,udp,DIRECT", "DOMAIN-KEYWORD,plain,DIRECT", "IP-CIDR,192.0.2.1/32,REJECT", "MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(config), mixed) as directory:
                directory = Path(directory)
                wait_for_controller(controller)
                time.sleep(1)  # 固定版在监听之后才应用日志级别与 DNS。
                for label in labels:
                    key = f"{group}-{label}"
                    host = f"{label}.listener.test"
                    reply = query(listen, host)
                    log = settled(directory, host, ports, "", 0.3)
                    results[f"{key}-listener"] = {"reply": reply, "log": log, "queries": sum(encoded(host) in item for item in received)}
                    results[f"{key}-api"] = api_query(controller, f"{label}.api.test")
                    host = f"{label}.hijack.test"
                    with socket.socket(type=socket.SOCK_DGRAM) as client:
                        client.settimeout(8)
                        client.sendto(
                            b"\0\0\0\x01\xc0\0\x02\x05\0\x35" + QUERY + encoded(host) + b"\0\x01\0\x01", (LOOPBACK, mixed),
                        )
                        reply = client.recv(4096)[10:]
                    log = [line for line in settled(directory, host, ports, "", 0.3) if "error" in line or "failed" in line]
                    results[f"{key}-hijack"] = {"rcode": reply[3] & 15, "log": log}
                    for kind in ("plain", "ruled"):
                        host = f"{label}.{kind}.test"
                        with socket.create_connection((LOOPBACK, mixed), timeout=5) as client:
                            client.sendall(b"\x05\x01\x00")
                            client.recv(2)
                            client.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + b"\0\x50")
                            results[f"{key}-tcp-{kind}"] = settled(directory, host, ports, "warning [TCP]")
                    host = f"{label}.packet.test"
                    with socket.socket(type=socket.SOCK_DGRAM) as client:
                        client.sendto(b"\0\0\0\x03" + bytes([len(host)]) + host.encode() + b"\0\x50x", (LOOPBACK, mixed))
                        results[f"{key}-udp"] = settled(directory, host, ports, "warning [UDP]")
    results.update(exercise_retries(binary))
    return results


def exercise_retries(binary):
    """每次拨号尝试失败各记一条告警：同时发起全部连接，等重试用尽后统计条数。"""
    from run import running_service

    with upstream() as (server, closer, _):
        mixed, controller, refused = available_ports(3, udp=True)
        node = {"server": LOOPBACK, "port": refused, "udp": True}
        shadowsocks = {**node, "type": "ss", "cipher": "aes-128-gcm", "password": "test"}
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "log-level": "debug", "ipv6": False,
            "dns": {
                "enable": True, "ipv6": False, "use-system-hosts": False,
                "nameserver": [f"udp://{LOOPBACK}:{server}"],
            },
            "proxies": [
                {**shadowsocks, "name": "closed"},
                {**node, "name": "socks", "type": "socks5"},
                {**shadowsocks, "name": "lost", "server": "servfail.node.test"},
                {**shadowsocks, "name": "missing", "server": "nx.node.test"},
                {"name": "named", "type": "direct", "udp": True},
            ],
            "proxy-groups": [
                {"name": "auto", "type": "fallback", "proxies": ["closed"], "url": f"http://{LOOPBACK}:{closer}/", "lazy": True},
                {"name": "auto-missing", "type": "fallback", "proxies": ["missing"], "url": f"http://{LOOPBACK}:{closer}/", "lazy": True},
            ],
            "rules": [
                *(f"DOMAIN-SUFFIX,{name}.test,{name}" for name in ("closed", "socks", "lost", "missing", "named", "auto", "auto-missing")),
                "MATCH,DIRECT",
            ],
        }
        targets = {
            "direct-refused": (LOOPBACK, refused), "direct-servfail": ("servfail.direct.test", 80), "direct-nx": ("nx.direct.test", 80),
            "direct-garbage": ("garbage.direct.test", 80), "named-servfail": ("servfail.named.test", 80), "named-nx": ("nx.named.test", 80),
            **{name: (f"ok.{name}.test", 80) for name in ("closed", "socks", "lost", "missing", "auto", "auto-missing")},
        }
        with running_service(binary, json.dumps(config), mixed) as directory:
            wait_for_controller(controller)
            time.sleep(1)
            clients = []
            for host, port in targets.values():
                target = b"\x03" + bytes([len(host)]) + host.encode() + struct.pack("!H", port)
                stream = socket.create_connection((LOOPBACK, mixed), timeout=5)
                clients.append(stream)
                stream.sendall(b"\x05\x01\x00")
                stream.recv(2)
                stream.sendall(b"\x05\x01\x00" + target)
                packet = socket.socket(type=socket.SOCK_DGRAM)
                clients.append(packet)
                packet.sendto(b"\0\0\0" + target + b"x", (LOOPBACK, mixed))
            time.sleep(8)
            for client in clients:
                client.close()
            log = (Path(directory) / "proxy.log").read_text(encoding="utf-8", errors="replace")
            messages = [json.loads(f'"{message}"') for level, message in LINE.findall(log) if level == "warning"]
            results = {}
            for name, (host, port) in targets.items():
                for network in ("TCP", "UDP"):
                    lines = [m for m in messages if m.startswith(f"[{network}] dial") and f"--> {host}:{port} error" in m]
                    texts = {re.sub(r"(?:127\.0\.0\.1|\w+\.node\.test):\d+", "<address>", line) for line in lines}
                    results[f"retry-{name}-{network.lower()}"] = {"attempts": len(lines), "log": sorted(texts)}
            return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite dns_failure_log_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference)
            if args.update:
                again = exercise(reference)
                unstable = {key: (observed[key], again[key]) for key in observed if observed[key] != again[key]}
                assert not unstable, unstable
                EXPECTED.write_text(json.dumps(observed, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            else:
                print(json.dumps(observed, indent=1, ensure_ascii=False))
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}:\n  expected {json.dumps(expected.get(key))}\n  got      {json.dumps(actual.get(key))}")
            print(f"dns-failure-log: {len(expected) - len(failures)}/{len(expected)} cases passed")
            if failures:
                raise SystemExit(1)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
