"""fake-ip 模式下真实地址的反查映射与默认 `fake-ip-filter`，与固定版对比。

fake-ip 模式里，`fake-ip-filter` 命中的域名得到真实地址，DNS 服务记下“地址→域名”的映射，之后连向该地址的
连接按域名匹配规则。固定版 v1.19.35 起 `dns.fake-ip-disable-mapping: true` 不再记录这类映射，连接只能按地址
匹配；`hosts` 的映射不受影响。默认 `fake-ip-filter` 从拼错的 `msftnsci.com` 改为 `dns.msftncsi.com`、
`www.msftncsi.com` 和 `www.msftconnecttest.com`。

固定版只为全局单播地址记录映射，用例让回环 DNS 上游返回 TEST-NET 地址，经 `dns.listen` 查询后通过 HTTP 代理
连向该地址：`DOMAIN` 规则命中时交给记录 CONNECT 请求行的 HTTP 代理节点，否则 `REJECT`。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, request  # noqa: E402
from dns_cases import dns_query, dns_upstream, upstream_response  # noqa: E402
from proxy_leniency_cases import ConnectRecorder  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "fake_ip_mapping_expected.json"
ANSWERS = {
    ("mapped.test.", 1): ("203.0.113.60", 120),
    ("dns.msftncsi.com.", 1): ("203.0.113.50", 120),
    ("www.msftncsi.com.", 1): ("203.0.113.51", 120),
    ("www.msftconnecttest.com.", 1): ("203.0.113.52", 120),
    ("dns.msftnsci.com.", 1): ("203.0.113.53", 120),
}


def respond(packet, queries, protocol):
    return upstream_response(packet, queries, protocol, ANSWERS)


def relayed(proxy, recorder, address):
    """Sends CONNECT for `address` and returns the request line the recorder saw, if any."""
    before = len(recorder.lines)
    with socket.create_connection((LOOPBACK, proxy), timeout=5) as client:
        client.sendall(f"CONNECT {address}:80 HTTP/1.1\r\nHost: {address}:80\r\n\r\n".encode())
        try:
            client.recv(4096)
        except OSError:
            pass
    deadline = time.monotonic() + 2
    while len(recorder.lines) == before and time.monotonic() < deadline:
        time.sleep(0.02)
    return recorder.lines[before] if len(recorder.lines) > before else None


def summary(reply):
    return [[answer[1], answer[4]] for answer in reply["answers"]]


def routed_via(proxy, recorders, ip):
    """CONNECT 可能先收到成功响应。等上游实际收到请求再检查命中的分流规则。"""
    start = {name: len(recorder.lines) for name, recorder in recorders.items()}
    address = f"[{ip}]" if ":" in ip else ip
    with socket.create_connection((LOOPBACK, proxy), timeout=5) as client:
        client.sendall(f"CONNECT {address}:80 HTTP/1.1\r\nHost: {address}:80\r\n\r\n".encode())
        with client.makefile("rb") as stream:
            status = stream.readline(1024)
            if b" 200 " not in status:
                raise RuntimeError(f"CONNECT to {ip} returned {status!r}")
            client.sendall(b"probe")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                seen = [name for name, recorder in recorders.items() if len(recorder.lines) > start[name]]
                if len(seen) == 1:
                    return seen[0]
                if seen:
                    raise RuntimeError(f"Multiple routes for {ip}: {seen}")
                time.sleep(0.005)
    raise TimeoutError(f"No route for {ip}")


def mapping_lifetime(binary):
    """DNS 应答的 TTL、真实地址反查和 fake-IP 池各有独立的生命周期。"""
    from run import running_process

    def capacity_ip(index):
        return f"10.88.{index // 256}.{index % 256}"

    addresses = ("203.0.113.60", "2001:db8::60", "203.0.113.62", "203.0.113.63")
    answers = {
        ("short.test.", 1): (addresses[0], 1), ("short.test.", 28): (addresses[1], 1),
        ("other.test.", 1): (addresses[0], 60), ("other.test.", 28): (addresses[1], 60),
        ("zero.test.", 1): (addresses[2], 0), ("later.test.", 1): (addresses[3], 1),
    }
    answers.update({(f"n{i}.capacity.test.", 1): (capacity_ip(i), 600) for i in range(4098)})

    def reply(packet, queries, protocol):
        return upstream_response(packet, queries, protocol, answers)

    results = {}
    with ConnectRecorder(accept=True) as short, ConnectRecorder(accept=True) as other, \
            ConnectRecorder(accept=True) as plain, dns_upstream(reply) as upstream:
        recorders = {"Short": short, "Other": other, "Plain": plain}
        proxy, dns, api = available_ports(3)
        base = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "log-level": "silent", "ipv6": True,
            "proxies": [{"name": name, "type": "http", "server": LOOPBACK, "port": recorder.port}
                        for name, recorder in recorders.items()],
            "hosts": {"local.test": "203.0.113.70"},
            "rules": ["DOMAIN-SUFFIX,capacity.test,Short", "DOMAIN,local.test,Other",
                      "DOMAIN,short.test,Short", "DOMAIN,other.test,Other", "DOMAIN,zero.test,Short",
                      "DOMAIN,later.test,Short", "MATCH,Plain"],
        }

        def config(mode, *, enabled=True, disable=False):
            return json.dumps(base | {"dns": {
                "enable": enabled, "listen": f"{LOOPBACK}:{dns}", "ipv6": True, "use-system-hosts": False,
                "enhanced-mode": mode, "fake-ip-disable-mapping": disable, "fake-ip-filter": ["+.test"],
                "nameserver": [f"udp://{LOOPBACK}:{upstream.server_address[1]}"],
            }})

        def inspect(label, targets=addresses):
            results[label] = [routed_via(proxy, recorders, ip) for ip in targets]

        def query(label, name):
            for kind in ("A", "AAAA") if name in ("short", "other") else ("A",):
                answer = dns_query(dns, name + ".test.", kind)
                results[label + "-" + kind] = [a[4] for a in answer["answers"]]

        def reload(mode, **kwargs):
            payload = {"payload": config(mode, **kwargs)}
            reply = request(api, "/configs?force=true", "PUT", value=payload)
            if reply["status"] != 204:
                raise RuntimeError(reply)
            wait_for_controller(api)

        def insert(index):
            result = dns_query(dns, f"n{index}.capacity.test.", "A")
            if [a[4] for a in result["answers"]] != [capacity_ip(index)]:
                raise RuntimeError(f"Invalid address at {index}: {result}")

        with running_process(binary, config("redir-host"), proxy):
            wait_for_controller(api)
            inspect("start")
            query("initial", "short")
            query("zero", "zero")
            inspect("before-expiry")
            time.sleep(2.1)
            inspect("expired")
            query("later", "later")
            reload("redir-host")
            inspect("reloaded")
            time.sleep(1.5)
            inspect("expired-reload")
            for which in ("dns", "fakeip"):
                status = request(api, f"/cache/{which}/flush", "POST")["status"]
                if status != 204:
                    raise RuntimeError(f"Flush {which} returned {status}")
                inspect("flush-" + which)
            query("other", "other")
            inspect("replacement")
            reload("fake-ip")
            inspect("fake-ip")
            reload("fake-ip", disable=True)
            inspect("disabled")
            query("disabled-short", "short")
            inspect("disabled-query")
            reload("redir-host", enabled=False)
            inspect("dns-off")
            reload("redir-host")
            inspect("dns-on")
            query("local", "local")
            inspect("hosts-start", ["203.0.113.70"])
            time.sleep(11)
            inspect("hosts-after-ttl", ["203.0.113.70"])
            # 先清空反查表。填满后读取第 0 条，依次淘汰第 1、2 条，第二次插入跨一次重载。
            reload("redir-host", enabled=False)
            reload("redir-host")
            for index in range(4096):
                insert(index)
            inspect("capacity-touch", [capacity_ip(0)])
            insert(4096)
            inspect("capacity-first", map(capacity_ip, (0, 1, 4096)))
            reload("redir-host")
            insert(4097)
            inspect("capacity-next", map(capacity_ip, (2, 3, 0, 4096, 4097)))
    return {"lifetime-" + key: value for key, value in results.items()}


def exercise(binary):
    from run import running_process

    results = {}
    # 这里只观测 CONNECT 目标。拒绝会触发拨号重试，延迟到达的请求可能被下一项误收。
    with ConnectRecorder(accept=True) as recorder, dns_upstream(respond) as upstream, stream_origin() as ready:
        nameserver = f"udp://{LOOPBACK}:{upstream.server_address[1]}"
        for label, extra in (
            ("default", {}),
            ("disabled", {"fake-ip-disable-mapping": True}),
            ("disabled-redir-host", {"fake-ip-disable-mapping": True, "enhanced-mode": "redir-host"}),
        ):
            proxy, dns_port = available_ports(2, udp=True)
            dns = {
                "enable": True, "listen": f"{LOOPBACK}:{dns_port}", "ipv6": False,
                "use-system-hosts": False, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16", "nameserver": [nameserver],
            } | extra
            if label != "default":
                dns["fake-ip-filter"] = ["mapped.test"]
            config = {
                "mixed-port": proxy, "log-level": "silent", "dns": dns,
                "hosts": {"hosted.test": "203.0.113.61"},
                "proxies": [{"name": "Recorder", "type": "http", "server": LOOPBACK, "port": recorder.port}],
                "rules": [f"DST-PORT,{ready},DIRECT", "DOMAIN,mapped.test,Recorder",
                          "DOMAIN,hosted.test,Recorder", "MATCH,REJECT"],
            }
            with running_process(binary, json.dumps(config), proxy):
                wait_for_stream(proxy, ready)
                if label == "default":
                    for name in ("dns.msftncsi.com.", "www.msftncsi.com.", "www.msftconnecttest.com.",
                                 "dns.msftnsci.com."):
                        reply = summary(dns_query(dns_port, name, "A"))
                        results[f"default-filter-{name.rstrip('.')}"] = [
                            [kind, "fake" if value.startswith("198.18.") else value] for kind, value in reply
                        ]
                    continue
                results[f"{label}-answer"] = summary(dns_query(dns_port, "mapped.test.", "A"))
                results[f"{label}-mapped-relay"] = relayed(proxy, recorder, "203.0.113.60")
                results[f"{label}-hosts-answer"] = summary(dns_query(dns_port, "hosted.test.", "A"))
                results[f"{label}-hosts-relay"] = relayed(proxy, recorder, "203.0.113.61")
    results.update(mapping_lifetime(binary))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite fake_ip_mapping_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {json.dumps(expected.get(key))}")
                print(f"{' ' * len(key)}  got {json.dumps(actual.get(key))}")
            if failures:
                raise SystemExit(1)
            print(f"fake-ip-mapping: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
