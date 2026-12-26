from collections import Counter
from contextlib import contextmanager
import errno
import json
import re
import socket
import socketserver
import struct
import threading
import time


LOOPBACK = "127.0.0.1"
TIMEOUT = 5
RECORD_TYPES = {"A": 1, "CNAME": 5, "AAAA": 28, "HTTPS": 65}
FIXTURE = {
    ("forward.test.", 1): ("203.0.113.7", 120),
    ("forward.test.", 28): ("2001:db8::7", 90),
    ("forward.test.", 5): ("canonical.test.", 60),
    ("canonical.test.", 1): ("203.0.113.8", 110),
    ("cache.test.", 1): ("203.0.113.9", 30),
    ("truncated.test.", 1): ("203.0.113.10", 100),
    ("dial.test.", 1): (LOOPBACK, 120),
    ("dial-v6.test.", 28): ("::1", 120),
    ("resolve-rule.test.", 1): (LOOPBACK, 120),
    ("no-resolve.test.", 1): (LOOPBACK, 120),
    ("real.filter.test.", 1): ("203.0.113.11", 120),
}


def wire_name(name):
    labels = [label.encode("ascii") for label in name.rstrip(".").split(".")]
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


def read_name(packet, offset):
    labels = []
    end = None
    while packet[offset]:
        size = packet[offset]
        if size & 0xc0 == 0xc0:
            pointer = struct.unpack_from("!H", packet, offset)[0] & 0x3fff
            if pointer >= offset:
                raise ValueError("DNS compression pointer must refer to an earlier name")
            if end is None:
                end = offset + 2
            offset = pointer
        else:
            labels.append(packet[offset + 1:offset + size + 1].decode("ascii"))
            offset += size + 1
    return ".".join(labels) + ".", end if end is not None else offset + 1


def upstream_response(packet, queries, protocol, answers=FIXTURE):
    identifier, _, questions, _, _, _ = struct.unpack_from("!6H", packet)
    assert questions == 1
    name, offset = read_name(packet, 12)
    qtype, qclass = struct.unpack_from("!HH", packet, offset)
    key = (name.lower(), qtype)
    queries[(protocol, *key)] += 1
    if protocol == "udp" and name == "truncated.test.":
        return struct.pack("!6H", identifier, 0x8380, 1, 0, 0, 0) + packet[12:offset + 4]
    answer = answers.get(key)
    if answer:
        value, ttl = answer
        if qtype == 5:
            data = wire_name(value)
        elif qtype == 65:
            data = value
        else:
            family = socket.AF_INET6 if qtype == 28 else socket.AF_INET
            data = socket.inet_pton(family, value)
        record = b"\xc0\x0c" + struct.pack("!HHIH", qtype, qclass, ttl, len(data)) + data
    else:
        record = b""
    header = struct.pack("!6H", identifier, 0x8180 if answer else 0x8183, 1, bool(record), 0, 0)
    return header + packet[12:offset + 4] + record


class UdpUpstream(socketserver.BaseRequestHandler):
    def handle(self):
        packet, transport = self.request
        response = self.server.respond(packet, self.server.queries, "udp")
        if response is not None:
            transport.sendto(response, self.client_address)


class TcpUpstream(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        respond = getattr(self.server, "respond", upstream_response)
        try:
            while size := self.rfile.read(2):
                length, = struct.unpack("!H", size)
                response = respond(self.rfile.read(length), self.server.queries, "tcp")
                self.wfile.write(struct.pack("!H", len(response)) + response)
        except (BrokenPipeError, ConnectionResetError):
            pass


@contextmanager
def dns_upstream(respond=upstream_response, *, udp_server=socketserver.UDPServer):
    for attempt in range(10):
        with socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpUpstream) as tcp:
            try:
                udp = udp_server(tcp.server_address, UdpUpstream)
            except OSError as error:
                if error.errno != errno.EADDRINUSE or attempt == 9:
                    raise
                continue
            with udp:
                tcp.daemon_threads = True
                udp.queries = tcp.queries = Counter()
                udp.respond = tcp.respond = respond
                threads = [
                    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
                    for server in (udp, tcp)
                ]
                for thread in threads:
                    thread.start()
                try:
                    yield udp
                finally:
                    for server in (udp, tcp):
                        server.shutdown()
                    for thread in threads:
                        thread.join()
            return


def upstream_config(upstream, transport="udp"):
    return f"  nameserver: ['{transport}://{LOOPBACK}:{upstream.server_address[1]}']\n"


def dns_query(port, name, kind, protocol="udp", identifier=0x1357, edns=False, *, timeout=TIMEOUT, address=LOOPBACK):
    qtype = RECORD_TYPES[kind] if isinstance(kind, str) else kind
    packet = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, int(edns))
    packet += wire_name(name) + struct.pack("!HH", qtype, 1)
    if edns:
        packet += b"\x00" + struct.pack("!HHIH", 41, 1500, 0x8000, 0)
    if protocol == "tcp":
        with socket.create_connection((address, port), timeout=timeout) as client:
            client.sendall(struct.pack("!H", len(packet)) + packet)
            with client.makefile("rb") as stream:
                length, = struct.unpack("!H", stream.read(2))
                response = stream.read(length)
    else:
        deadline = time.monotonic() + timeout
        while True:
            family = socket.AF_INET6 if ':' in address else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as client:
                client.settimeout(timeout)
                client.connect((address, port))
                try:
                    client.send(packet)
                    response = client.recv(65535)
                    break
                except ConnectionRefusedError:
                    if time.monotonic() >= deadline:
                        raise
            time.sleep(0.02)

    return decode_dns_reply(response, name, kind, identifier, edns=edns)


def decode_dns_reply(response, name, kind, identifier, *, edns=False):
    qtype = RECORD_TYPES[kind] if isinstance(kind, str) else kind
    reply_id, flags, question_count, answer_count, authority_count, additional_count = (
        struct.unpack_from("!6H", response)
    )
    assert reply_id == identifier and question_count == 1
    question, offset = read_name(response, 12)
    assert question == name and struct.unpack_from("!HH", response, offset) == (qtype, 1)
    offset += 4
    answers = []
    opt = None
    for index in range(answer_count + authority_count + additional_count):
        owner, offset = read_name(response, offset)
        record_type, record_class, ttl, size = struct.unpack_from("!HHIH", response, offset)
        offset += 10
        data = response[offset:offset + size]
        if record_type == 5:
            value, _ = read_name(response, offset)
        elif record_type in (1, 28):
            family = socket.AF_INET6 if record_type == 28 else socket.AF_INET
            value = socket.inet_ntop(family, data)
        else:
            value = data.hex()
        if index < answer_count:
            answers.append([owner, record_type, record_class, ttl, value])
        if edns and record_type == 41:
            opt = [record_class, bool(ttl & 0x8000), size]
        offset += size
    result = {"flags": f"{flags:04x}", "answers": answers}
    if edns:
        result["edns"] = opt
    return result


@contextmanager
def dns_config(upstream, ipv6, hosts="", settings="", transport="udp"):
    for attempt in range(10):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((LOOPBACK, 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind((LOOPBACK, port))
            except OSError as error:
                if error.errno != errno.EADDRINUSE or attempt == 9:
                    raise
                continue
            break
    config = (
        f"{hosts}dns:\n  enable: true\n  listen: '{LOOPBACK}:{port}'\n"
        f"  ipv6: {str(ipv6).lower()}\n  use-system-hosts: false\n"
        f"{upstream_config(upstream, transport)}{settings}"
    )
    yield config, port


@contextmanager
def running_dns(binary, upstream, running_service, ipv6, hosts="", settings="", transport="udp"):
    with dns_config(upstream, ipv6, hosts, settings, transport) as (config, port):
        with running_service(binary, config, port):
            yield port


def exercise_named_plain_upstream(binary, running_service, check_config):
    """UDP and TCP upstreams named by host, resolved through default-nameserver or hosts."""
    results = {}
    for name, server in (
        ("udp", "dial.test:53"),
        ("tcp", "tcp://dial.test"),
        ("empty-label", "udp://a..b:53"),
        ("bracket", "udp://[dial.test]:53"),
    ):
        config = {"dns": {"enable": True, "nameserver": [server]}}
        results[f"dns-named-plain-config-{name}"] = check_config(binary, json.dumps(config))
    for name, value in (("named", "udp://dial.test:53"), ("rcode", "rcode://success")):
        config = {"dns": {"enable": True, "nameserver": ["127.0.0.1"], "default-nameserver": [value]}}
        results[f"dns-named-plain-bootstrap-{name}"] = check_config(binary, json.dumps(config))
    with dns_upstream() as upstream:
        port = upstream.server_address[1]
        for name, server, hosts, protocol in (
            ("udp", f"udp://dial.test:{port}", "", "udp"),
            ("tcp", f"tcp://dial.test:{port}", "", "udp"),
            ("udp-truncated", f"udp://dial.test:{port}", "", "udp"),
            ("hosts", f"udp://named.test:{port}", "hosts:\n  named.test: 127.0.0.1\n", "udp"),
            ("missing", f"udp://missing.test:{port}", "", "udp"),
        ):
            query = "truncated.test." if name == "udp-truncated" else "forward.test."
            before = Counter(upstream.queries)
            settings = (
                f"  default-nameserver: ['udp://{LOOPBACK}:{port}']\n"
            )
            with dns_config(upstream, False, hosts, settings) as (config, listen):
                config = config.replace(f"udp://{LOOPBACK}:{port}']\n  default", f"{server}']\n  default", 1)
                with running_service(binary, config, listen):
                    response = dns_query(listen, query, "A", protocol)
            # 重试次数随时序变化，只比较收到过哪些查询。
            delta = [
                "/".join(map(str, key)) for key in sorted(upstream.queries)
                if upstream.queries[key] != before[key]
            ]
            results[f"dns-named-plain-{name}"] = {"response": response, "upstream-queries": delta}
    return results


DNS_DEBUG = re.compile(r'level=debug msg="(\[DNS\][^"]*)"')


def exercise_dns_debug_log(binary, running_service):
    """mihomo 的上游查询、应答摘要、缓存命中与截断重试调试日志。并发查询的先后不固定，按集合比较。"""
    results = {}

    def respond(packet, queries, protocol):
        name, offset = read_name(packet, 12)
        if name == "servfail.test.":
            return packet[:2] + struct.pack("!5H", 0x8182, 1, 0, 0, 0) + packet[12:offset + 4]
        return upstream_response(packet, queries, protocol)

    with dns_upstream(respond) as upstream:
        port = upstream.server_address[1]
        settings = f"  default-nameserver: ['{LOOPBACK}:{port}']\n"
        plans = (
            (f"udp://{LOOPBACK}:{port}", (
                ("a", "forward.test.", "A", "udp"),
                ("a-cached", "forward.test.", "A", "udp"),
                ("aaaa", "Forward.Test.", "AAAA", "udp"),
                ("https", "forward.test.", "HTTPS", "tcp"),
                ("truncated", "truncated.test.", "A", "udp"),
                ("servfail", "servfail.test.", "A", "udp"),
                ("type0", "forward.test.", 0, "udp"),
                ("type23", "forward.test.", 23, "udp"),
                ("type65535", "forward.test.", 65535, "udp"),
                ("type128", "forward.test.", 128, "udp"),
                ("type261", "forward.test.", 261, "udp"),
                ("type65280", "forward.test.", 65280, "udp"),
                ("acme", "_acme-challenge.forward.test.", 16, "udp"),
                ("acme-again", "_acme-challenge.forward.test.", 16, "udp"),
            )),
            (f"tcp://{LOOPBACK}:{port}", (("tcp", "forward.test.", "A", "udp"),)),
            (f"udp://dial.test:{port}", (
                ("named", "forward.test.", "A", "udp"),
                ("named-again", "forward.test.", "AAAA", "udp"),
                ("named-truncated", "truncated.test.", "A", "udp"),
            )),
        )
        for server, steps in plans:
            with dns_config(upstream, True, "log-level: debug\n", settings) as (config, listen):
                config = re.sub(r"  nameserver: \[[^\n]*\]\n", f"  nameserver: ['{server}']\n", config, count=1)
                with running_service(binary, config, listen) as directory:
                    log = directory / "proxy.log"
                    for label, name, kind, protocol in steps:
                        before = len(log.read_text(encoding="utf-8", errors="replace"))
                        dns_query(listen, name, kind, protocol)
                        time.sleep(0.5)
                        lines = DNS_DEBUG.findall(log.read_text(encoding="utf-8", errors="replace")[before:])
                        results[f"dns-debug-log-{label}"] = sorted({
                            re.sub(r"expire at \d{4}-\d\d-\d\d \d\d:\d\d:\d\d$", "expire at <time>",
                                   json.loads(f'"{line}"').replace(str(port), "<port>"))
                            for line in lines
                        })
    return results


def exercise_dns_stale(binary, running_service):
    name = "stale-cache.invalid."
    key = (name, 1)
    records = {key: ("203.0.113.31", 1)}
    refreshing = threading.Event()
    duplicate = threading.Event()
    released = threading.Event()

    def respond(packet, queries, protocol):
        reply = upstream_response(packet, queries, protocol, records)
        if records[key][0] == "203.0.113.32":
            if queries[("udp", *key)] > 2:
                duplicate.set()
            refreshing.set()
            released.wait(TIMEOUT)
        return reply

    # A serial UDP server cannot count a second refresh while the first one
    # is blocked. Let all refresh tasks join before replying to the first.
    with dns_upstream(respond, udp_server=socketserver.ThreadingUDPServer) as upstream:
        with running_dns(binary, upstream, running_service, False) as port:
            first = dns_query(port, name, "A")
            time.sleep(1.2)
            try:
                records[key] = ("203.0.113.32", 30)
                stale = dns_query(port, name, "A", timeout=2)
                assert refreshing.wait(TIMEOUT), "stale response did not refresh upstream"
                stale_tcp = dns_query(port, name, "A", "tcp", identifier=0x2345, timeout=2)
                stale_udp = dns_query(port, name, "A", identifier=0x3456, timeout=2)
                duplicate.wait(0.15)
                while_blocked = upstream.queries[("udp", *key)]
            finally:
                released.set()
            time.sleep(0.15)
            deadline = time.monotonic() + TIMEOUT
            while True:
                updated = dns_query(port, name, "A")
                if updated["answers"] and updated["answers"][0][-1] == "203.0.113.32":
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError(f"refresh did not update cache: {updated}")
                time.sleep(0.02)
            return {
                "dns-stale-original": first,
                "dns-stale-expired-udp": stale,
                "dns-stale-expired-tcp": stale_tcp,
                "dns-stale-expired-concurrent": stale_udp,
                "dns-stale-queries-during-refresh": while_blocked,
                "dns-stale-updated-address": updated["answers"][0][-1],
                "dns-stale-updated-ttl": 1 < updated["answers"][0][-2] <= 30,
                "dns-stale-total-upstream-queries": upstream.queries[("udp", *key)],
            }


def exercise_dns_rcode(binary, upstream, running_service, check_config):
    address = f"udp://{LOOPBACK}:{upstream.server_address[1]}"
    codes = ("success", "format_error", "server_failure", "name_error", "not_implemented", "refused")
    scenarios = [
        (code, [f"rcode://{code}"], {}) for code in codes
    ] + [
        ("precedence", [address, "rcode://refused", "rcode://name_error"], {}),
        ("policy", [address], {"nameserver-policy": {"forward.test": "rcode://name_error"}}),
        (
            "primary-with-fallback",
            ["rcode://name_error"],
            {"fallback": [address], "fallback-filter": {"geoip": False}},
        ),
        (
            "fallback-domain",
            [address],
            {
                "fallback": ["rcode://refused"],
                "fallback-filter": {"geoip": False, "domain": ["forward.test"]},
            },
        ),
    ]
    results = {}
    for name, nameservers, settings in scenarios:
        with dns_config(upstream, True) as (_, port):
            config = {
                "enable": True,
                "listen": f"{LOOPBACK}:{port}",
                "ipv6": True,
                "use-system-hosts": False,
                "nameserver": nameservers,
                **settings,
            }
            key = ("udp", "forward.test.", 1)
            before = upstream.queries[key]
            with running_service(binary, json.dumps({"dns": config}), port):
                entry = {"udp": dns_query(port, "forward.test.", "A")}
                if name in codes:
                    entry["tcp-edns"] = dns_query(port, "forward.test.", "A", "tcp", edns=True)
            entry["upstream-used"] = upstream.queries[key] > before
            results[f"dns-rcode-{name}"] = entry
    for label, settings in (
        ("unknown", {"nameserver": ["rcode://unknown"]}),
        ("empty", {"nameserver": ["rcode://"]}),
        ("port", {"nameserver": ["rcode://refused:53"]}),
        ("bootstrap", {"default-nameserver": ["rcode://success"]}),
    ):
        config = {"enable": True, "nameserver": [address], **settings}
        results[f"dns-rcode-config-{label}"] = check_config(binary, json.dumps({"dns": config}))
    return results


def exercise_dns(binary, upstream, running_service, check_config):
    hosts = """hosts:
  'hosts.test': ['192.0.2.1', '2001:db8::1']
  'alias.test': canonical.test
  'static-alias.test': hosts.test
  'chain.test': static-alias.test
"""
    results = {
        "config-dns-disabled": check_config(binary, "dns: { enable: false }\n"),
        "config-dns-default-nameserver": check_config(binary, "dns: { enable: true }\n"),
        "config-dns-default-nameserver-custom-bootstrap": check_config(
            binary, "dns: { enable: true, default-nameserver: ['127.0.0.1'] }\n"
        ),
        "config-dns-null-nameserver": check_config(
            binary, "dns: { enable: true, nameserver: null }\n"
        ),
        "config-dns-empty-nameserver": check_config(binary, "dns: { enable: true, nameserver: [] }\n"),
    }
    with running_dns(binary, upstream, running_service, ipv6=True, hosts=hosts) as port:
        for label, name, kind, protocol in (
            ("forward-udp", "forward.test.", "A", "udp"),
            ("forward-tcp", "forward.test.", "AAAA", "tcp"),
            ("forward-cname", "forward.test.", "CNAME", "udp"),
            ("upstream-truncated", "truncated.test.", "A", "udp"),
            ("nxdomain", "missing.test.", "A", "udp"),
            ("hosts-a", "hosts.test.", "A", "udp"),
            ("hosts-aaaa", "hosts.test.", "AAAA", "tcp"),
            ("hosts-alias", "alias.test.", "A", "udp"),
            ("hosts-cname", "alias.test.", "CNAME", "udp"),
            ("hosts-chain", "chain.test.", "A", "udp"),
        ):
            results[f"dns-{label}"] = dns_query(port, name, kind, protocol)
        first = dns_query(port, "cache.test.", "A")
        time.sleep(1.1)
        second = dns_query(port, "cache.test.", "A", "tcp", identifier=0x2468)
        ttl = second["answers"][0][3]
        second["answers"][0][3] = first["answers"][0][3]
        results["dns-cache"] = {
            "same-answer": first == second,
            "ttl-decreased": 0 < ttl < first["answers"][0][3],
            "upstream-queries": upstream.queries[("udp", "cache.test.", 1)],
        }
        results["dns-edns"] = dns_query(port, "hosts.test.", "A", edns=True)
    with running_dns(binary, upstream, running_service, ipv6=False, hosts=hosts) as port:
        results["dns-ipv6-off"] = dns_query(port, "forward.test.", "AAAA")
        results["dns-ipv6-off-hosts"] = dns_query(port, "hosts.test.", "AAAA")
    with running_dns(
        binary, upstream, running_service, ipv6=True, hosts=hosts,
        settings="  use-hosts: false\n", transport="tcp"
    ) as port:
        results["dns-upstream-tcp"] = dns_query(port, "forward.test.", "A")
        results["dns-hosts-disabled"] = dns_query(port, "hosts.test.", "A")
    results["dns-upstream-queries"] = {
        f"{protocol}/{name}/{qtype}": count
        for (protocol, name, qtype), count in sorted(upstream.queries.items())
    }
    return results


def exercise_fake_dns(binary, upstream, running_service, check_config):
    settings = (
        "  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/29\n"
        "  fake-ip-range6: 'fd00::1/125'\n  fake-ip-ttl: 7\n"
        "  fake-ip-filter: ['+.filter.test']\n"
    )
    results = {
        "config-fake-ip-small-range": check_config(
            binary, f"dns:\n  enable: true\n{upstream_config(upstream)}"
            "  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/30\n"
        ),
    }
    with running_dns(binary, upstream, running_service, ipv6=True, settings=settings) as port:
        for label, name, kind in (
            ("first", "first.test.", "A"),
            ("uppercase", "FIRST.test.", "A"),
            ("second", "second.test.", "A"),
            ("third", "third.test.", "A"),
            ("wrap", "fourth.test.", "A"),
            ("reassigned", "first.test.", "A"),
            ("ipv6", "first.test.", "AAAA"),
            ("https", "first.test.", "HTTPS"),
            ("blacklist", "real.filter.test.", "A"),
        ):
            results[f"dns-fake-ip-{label}"] = dns_query(port, name, kind)
    with running_dns(
        binary, upstream, running_service, ipv6=False,
        settings=settings + "  fake-ip-filter-mode: whitelist\n",
    ) as port:
        results["dns-fake-ip-whitelist"] = dns_query(port, "real.filter.test.", "A")
        results["dns-fake-ip-whitelist-miss"] = dns_query(port, "forward.test.", "A")
        results["dns-fake-ip-ipv6-off"] = dns_query(port, "real.filter.test.", "AAAA")
    hosts = "hosts: {'alias.test': canonical.test, 'filtered-alias.test': real.filter.test}\n"
    with running_dns(binary, upstream, running_service, ipv6=True, hosts=hosts, settings=settings) as port:
        results["dns-fake-ip-alias"] = dns_query(port, "alias.test.", "A")
        results["dns-fake-ip-alias-target"] = dns_query(port, "canonical.test.", "A")
        results["dns-fake-ip-alias-filter"] = dns_query(port, "filtered-alias.test.", "A")
    return results
