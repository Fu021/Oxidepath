"""Observe DNS upstream fragment wrappers: #ecs, #ecs-override, #disable-ipv4, #disable-ipv6, #disable-qtype-N."""

import json
import socket
import struct
import threading
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream


def _encode_name(name):
    out = b""
    for label in name.strip(".").split("."):
        if label:
            raw = label.encode()
            out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _decode_name(pkt, offset):
    labels = []
    jumped = False
    origin = offset
    while True:
        length = pkt[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            ptr = ((length & 0x3F) << 8) | pkt[offset + 1]
            if not jumped:
                origin = offset + 2
                jumped = True
            offset = ptr
        else:
            offset += 1
            labels.append(pkt[offset:offset + length].decode())
            offset += length
    return ".".join(labels) + ".", (origin if jumped else offset)


def _build_query(qname, qtype, qid=0x1234, ecs=None):
    arcount = 1 if ecs is not None else 0
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, arcount)
    question = _encode_name(qname) + struct.pack("!HH", qtype, 1)
    additional = b""
    if ecs is not None:
        family, src_len, addr_bytes = ecs
        nbytes = (src_len + 7) // 8
        opt_data = struct.pack("!HBB", family, src_len, 0) + addr_bytes[:nbytes]
        rdata = struct.pack("!HH", 8, len(opt_data)) + opt_data
        additional = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, len(rdata)) + rdata
    return header + question + additional


def _parse_dns(pkt):
    _, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", pkt[:12])
    off = 12
    questions = []
    for _ in range(qd):
        name, off = _decode_name(pkt, off)
        qtype, _ = struct.unpack("!HH", pkt[off:off + 4])
        off += 4
        questions.append((name, qtype))

    def read_rrs(count):
        nonlocal off
        items = []
        for _ in range(count):
            name, off = _decode_name(pkt, off)
            rtype, _, _, rdlen = struct.unpack("!HHIH", pkt[off:off + 10])
            off += 10
            rdata = pkt[off:off + rdlen]
            off += rdlen
            items.append((name, rtype, rdata))
        return items

    answers = read_rrs(an)
    authorities = read_rrs(ns)
    additionals = read_rrs(ar)
    ecs_opts = []
    for _, rtype, rdata in additionals:
        if rtype == 41:
            pos = 0
            while pos + 4 <= len(rdata):
                code, olen = struct.unpack("!HH", rdata[pos:pos + 4])
                pos += 4
                odata = rdata[pos:pos + olen]
                pos += olen
                if code == 8 and len(odata) >= 4:
                    fam, src, scope = struct.unpack("!HBB", odata[:4])
                    raw = odata[4:]
                    if fam == 1:
                        ip = socket.inet_ntop(socket.AF_INET, raw.ljust(4, b"\x00")[:4])
                    elif fam == 2:
                        ip = socket.inet_ntop(socket.AF_INET6, raw.ljust(16, b"\x00")[:16])
                    else:
                        ip = raw.hex()
                    ecs_opts.append({
                        "family": fam, "src": src, "scope": scope, "addr": ip, "raw_len": len(raw),
                    })
    return {
        "rcode": flags & 0xF,
        "aa": bool(flags & 0x0400),
        "ra": bool(flags & 0x0080),
        "questions": questions,
        "answers": [[n, t] for n, t, _ in answers],
        "authorities": [[n, t] for n, t, _ in authorities],
        "ecs": ecs_opts,
    }


def _answer_packet(data):
    parsed = _parse_dns(data)
    qid = struct.unpack("!H", data[:2])[0]
    qname, qtype = parsed["questions"][0]
    q_wire = _encode_name(qname) + struct.pack("!HH", qtype, 1)
    ans = b""
    an_count = 0
    if qname == "cname-a.test." and qtype == 1:
        cname_rd = _encode_name("target.test.")
        ans += _encode_name(qname) + struct.pack("!HHIH", 5, 1, 60, len(cname_rd)) + cname_rd
        ans += _encode_name("target.test.") + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.10")
        an_count = 2
    elif qtype == 1:
        ans += _encode_name(qname) + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.1")
        an_count = 1
    elif qtype == 28:
        ans += _encode_name(qname) + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        an_count = 1
    elif qtype == 16:
        txt = b"\x05hello"
        ans += _encode_name(qname) + struct.pack("!HHIH", 16, 1, 60, len(txt)) + txt
        an_count = 1
    elif qtype == 65:
        rd = struct.pack("!H", 1) + b"\x00"
        ans += _encode_name(qname) + struct.pack("!HHIH", 65, 1, 60, len(rd)) + rd
        an_count = 1
    return parsed, struct.pack("!HHHHHH", qid, 0x8180, 1, an_count, 0, 0) + q_wire + ans


class _InspectDnsUpstream:
    def __init__(self):
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((LOOPBACK, 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((LOOPBACK, 0))
        self.tcp.listen(16)
        self.tcp_port = self.tcp.getsockname()[1]
        self.seen = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.threads = [
            threading.Thread(target=self._serve_udp, daemon=True),
            threading.Thread(target=self._serve_tcp, daemon=True),
        ]
        for t in self.threads:
            t.start()

    def _serve_udp(self):
        self.udp.settimeout(0.1)
        while not self.stop.is_set():
            try:
                data, addr = self.udp.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            parsed, reply = _answer_packet(data)
            with self.lock:
                self.seen.append(parsed)
            self.udp.sendto(reply, addr)

    def _serve_tcp(self):
        self.tcp.settimeout(0.1)
        while not self.stop.is_set():
            try:
                conn, _ = self.tcp.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp, args=(conn,), daemon=True).start()

    def _handle_tcp(self, conn):
        conn.settimeout(2)
        try:
            while True:
                hdr = conn.recv(2)
                if len(hdr) < 2:
                    break
                size = struct.unpack("!H", hdr)[0]
                buf = bytearray()
                while len(buf) < size:
                    chunk = conn.recv(size - len(buf))
                    if not chunk:
                        return
                    buf.extend(chunk)
                parsed, reply = _answer_packet(bytes(buf))
                with self.lock:
                    self.seen.append(parsed)
                conn.sendall(struct.pack("!H", len(reply)) + reply)
        except OSError:
            pass
        finally:
            conn.close()

    def take_seen(self):
        with self.lock:
            items = list(self.seen)
            self.seen.clear()
            return items

    def close(self):
        self.stop.set()
        self.udp.close()
        self.tcp.close()
        for t in self.threads:
            t.join(2)


def _udp_dns(port, qname, qtype, ecs=None):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.sendto(_build_query(qname, qtype, ecs=ecs), (LOOPBACK, port))
        data, _ = sock.recvfrom(65535)
        return _parse_dns(data)


def exercise_dns_upstream_params(binary, running_service, check_config):
    results = {}
    upstream = _InspectDnsUpstream()
    try:
        with stream_origin() as ready:
            proxy, dns_port = available_ports(2, udp=True)
            cfg = {
                "mixed-port": proxy,
                "ipv6": True,
                "dns": {
                    "enable": True,
                    "ipv6": True,
                    "listen": f"{LOOPBACK}:{dns_port}",
                    "nameserver": [f"udp://{LOOPBACK}:{upstream.port}"],
                    "nameserver-policy": {
                        "ecs4.test": f"udp://{LOOPBACK}:{upstream.port}#ecs=1.2.3.4/24",
                        "ecs4-tcp.test": f"tcp://{LOOPBACK}:{upstream.tcp_port}#ecs=10.20.30.40/16",
                        "ecs4-host.test": f"udp://{LOOPBACK}:{upstream.port}#ecs=1.2.3.4",
                        "ecs4-over.test": f"udp://{LOOPBACK}:{upstream.port}#ecs=1.2.3.0/24&ecs-override=true",
                        "ecs6.test": f"udp://{LOOPBACK}:{upstream.port}#ecs=2001:db8::1/48",
                        "ecs6-host.test": f"udp://{LOOPBACK}:{upstream.port}#ecs=2001:db8::1",
                        "ecs-bad.test": f"udp://{LOOPBACK}:{upstream.port}#ecs=not-an-ip",
                        "no-v4.test": f"udp://{LOOPBACK}:{upstream.port}#disable-ipv4=true",
                        "no-v6.test": f"udp://{LOOPBACK}:{upstream.port}#disable-ipv6=true",
                        "no-https.test": f"udp://{LOOPBACK}:{upstream.port}#disable-qtype-65=true&disable-qtype-16=true",
                        "cname-a.test": f"udp://{LOOPBACK}:{upstream.port}#disable-qtype-5=true",
                        "bad-qtype.test": f"udp://{LOOPBACK}:{upstream.port}#disable-qtype-99999=true&disable-qtype-abc=true&disable-qtype-16=false",
                        "rc-dis.test": "rcode://name_error#disable-ipv4=true",
                        "rc-any.test": "rcode://name_error#disable-qtype-255=true&disable-qtype-0=true",
                    },
                },
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,DIRECT"],
            }
            results["dns-params-config"] = check_config(binary, json.dumps(cfg))
            with running_service(binary, json.dumps(cfg), proxy):
                wait_for_stream(proxy, ready)
                time.sleep(0.1)
                for label, name, qtype, client_ecs in (
                    ("ecs4-cidr", "ecs4.test", 1, None),
                    ("ecs4-tcp", "ecs4-tcp.test", 1, None),
                    ("ecs4-host", "ecs4-host.test", 1, None),
                    ("ecs4-keep-client", "ecs4.test", 28, (1, 24, socket.inet_aton("9.8.7.0"))),
                    ("ecs4-override", "ecs4-over.test", 1, (1, 24, socket.inet_aton("9.8.7.0"))),
                    ("ecs6-cidr", "ecs6.test", 1, None),
                    ("ecs6-host", "ecs6-host.test", 1, None),
                    ("ecs-invalid", "ecs-bad.test", 1, None),
                ):
                    upstream.take_seen()
                    reply = _udp_dns(dns_port, name, qtype, ecs=client_ecs)
                    seen = upstream.take_seen()
                    results[f"dns-params-{label}"] = {
                        "rcode": reply["rcode"],
                        "answers": reply["answers"],
                        "upstream_ecs": [item["ecs"] for item in seen],
                    }

                for label, name, qtype in (
                    ("disable-v4-a", "no-v4.test", 1),
                    ("disable-v4-aaaa", "no-v4.test", 28),
                    ("disable-v6-aaaa", "no-v6.test", 28),
                    ("disable-v6-a", "no-v6.test", 1),
                    ("disable-qtype-https", "no-https.test", 65),
                    ("disable-qtype-txt", "no-https.test", 16),
                    ("disable-qtype-a-pass", "no-https.test", 1),
                    ("disable-qtype-filter-cname", "cname-a.test", 1),
                    ("disable-qtype-invalid-ignored", "bad-qtype.test", 16),
                    ("disable-rcode-a", "rc-dis.test", 1),
                    ("disable-rcode-aaaa", "rc-dis.test", 28),
                    ("disable-rcode-any", "rc-any.test", 255),
                    ("disable-rcode-txt", "rc-any.test", 16),
                ):
                    upstream.take_seen()
                    reply = _udp_dns(dns_port, name, qtype)
                    seen = upstream.take_seen()
                    results[f"dns-params-{label}"] = {
                        "rcode": reply["rcode"],
                        "aa": reply["aa"],
                        "ra": reply["ra"],
                        "answers": reply["answers"],
                        "upstream_count": len(seen),
                    }
    finally:
        upstream.close()
    return results
