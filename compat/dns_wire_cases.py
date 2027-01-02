"""Observe DNS listener wire behaviour: header screening, lenient decoding, flags, EDNS, truncation and caching."""

import json
import socket
import struct
import threading
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream


LO = LOOPBACK

def wire(name):
    if name in ("", "."):
        return b"\x00"
    return b"".join(bytes([len(l)]) + l.encode() for l in name.rstrip(".").split(".")) + b"\x00"

def read_name(p, o):
    labels = []; end = None; hops = 0
    while p[o]:
        n = p[o]
        if n & 0xc0 == 0xc0:
            if end is None: end = o + 2
            o = struct.unpack_from("!H", p, o)[0] & 0x3fff; hops += 1
            if hops > 20: raise ValueError("loop")
        else:
            labels.append(p[o+1:o+1+n].decode("latin1")); o += n + 1
    return ".".join(labels) + ".", (end if end is not None else o + 1)

def rr(name, rtype, ttl, data, rclass=1):
    return wire(name) + struct.pack("!HHIH", rtype, rclass, ttl, len(data)) + data

FLAKY = {}

def upstream_answer(pkt):
    ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", pkt)
    name, off = read_name(pkt, 12)
    qtype, qclass = struct.unpack_from("!HH", pkt, off)
    q = pkt[12:off+4]
    ans = []; auth = []; add = []; rcode = 0; extra_flags = 0
    lname = name.lower()
    if lname.startswith("servfail."): rcode = 2
    elif lname.startswith("refused."): rcode = 5
    elif lname.startswith("nx."):
        rcode = 3
        auth.append(rr("test.", 6, 300, wire("ns.test.") + wire("admin.test.") + struct.pack("!5I", 1, 2, 3, 4, 60)))
    elif lname.startswith("nodata."):
        auth.append(rr("test.", 6, 300, wire("ns.test.") + wire("admin.test.") + struct.pack("!5I", 1, 2, 3, 4, 45)))
    elif lname == "manya.local.test." and qtype == 1:
        for i in range(180):
            ans.append(rr(name, 1, 100, socket.inet_aton(f"192.0.2.{i+1}")))
    elif lname.startswith("bigtxt.") or lname == "longtxt.local.test.":
        for i in range(300 if lname == "longtxt.local.test." else 12):
            s = (f"chunk{i:02d}-" + "x" * 90).encode()
            ans.append(rr(name, 16, 100, bytes([len(s)]) + s))
    elif lname.startswith("optbig."):
        ans.append(rr(name, 1, 100, socket.inet_aton("203.0.113.60")))
        add.append(b"\x00" + struct.pack("!HHIH", 41, 3000, 0x00008000, 8) + struct.pack("!HH", 65001, 4) + b"abcd")
    elif lname.startswith("flaky."):
        FLAKY[lname] = FLAKY.get(lname, 0) + 1
        if FLAKY[lname] == 1:
            rcode = 2
        else:
            ans.append(rr(name, 1, 100, socket.inet_aton("203.0.113.61")))
    elif lname.startswith("withopt."):
        ans.append(rr(name, 1, 100, socket.inet_aton("203.0.113.50")))
        add.append(b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0))
    elif lname.startswith("glue."):
        ans.append(rr(name, 1, 100, socket.inet_aton("203.0.113.51")))
        auth.append(rr("test.", 2, 100, wire("ns1.test.")))
        add.append(rr("ns1.test.", 1, 100, socket.inet_aton("203.0.113.53")))
    elif qtype == 12:
        ans.append(rr(name, 12, 200, wire("host.ptr.test.")))
    elif qtype == 16:
        ans.append(rr(name, 16, 150, b"\x05hello"))
    elif qtype == 15:
        ans.append(rr(name, 15, 160, struct.pack("!H", 10) + wire("mx.test.")))
    elif qtype == 33:
        ans.append(rr(name, 33, 170, struct.pack("!HHH", 1, 2, 443) + wire("srv.test.")))
    elif qtype == 2:
        ans.append(rr(name, 2, 180, wire("ns1.test.")))
    elif qtype == 6:
        ans.append(rr(name, 6, 190, wire("ns.test.") + wire("admin.test.") + struct.pack("!5I", 1, 2, 3, 4, 5)))
    elif qtype == 257:
        ans.append(rr(name, 257, 210, b"\x00\x05issueca.test"))
    elif qtype == 1:
        ans.append(rr(name, 1, 120, socket.inet_aton("203.0.113.7")))
    elif qtype == 28:
        ans.append(rr(name, 28, 120, socket.inet_pton(socket.AF_INET6, "2001:db8::7")))
    elif qtype == 255:
        ans.append(rr(name, 1, 120, socket.inet_aton("203.0.113.7")))
        ans.append(rr(name, 16, 120, b"\x03any"))
    elif qtype == 65280:
        ans.append(rr(name, 65280, 130, b"\xde\xad\xbe\xef"))
    elif qclass == 3:
        ans.append(rr(name, 16, 0, b"\x04chao", rclass=3))
    hdr = struct.pack("!6H", ident, 0x8180 | rcode | extra_flags | (flags & 0x0100), 1, len(ans), len(auth), len(add))
    return hdr + q + b"".join(ans) + b"".join(auth) + b"".join(add)

class Upstream:
    def close(self):
        self.udp.close()
        self.tcp.close()

    def __init__(self):
        self.log = []
        # UDP 临时端口可能已被 TCP 连接占用。先为两种协议选定可用的监听端口。
        self.port, = available_ports(1, udp=True)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tcp = socket.socket()
        try:
            self.udp.bind((LO, self.port))
            self.tcp.bind((LO, self.port))
            self.tcp.listen(16)
        except OSError:
            self.close()
            raise
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()
    def record(self, proto, pkt):
        try:
            name, off = read_name(pkt, 12); qt, qc = struct.unpack_from("!HH", pkt, off)
            ar = struct.unpack_from("!H", pkt, 10)[0]
            self.log.append([proto, name, qt, qc, ar, f"{struct.unpack_from('!H', pkt, 2)[0]:04x}", pkt[off+4:].hex()])
        except Exception as e:
            self.log.append([proto, "bad", str(e)])
    def serve_udp(self):
        while True:
            try: pkt, addr = self.udp.recvfrom(65535)
            except OSError: return
            self.record("udp", pkt)
            try: self.udp.sendto(upstream_answer(pkt), addr)
            except Exception: pass
    def serve_tcp(self):
        while True:
            try: c, _ = self.tcp.accept()
            except OSError: return
            threading.Thread(target=self.conn, args=(c,), daemon=True).start()
    def conn(self, c):
        with c:
            f = c.makefile("rb")
            while True:
                h = f.read(2)
                if len(h) < 2: return
                pkt = f.read(struct.unpack("!H", h)[0])
                self.record("tcp", pkt)
                r = upstream_answer(pkt)
                c.sendall(struct.pack("!H", len(r)) + r)

def parse(resp):
    if resp is None: return None
    if len(resp) < 12: return {"short": resp.hex()}
    ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", resp)
    out = {"flags": f"{flags:04x}", "counts": [qd, an, ns, ar], "len": len(resp)}
    try:
        o = 12; qs = []
        for _ in range(qd):
            n, o = read_name(resp, o); qs.append([n, *struct.unpack_from("!HH", resp, o)]); o += 4
        out["q"] = qs
        recs = []
        for i in range(an + ns + ar):
            n, o = read_name(resp, o)
            t, c, ttl, sz = struct.unpack_from("!HHIH", resp, o); o += 10
            data = resp[o:o+sz]
            if t in (2, 5, 12): v, _ = read_name(resp, o)
            elif t == 41: v = data.hex()
            else: v = data.hex()
            recs.append([["an", "ns", "ar"][0 if i < an else 1 if i < an + ns else 2], n, t, c, ttl if t != 41 else f"{ttl:08x}", v])
            o += sz
        out["rr"] = recs
        if o != len(resp): out["trailing"] = len(resp) - o
    except Exception as e:
        out["err"] = str(e)
    return out

def q(name, qtype=1, qclass=1, flags=0x0100, ident=0x4242, edns=None, qd=1, extra=b""):
    p = struct.pack("!6H", ident, flags, qd, 0, 0, 1 if edns is not None else 0)
    if qd: p += wire(name) + struct.pack("!HH", qtype, qclass)
    if edns is not None:
        size, ttl, opts = edns
        p += b"\x00" + struct.pack("!HHIH", 41, size, ttl, len(opts)) + opts
    return p + extra

def padded_query(size):
    """用标准 EDNS Padding 选项把查询填充到指定的 DNS 报文长度。"""
    def make(n):
        padding = struct.pack("!HH", 12, n) + bytes(n)
        return q("size.test.", 16, ident=size, edns=(4096, 0, padding))

    return make(size - len(make(0)))


def send_udp(port, pkt, timeout=2.0):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout); s.connect((LO, port)); s.send(pkt)
        try: return s.recv(65535)
        except (socket.timeout, ConnectionRefusedError): return None

def send_tcp(port, pkt, timeout=2.0):
    try:
        with socket.create_connection((LO, port), timeout=timeout) as s:
            s.sendall(struct.pack("!H", len(pkt)) + pkt)
            f = s.makefile("rb"); h = f.read(2)
            if len(h) < 2: return None
            return f.read(struct.unpack("!H", h)[0])
    except (socket.timeout, OSError): return None

CASES = [
    ("ptr", lambda: q("7.113.0.203.in-addr.arpa", 12)),
    ("ptr6", lambda: q("7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", 12)),
    ("ptr-fake", lambda: q("5.0.18.198.in-addr.arpa", 12)),
    ("ptr-hosts", lambda: q("4.3.2.1.in-addr.arpa", 12)),
    ("txt", lambda: q("t.test", 16)),
    ("mx", lambda: q("m.test", 15)),
    ("srv", lambda: q("_x._tcp.s.test", 33)),
    ("ns", lambda: q("n.test", 2)),
    ("soa", lambda: q("so.test", 6)),
    ("caa", lambda: q("c.test", 257)),
    ("any", lambda: q("any.test", 255)),
    ("unknown", lambda: q("u.test", 65280)),
    ("chaos", lambda: q("version.bind", 16, 3)),
    ("a-edns", lambda: q("e.test", 1, edns=(4096, 0, b""))),
    ("a-edns-do", lambda: q("e2.test", 1, edns=(1232, 0x8000, b""))),
    ("a-edns-cookie", lambda: q("e3.test", 1, edns=(1232, 0, struct.pack("!HH", 10, 8) + b"\x01" * 8))),
    ("a-edns-v1", lambda: q("e4.test", 1, edns=(1232, 0x00010000, b""))),
    ("a-nord", lambda: q("nord.test", 1, flags=0)),
    ("a-qr", lambda: q("qr.test", 1, flags=0x8100)),
    ("a-cd", lambda: q("cd.test", 1, flags=0x0110)),
    ("a-ad", lambda: q("ad.test", 1, flags=0x0120)),
    ("opcode-status", lambda: q("st.test", 1, flags=0x1100)),
    ("opcode-update", lambda: q("up.test", 6, flags=0x2800)),
    ("opcode-notify", lambda: q("no.test", 6, flags=0x2000)),
    ("qd0", lambda: q("", qd=0)),
    ("qd2", lambda: q("two.test", 1, extra=wire("three.test") + struct.pack("!HH", 1, 1))[:4] + b"\x00\x02" + q("two.test", 1, extra=wire("three.test") + struct.pack("!HH", 1, 1))[6:]),
    ("short", lambda: b"\x12\x34\x01"),
    ("trailing-garbage", lambda: q("tg.test", 1, extra=b"\xff\xff")),
    ("root-ns", lambda: q(".", 2)),
    ("servfail", lambda: q("servfail.test", 1)),
    ("refused", lambda: q("refused.test", 1)),
    ("nx", lambda: q("nx.test", 1)),
    ("nodata", lambda: q("nodata.test", 28)),
    ("nodata-a", lambda: q("nodata.test", 1)),
    ("bigtxt-udp", lambda: q("bigtxt.test", 16)),
    ("bigtxt-udp-edns", lambda: q("bigtxt2.test", 16, edns=(4096, 0, b""))),
    ("withopt", lambda: q("withopt.test", 1)),
    ("withopt-edns", lambda: q("withopt2.test", 1, edns=(4096, 0, b""))),
    ("glue", lambda: q("glue.test", 1)),
    ("upper-case", lambda: q("MiXeD.TeSt", 1)),
    ("ds", lambda: q("ds.test", 43)),
    ("axfr", lambda: q("zone.test", 252)),
    ("optbig", lambda: q("optbig.test", 1)),
    ("optbig-again", lambda: q("optbig.test", 1)),
    ("optbig-edns", lambda: q("optbig2.test", 1, edns=(1400, 0x8000, b""))),
    ("optbig-edns-again", lambda: q("optbig2.test", 1, edns=(1400, 0, b""))),
    ("share-do", lambda: q("share.test", 1, edns=(1232, 0x8000, b""))),
    ("share-plain", lambda: q("share.test", 1)),
    ("share-cd", lambda: q("share.test", 1, flags=0x0110)),
    ("flaky", lambda: q("flaky.test", 1)),
    ("flaky-after", lambda: q("flaky.test", 1)),
    ("flaky-txt", lambda: q("flaky2.test", 16)),
    ("flaky-txt-after", lambda: q("flaky2.test", 16)),
    ("an2", lambda: q("an2.test", 1)[:6] + b"\x00\x02" + q("an2.test", 1)[8:]),
    ("ns2", lambda: q("ns2.test", 1)[:8] + b"\x00\x02" + q("ns2.test", 1)[10:]),
    ("ar3", lambda: q("ar3.test", 1)[:10] + b"\x00\x03" + q("ar3.test", 1)[12:]),
    ("an1-missing", lambda: q("an1.test", 1)[:6] + b"\x00\x01" + q("an1.test", 1)[8:]),
    ("opcode3", lambda: q("op3.test", 1, flags=0x1900)),
    ("opcode15-tc-ad", lambda: q("op15.test", 1, flags=0x7b30)),
    ("formerr-bits", lambda: q("fe.test", 1, flags=0x03f0, qd=2, extra=b"")),
    ("notify-cd", lambda: q("ncd.test", 6, flags=0x2010)),
    ("q-truncated", lambda: q("qt.test", 1)[:-2]),
    ("q-badptr", lambda: struct.pack("!6H", 0x4242, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"),
    ("hosts-ad-cd", lambda: q("h.test", 1, flags=0x0130)),
    ("hosts-tc", lambda: q("h.test", 1, flags=0x0300)),
    ("https-ad", lambda: q("hx.test", 65, flags=0x0120)),
    ("bigtxt-600", lambda: q("bigtxt3.test", 16, edns=(600, 0, b""))),
    ("bigtxt-cached", lambda: q("bigtxt.test", 16)),
    ("cookie-cache", lambda: q("ck.test", 1, edns=(1232, 0, struct.pack("!HH", 10, 8) + b"\x02" * 8))),
    ("cookie-cache-plain", lambda: q("ck.test", 1)),
    ("edns-small-fwd", lambda: q("es1.test", 1, edns=(100, 0, b""))),
    ("edns-small-cached", lambda: q("es1.test", 1, edns=(100, 0, b""))),
    ("edns-zero-fwd", lambda: q("es0.test", 1, edns=(0, 0x8000, b""))),
    ("edns-511-fwd", lambda: q("es511.test", 28, edns=(511, 0, b""))),
    ("edns-512-fwd", lambda: q("es512.test", 1, edns=(512, 0, b""))),
    ("edns-small-hosts", lambda: q("h.test", 1, edns=(100, 0, b""))),
    ("edns-small-ptr-fake", lambda: q("5.0.18.198.in-addr.arpa", 12, edns=(200, 0, b""))),
    ("edns-small-bigtxt", lambda: q("bigtxt.es.test", 16, edns=(100, 0, b""))),
    ("edns-small-bigtxt-cached", lambda: q("bigtxt.es.test", 16, edns=(300, 0, b""))),
    ("edns-small-nx", lambda: q("nx.test", 1, edns=(256, 0, b""))),
]


def _ttl_shape(response):
    if response is None:
        return None
    for record in response.get("rr", []):
        if isinstance(record[4], int) and record[4] > 1:
            record[4] = "ttl"
    return response


def exercise_dns_wire(binary, running_service, check_config):
    results = {}
    for mode in ("redir-host", "fake-ip"):
        FLAKY.clear()
        upstream = Upstream()
        try:
            with stream_origin() as ready:
                proxy, port = available_ports(2, udp=True)
                cfg = {
                    "mixed-port": proxy,
                    "hosts": {"h.test": "1.2.3.4"},
                    "dns": {
                        "enable": True,
                        "ipv6": True,
                        "listen": f"{LO}:{port}",
                        "enhanced-mode": mode,
                        "nameserver": [f"udp://{LO}:{upstream.port}"],
                    },
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,DIRECT"],
                }
                results[f"dns-wire-{mode}-config"] = check_config(binary, json.dumps(cfg))
                with running_service(binary, json.dumps(cfg), proxy):
                    wait_for_stream(proxy, ready)
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and not send_udp(port, q("warm.test", 1), 0.3):
                        pass
                    for name in ("fake1.test", "fake2.test", "fake3.test"):
                        send_udp(port, q(name, 1))
                    for label, make in CASES:
                        packet = make()
                        for protocol in ("udp", "tcp"):
                            send = send_udp if protocol == "udp" else send_tcp
                            upstream.log.clear()
                            response = send(port, packet)
                            if response is None and protocol == "udp" and not upstream.log and label != "short":
                                # Retry a datagram the listener never saw; the reply shape is unchanged.
                                response = send(port, packet)
                            time.sleep(0.3 if label.startswith("flaky") else 0.05)
                            results[f"dns-wire-{mode}-{label}/{protocol}"] = {
                                "response": _ttl_shape(parse(response)),
                                "upstream": list(upstream.log),
                            }
        finally:
            upstream.close()
    return results
