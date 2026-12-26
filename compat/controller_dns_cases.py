"""控制器 DNS 查询的类型、上游过滤、域名和记录文本。"""

import struct

from controller_cases import LOOPBACK, controller_proxy, request
from dns_cases import dns_upstream, wire_name


# 数字由实际应答中的 Question 取得。过滤用例再用这些数字设置 disable-qtype。
TYPES = """
None A NS MD MF CNAME SOA MB MG MR NULL PTR HINFO MINFO MX TXT RP AFSDB X25 ISDN RT
NSAP-PTR SIG KEY PX GPOS AAAA LOC NXT EID NIMLOC SRV ATMA NAPTR KX CERT DNAME OPT
APL DS SSHFP IPSECKEY RRSIG NSEC DNSKEY DHCID NSEC3 NSEC3PARAM TLSA SMIMEA HIP
NINFO RKEY TALINK CDS CDNSKEY OPENPGPKEY CSYNC ZONEMD SVCB HTTPS SPF UINFO UID GID
UNSPEC NID L32 L64 LP EUI48 EUI64 NXNAME TKEY TSIG IXFR AXFR MAILB MAILA ANY URI
CAA AVC AMTRELAY TA DLV Reserved
""".split()


def _text(*parts):
    return b"".join(bytes([len(part)]) + part for part in parts)


def _param(key, value):
    return struct.pack("!HH", key, len(value)) + value


def _record(kind, data):
    return b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 90, len(data)) + data


def _reply(packet, queries, protocol):
    # 查询名可能含非 ASCII 或转义字节，按标签长度跳过。
    end = 12
    while packet[end]:
        end += 1 + packet[end]
    question = packet[12:end + 5]
    if question.startswith((b"\x04edns", b"\x02do")):
        flags = 0x8000 if question.startswith(b"\x02do") else 0
        options = b"".join([
            _param(3, b"abc"),
            _param(8, bytes.fromhex("00011800c00002")),
            _param(10, bytes.fromhex("0123456789abcdef")),
            _param(12, bytes(4)),
            _param(15, b"\x00\x0fpolicy"),
            _param(15, b"\x00\x1f"),
            _param(65001, b"\x12\x34\xab"),
        ])
        opt = b"\x00" + struct.pack("!HHIH", 41, 1232, flags, len(options)) + options
        return packet[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 1) + question + opt
    if question.startswith(b"\x06legacy"):
        records = _legacy_records()
        return packet[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0) + question + b"".join(records)
    if question.startswith(b"\x06signed"):
        target = wire_name("mail.test")
        signature = struct.pack("!HBBIIIH", 1, 8, 2, 300, 1900000000, 1700000000, 123)
        records = [
            _record(46, signature + target + b"foo"),
            _record(47, target + bytes.fromhex("00026001010140")),
            _record(50, bytes.fromhex("0100000200040123abcd00026001")),
            _record(51, bytes.fromhex("0100000202abcd")),
            _record(63, bytes.fromhex("000000010101abcd")),
            _record(59, bytes.fromhex("00010802ffab")),
            _record(60, bytes.fromhex("01010308abcd")),
            _record(25, bytes.fromhex("01010308abcd")),
            _record(32768, bytes.fromhex("00010802ffab")),
            _record(32769, bytes.fromhex("00010802ffab")),
            _record(109, bytes.fromhex("abcd616263646566")),
        ]
        return packet[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0) + question + b"".join(records)
    if not question.startswith(b"\x07records"):
        return packet[:2] + struct.pack("!5H", 0x8183, 1, 0, 0, 0) + question
    return records_response(packet[:2], question)


def _legacy_records():
    target = wire_name("mail.test")
    pair = target + wire_name("info.test")
    pref = b"\x00\x05"
    node = bytes.fromhex("abcd123400000010")
    return [
        *(_record(kind, target) for kind in (3, 4, 7, 8, 9, 23)),
        *(_record(kind, pair) for kind in (14, 17, 58)),
        *(_record(kind, pref + target) for kind in (18, 21, 36, 107)),
        _record(26, pref + pair),
        _record(19, _text(b"9876")),
        _record(20, _text(b"01234", b"56")),
        _record(27, _text(b"10", b"-34", b"50")),
        _record(31, b"\xab\xcd"),
        _record(32, b"\x0b\xcd"),
        _record(56, _text(b"abc", b"def")),
        _record(100, _text(b"foo")),
        _record(101, b"\x00\x01\x02\x03"),
        _record(102, b"\x00\x00\x00\x01"),
        _record(104, pref + node),
        _record(105, pref + bytes([192, 0, 2, 1])),
        _record(106, pref + node),
        _record(10, b"plain"),
        _record(65424, b"\xfe\xdd\xee"),
        _record(11, b"\xfe\xdd\xee"),
    ]


def records_response(identifier, question):
    target = wire_name("Mail.Test")
    https = b"\x00\x01\x00" + b"".join([
        _param(0, b"\x00\x01\x00\x03"),
        _param(1, _text(b"h2", b"h3")),
        _param(2, b""),
        _param(3, b"\x01\xbb"),
        _param(4, bytes([192, 0, 2, 1, 192, 0, 2, 2])),
        _param(5, b"\x00\x02\xab\xcd"),
        _param(6, bytes(15) + b"\x01"),
        _param(7, b"/dns-query{?dns}"),
        _param(8, b""),
        _param(65400, b'\xff\x00abc "\\,'),
    ])
    answers = [
        _record(16, _text(b'a "hello"', b"", b"b\\c\x00\xff\n\t\x7f")),
        _record(13, _text(b"intel cpu", b"linux")),
        _record(65, https),
        _record(64, b"\x00\x01" + target + _param(1, _text(b"a,b", b"a\\b", b'a"b'))),
        _record(15, b"\x00\x0a" + target),
        _record(99, _text(b"spf data")),
        _record(256, b"\x00\x01\x00\x02https://test/"),
        _record(258, _text(b"ab", b"cd")),
    ]
    authority = [
        _record(6, target + target + struct.pack("!5I", 1, 2, 3, 4, 5)),
        _record(43, b"\x00\x01\x08\x02\xab\xcd"),
        _record(48, b"\x01\x01\x03\x08\xab\xcd"),
    ]
    additional = [
        _record(44, b"\x01\x02\xab\xcd"),
        _record(52, b"\x03\x01\x01\xde\xad\xbe\xef"),
        _record(39, target),
        _record(108, b"abcdef"),
    ]
    header = struct.pack("!5H", 0x8180, 1, len(answers), len(authority), len(additional))
    return identifier + header + question + b"".join(answers + authority + additional)


def exercise_controller_dns_records(binary, running_proxy):
    results = {}
    with dns_upstream(_reply) as upstream:
        address = f"{LOOPBACK}:{upstream.server_address[1]}"

        def controller(fragment=""):
            options = f"dns: {{enable: true, ipv6: true, nameserver: ['{address}{fragment}']}}\n"
            return controller_proxy(binary, ["MATCH,DIRECT"], running_proxy, options=options)

        types = {}
        with controller() as (_, port):
            for kind in TYPES:
                result = request(port, f"/dns/query?name=types.test&type={kind}")
                types[kind] = result["body"]["Question"][0]["Qtype"] if result["status"] == 200 else result
            results["controller-dns-types"] = types
            results["controller-dns-records"] = request(port, "/dns/query?name=records.test&type=ANY")
            legacy = request(port, "/dns/query?name=legacy.test&type=ANY")
            results["controller-dns-legacy-data"] = {
                str(rr["type"]): rr["data"] for rr in legacy["body"]["Answer"]
            }
            for label, query in (
                ("signed", "name=signed.test&type=ANY"),
                ("edns", "name=edns.test"), ("edns-do", "name=do.test"),
                ("star", "type=*"), ("aname", "type=ANAME"), ("numeric", "type=65"),
                ("invalid-escape", "type=%gg&type=MX&name=percent.test"),
                ("semicolon", "type=AAAA;foo&name=semi.test"),
                ("first", "name=first.test&name=last.test&type=NS&type=TXT"),
                ("root", "type=NS"),
                ("literal-dot", "name=dot%5C."),
                ("zero-byte", "name=a%5C000b.test"),
                ("unicode", "name=m%C3%BCnchen.test"),
                ("escaped", "name=a%5C046b%5C032c.test"),
                ("special", "name=%24%40%28%29%3B%22%2A%21%26%2B%3F%3D.test"),
                ("empty-label", "name=a..b"),
                ("long-label", "name=" + "a" * 64),
                ("long-name", "name=" + ".".join(["a" * 63] * 4)),
                ("backslash", "name=a%5C"),
            ):
                results[f"controller-dns-{label}"] = request(port, f"/dns/query?{query}")

        fragment = "#" + "&".join(f"disable-qtype-{n}=true" for n in types.values() if isinstance(n, int))
        passed = {}
        with controller(fragment) as (_, port):
            for kind in TYPES:
                result = request(port, f"/dns/query?name=filter.test&type={kind}")
                # 实际发到回环上游返回 NXDOMAIN，被过滤则是空的 NOERROR。
                if result["body"].get("Status") != 0:
                    passed[kind] = result["body"].get("Status", result)
        results["controller-dns-filter-passed"] = passed
        with controller("#disable-qtype-41=true&disable-qtype-+15=true") as (_, port):
            results["controller-dns-edns-filtered"] = request(port, "/dns/query?name=edns.test")
            results["controller-dns-filter-plus"] = request(port, "/dns/query?name=plus.test&type=MX")
    return results
