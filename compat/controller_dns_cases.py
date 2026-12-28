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


EDNS_RECORDS = {
    # 先测单个选项，再检查同时返回租期、服务器标识与扩展错误时的顺序。
    "lease-short": (1232, 0, _param(2, struct.pack("!I", 60))),
    "lease-zero": (512, 0, _param(2, bytes(4))),
    "lease-long": (1232, 0, _param(2, struct.pack("!II", 120, 360))),
    "lease-max": (65535, 0, _param(2, struct.pack("!II", 1 << 31, (1 << 32) - 1))),
    "lease-mixed": (4096, 0x8000, _param(2, struct.pack("!II", 120, 360)) + _param(3, b"cn-01")
                    + _param(15, b"\x00\x03cache")),
    "lease-repeated": (1232, 0, _param(2, bytes(8)) + _param(2, struct.pack("!I", 86400))),
    "subnet-v4": (1232, 0, _param(8, bytes.fromhex("00011910c0000280"))),
    "subnet-v6": (1232, 0, _param(8, bytes.fromhex("0002393020010db801aa1100"))),
    "nsid-unicode": (1232, 0, _param(3, "深圳".encode())),
    "ede-unicode": (1232, 0, _param(15, b"\x00\x0f" + "已过滤".encode())),
    "ede-reasons": (1232, 0, b"".join(_param(15, struct.pack("!H", code)) for code in range(32))),
    "ede-private": (1232, 0, _param(15, b"\xc0\x00local") + _param(15, b"\xff\xff")),
    "version": (4096, 0x10000, b""),
    "flags": (512, 0x2000, b""),
    "local": (1232, 0, _param(13, b"\x04test\0") + _param(14, bytes.fromhex("01020304"))
              + _param(19, bytes.fromhex("020000000004")) + _param(65003, b"abc")),
}


def _record(kind, data):
    return b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 90, len(data)) + data


def _extra_answers(label):
    # 压缩指针指回问题中的域名。部分名称还带有一个非压缩标签。
    pointer = b"\xc0\x0c"
    if label == b"compressed":
        target = b"\x03sub" + pointer
        pref = b"\x00\x05"
        return [
            *(_record(code, target) for code in (3, 4, 7, 8, 9, 23, 39)),
            *(_record(code, target + pointer) for code in (14, 17, 58)),
            *(_record(code, pref + target) for code in (18, 21, 36, 107)),
            _record(26, pref + pointer + target),
        ]
    if label == b"empty":
        return [
            _record(1, bytes([192, 0, 2, 12])),
            *(_record(kind, b"") for kind in (34, 103, 128)),
            _record(28, bytes.fromhex("20010db8000000000000000000000001")),
        ]
    if label == b"relay":
        return [_record(260, bytes.fromhex("0181c000020c"))]
    if label == b"fields":
        return [
            _record(257, b'\x80\x09issuewildca.test; custom="val"'),
            _record(257, b'\0\x06customvalue\t\xff'),
            _record(35, b"\0\x01\0\x02" + _text(b"U", b"SIP", b"!^.*$!sip:\\1@ca.test!") + wire_name("Two.Test")),
            _record(37, bytes.fromhex("0001000208ababff")),
            _record(37, bytes.fromhex("56ce0002fa61626364")),
            _record(61, bytes.fromhex("abfc0102")),
            _record(53, bytes.fromhex("030101abcd")),
            _record(49, bytes.fromhex("000001020304")),
            _record(57, bytes.fromhex("010203ab96a9")),
            _record(62, bytes.fromhex("00000009000300026001010140")),
            _record(34, b"\x12\x34"),
            _record(103, b"\x12\x34"),
            # URI 与 CAA 会解释十进制转义，TXT 和 NAPTR 中的反斜杠按普通字节处理。
            _record(256, bytes(4) + br'pair\\end\034\255'),
            _record(257, b"\x81\x06Custom" + br'a\034\000\059\032\255\z' + b"\\"),
            _record(16, _text(br'pair\\end\034\255')),
        ]
    if label == b"addresses":
        target = wire_name("Two.Test")
        v4 = bytes([192, 0, 2, 12])
        v6 = bytes.fromhex("20010db8000000000000000000000001")
        return [
            _record(42, bytes.fromhex("00010000 00011803c00002 0002208420010db8")),
            _record(45, b"\x00\x00\x00"),
            _record(45, b"\x01\x01\x00" + v4),
            _record(45, b"\x02\x02\x02" + v6 + b"abc"),
            _record(45, b"\x03\x03\x03" + target + b"def"),
            _record(260, b"\x01\x01" + v4),
            _record(260, b"\x02\x02" + v6),
            _record(260, b"\x03\x03" + target),
            _record(260, b"\x04\x80"),
            _record(55, bytes.fromhex("04020003abcdff00123456") + target + wire_name("Other.Example")),
        ]
    if label == b"locations":
        center = 1 << 31
        return [
            _record(29, struct.pack("!4B3I", 0, 0x12, 0x16, 0x13, center + 37600000, center - 28905000, 10001234)),
            _record(29, struct.pack("!4B3I", 0, 0x23, 0x21, 0x42, center - 72001001, center + 36000123, 9999876)),
            _record(29, struct.pack("!4B3I", 0, 0, 0, 0, center, center, 10000000)),
            _record(29, struct.pack("!4B3I", 0, 0x02, 0x44, 0x14, center, center, 9999900)),
        ]
    return None


def _extra_edns(label):
    if label == b"options":
        return b"".join([
            _param(1, bytes.fromhex("00010002000101020304050607080000003c")),
            _param(3, b"\x00\x7f\xff"),
            _param(5, bytes(range(17)) + bytes([252, 253, 254, 255])),
            _param(6, bytes(range(7))),
            _param(7, bytes([1, 5, 99])),
            _param(8, bytes.fromhex("0002201020010db8")),
            _param(9, struct.pack("!I", 1000)),
            _param(11, struct.pack("!H", 100)),
            _param(14, bytes.fromhex("1234abcd")),
        ])
    if label == b"timers":
        return b"".join([_param(9, b""), _param(11, b""), _param(11, bytes(2)), _param(11, b"\xff\xff")])
    return None


def _reply(packet, queries, protocol):
    # 查询名可能含非 ASCII 或转义字节，按标签长度跳过。
    end = 12
    while packet[end]:
        end += 1 + packet[end]
    question = packet[12:end + 5]
    label = question[1:1 + question[0]]
    options = _extra_edns(label)
    if label in (b"edns", b"do"):
        options = b"".join([
            _param(3, b"abc"),
            _param(8, bytes.fromhex("00011800c00002")),
            _param(10, bytes.fromhex("0123456789abcdef")),
            _param(12, bytes(4)),
            _param(15, b"\x00\x0fpolicy"),
            _param(15, b"\x00\x1f"),
            _param(65001, b"\x12\x34\xab"),
        ])
    size, flags = 1232, 0x8000 if label == b"do" else 0
    if label.startswith(b"edns-") and label.isascii():
        size, flags, options = EDNS_RECORDS.get(label[5:].decode("ascii"), (size, flags, options))
    if options is not None:
        opt = b"\x00" + struct.pack("!HHIH", 41, size, flags, len(options)) + options
        return packet[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 1) + question + opt
    records = _legacy_records() if label == b"legacy" else _extra_answers(label)
    if records is not None:
        return packet[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0) + question + b"".join(records)
    if label == b"signed":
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
    if label != b"records":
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


def _wire_response(packet, queries, protocol):
    # 第二条的第一个域名指向第一条记录内的标签，后者又指回问题。
    label = packet[13:13 + packet[12]]
    queries[label] += 1
    question = packet[12:23 + len(label)]
    pointer = b"\xc0\x0c"
    first_name = struct.pack("!H", 0xc000 | (12 + len(question) + 12 + 2))
    records = [
        _record(18, b"\x00\x03\x03sub" + pointer),
        _record(17, first_name + pointer),
        _record(39, b"\x04zone" + pointer),
    ]
    if label == b"mixed":
        records += [_record(128, b""), _record(1, bytes([192, 0, 2, 12]))]
    if label == b"nonempty":
        records = [_record(128, b"hi")]
    return packet[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0) + question + b"".join(records)


def _wire_results(binary):
    from dns_cases import dns_query, running_dns
    from run import running_service

    results = {}
    with dns_upstream(_wire_response) as upstream, running_dns(binary, upstream, running_service, True) as port:
        for label in ("compressed", "mixed", "nonempty"):
            entry = {}
            for protocol in ("udp", "tcp"):
                reply = dns_query(port, f"{label}.test.", 255, protocol)
                # 第二次查询会读缓存，排除随时间变化的 TTL，保留原始记录数据。
                entry[protocol] = {
                    "flags": reply["flags"],
                    "records": [[record[1], record[4]] for record in reply["answers"]],
                }
            if label != "nonempty":
                entry["queries"] = upstream.queries[label.encode()]
            results[f"controller-dns-wire-{label}"] = entry
    return results


def exercise_controller_dns_records(binary, running_proxy):
    results = _wire_results(binary)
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
            for label in ("fields", "empty", "addresses", "relay", "locations", "compressed", "options", "timers"):
                results[f"controller-dns-{label}"] = request(port, f"/dns/query?name={label}.test&type=ANY")
            for label in EDNS_RECORDS:
                results[f"controller-dns-opt-{label}"] = request(port, f"/dns/query?name=edns-{label}.test&type=ANY")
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
