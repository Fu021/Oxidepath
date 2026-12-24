"""用例解读 HTTP/2 应答首部用的 HPACK 解码（RFC 7541）。"""

from qpack import huffman

STATIC = tuple(tuple(line.split("|")) for line in """
:authority|
:method|GET
:method|POST
:path|/
:path|/index.html
:scheme|http
:scheme|https
:status|200
:status|204
:status|206
:status|304
:status|400
:status|404
:status|500
accept-charset|
accept-encoding|gzip, deflate
accept-language|
accept-ranges|
accept|
access-control-allow-origin|
age|
allow|
authorization|
cache-control|
content-disposition|
content-encoding|
content-language|
content-length|
content-location|
content-range|
content-type|
cookie|
date|
etag|
expect|
expires|
from|
host|
if-match|
if-modified-since|
if-none-match|
if-range|
if-unmodified-since|
last-modified|
link|
location|
max-forwards|
proxy-authenticate|
proxy-authorization|
range|
referer|
refresh|
retry-after|
server|
set-cookie|
strict-transport-security|
transfer-encoding|
user-agent|
vary|
via|
www-authenticate|
""".strip().split("\n"))


class Decoder:
    """一条连接的解码状态。"""

    def __init__(self):
        self.dynamic = []

    def decode(self, block):
        """返回字段列表，每项为名、值与编码方式。`+` 表示加入动态表，未用霍夫曼编码的另行注明。"""
        offset, result = 0, []

        def integer(bits):
            nonlocal offset
            limit = (1 << bits) - 1
            value = block[offset] & limit
            offset += 1
            shift = 0
            while value >= limit:
                byte = block[offset]
                offset += 1
                value += (byte & 127) << shift
                shift += 7
                if not byte & 128:
                    break
            return value

        def string():
            nonlocal offset
            coded = block[offset] & 128
            size = integer(7)
            data = block[offset:offset + size]
            offset += size
            return (huffman(data) if coded else data).decode("latin-1"), "" if coded else " plain"

        def entry(index):
            return STATIC[index - 1] if index <= len(STATIC) else self.dynamic[index - len(STATIC) - 1]

        while offset < len(block):
            first = block[offset]
            if first & 0x80:
                index = integer(7)
                result.append([*entry(index), "indexed" if index <= len(STATIC) else "dynamic"])
                continue
            if first & 0xe0 == 0x20:
                result.append(["table-size", integer(5)])
                continue
            index = integer(6 if first & 0x40 else 4)
            if index:
                name, plain = entry(index)[0], ""
            else:
                name, plain = string()
            value, other = string()
            kind = ("named" if index else "literal") + ("+" if first & 0x40 else " never" if first & 0x10 else "")
            result.append([name, value, kind + (plain or other)])
            if first & 0x40:
                self.dynamic.insert(0, (name, value))
        return result
