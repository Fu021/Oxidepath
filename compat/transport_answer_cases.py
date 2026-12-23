"""WebSocket、gRPC 与 XHTTP 入站的应答原文。

这些入站在线路上表现为普通的 HTTP 服务。主动探测者不知道密钥，但能看到状态行、头部的名称、大小写和
顺序、`Date`、正文以及连接是否保持，因此逐字节比较：

- HTTP/1.1 记录完整应答和连接是否关闭；HTTP/2 记录每一帧的类型、标志与内容，头部解码后按原顺序比较，
  另比较编码后的长度。
- `Date` 与随机填充的内容换成占位符。填充长度随机，配置中固定为一个值。
- 正常请求连到回显源站，比较应答头与首段数据怎样分帧。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import socket
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

LOOPBACK = "127.0.0.1"
UUID = "5c5d62c4-7f4b-4b62-9a50-2b1f8a0a7c11"
PASSWORD = "transport-answer-loopback-secret"
IDLE = 0.8
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
UPGRADE = (
    "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
)
DATE = re.compile(rb"(\w{3}, \d\d \w{3} \d{4} \d\d:\d\d:\d\d GMT)")

# RFC 7541 附录 B 的码长，码字按长度和符号顺序依次分配。
HUFFMAN_LENGTHS = [
    13, 23, *[28] * 7, 24, 30, 28, 28, 30, *[28] * 8, 30, *[28] * 9,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, *[7] * 14, *[7] * 8, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
]
STATIC = {
    8: (":status", "200"), 9: (":status", "204"), 10: (":status", "206"), 11: (":status", "304"),
    12: (":status", "400"), 13: (":status", "404"), 14: (":status", "500"),
}
STATIC_NAMES = dict(enumerate(
    ":authority :method :method :path :path :scheme :scheme :status :status :status :status :status "
    ":status :status accept-charset accept-encoding accept-language accept-ranges accept "
    "access-control-allow-origin age allow authorization cache-control content-disposition "
    "content-encoding content-language content-length content-location content-range content-type "
    "cookie date etag expect expires from host if-match if-modified-since if-none-match if-range "
    "if-unmodified-since last-modified link location max-forwards proxy-authenticate "
    "proxy-authorization range referer refresh retry-after server set-cookie strict-transport-security "
    "transfer-encoding user-agent vary via www-authenticate".split(), 1,
))


def huffman_codes():
    codes, code, previous = {}, 0, 0
    # 可打印字符的码长都不超过 19，更长的码字不影响它们的分配。
    for length, symbol in sorted((length, symbol) for symbol, length in enumerate(HUFFMAN_LENGTHS)
                                 if length <= 15):
        code <<= length - previous
        codes[length, code] = symbol
        code, previous = code + 1, length
    return codes


HUFFMAN = huffman_codes()


def decode_string(block, offset):
    huffman = block[offset] & 0x80
    length, offset = decode_integer(block, offset, 7)
    data = block[offset:offset + length]
    if huffman:
        text, length_, code = bytearray(), 0, 0
        for bit in "".join(f"{byte:08b}" for byte in data):
            code, length_ = code << 1 | int(bit), length_ + 1
            if (symbol := HUFFMAN.get((length_, code))) is not None:
                text.append(symbol)
                code = length_ = 0
        data = bytes(text)
    return data.decode("latin-1"), offset + length


def decode_integer(block, offset, bits):
    value = block[offset] & (1 << bits) - 1
    offset += 1
    if value == (1 << bits) - 1:
        shift = 0
        while True:
            byte = block[offset]
            offset, value, shift = offset + 1, value + ((byte & 0x7f) << shift), shift + 7
            if byte < 0x80:
                break
    return value, offset


def decode_headers(block, table):
    """按出现顺序解出字段，并给出不含 `Date` 的编码长度：其值的编码长度随时间变化。"""
    fields, offset, sizes = [], 0, [0]
    while offset < len(block):
        sizes.append(offset)
        first = block[offset]
        if first & 0x80:
            index, offset = decode_integer(block, offset, 7)
            fields.append(STATIC[index] if index < 62 else table[index - 62])
            continue
        if first & 0xe0 == 0x20:
            size, offset = decode_integer(block, offset, 5)
            fields.append(("table-size", str(size)))
            continue
        indexed = first & 0x40
        index, offset = decode_integer(block, offset, 6 if indexed else 4)
        if index:
            name = STATIC_NAMES[index] if index < 62 else table[index - 62][0]
        else:
            name, offset = decode_string(block, offset)
        value, offset = decode_string(block, offset)
        fields.append((name, value))
        if indexed:
            table.insert(0, (name, value))
    sizes = [end - start for start, end in zip(sizes[1:], [*sizes[2:], len(block)])]
    size = sum(size for size, (name, _) in zip(sizes, fields) if name != "date")
    return [size, *(f"{name}: {normal(value.encode()).decode()}" for name, value in fields)]


def normal(data):
    data = DATE.sub(b"<date>", data)
    return re.sub(rb"X{16,}", lambda match: b"<%d X>" % len(match[0]), data)


def exchange(port, *writes):
    """依次写出，每次等到应答静默，返回收到的数据和连接的结局。"""
    received = b""
    with socket.create_connection((LOOPBACK, port), 5) as client:
        client.settimeout(IDLE)
        for data in writes:
            try:
                if data is None:
                    client.shutdown(socket.SHUT_WR)
                else:
                    client.sendall(data)
                while chunk := client.recv(65536):
                    received += chunk
                return received, "closed"
            except TimeoutError:
                pass
            except ConnectionError:
                # 关闭时对端是否还有未读数据取决于时序，因此不区分 FIN 与 RST。
                return received, "closed"
    return received, "open"


def http1(port, *writes):
    received, end = exchange(port, *writes)
    return [normal(received).decode("latin-1"), end]


def http2(port, *writes):
    received, end = exchange(port, *writes)
    frames, table = [], []
    while len(received) >= 9:
        size, kind, flags = int.from_bytes(received[:3], "big"), received[3], received[4]
        payload, stream = received[9:9 + size], int.from_bytes(received[5:9], "big")
        if kind == 1:
            content = decode_headers(payload, table)
        elif kind == 0:
            content = normal(payload).decode("latin-1")
        else:
            content = payload.hex()
        frames.append([kind, flags, stream, content])
        received = received[9 + size:]
    # 固定版发出 SETTINGS 确认和连接窗口更新的先后不固定。
    control = [item for item in frames[1:] if item[2] == 0 and item[0] in (4, 8)]
    frames = frames[:1] + sorted(control) + [item for item in frames[1:] if item not in control]
    if received:
        frames.append(received.decode("latin-1"))
    return [frames, end]


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def literal(fields):
    def text(value):
        size = len(value)
        return (bytes([size]) if size < 127 else bytes([127, size - 127])) + value.encode()

    return b"".join(b"\0" + text(name) + text(value) for name, value in fields)


def request(method, path, *extra, stream=1, end=False):
    fields = [(":method", method), (":scheme", "http"), (":path", path), (":authority", "lab.test")]
    return frame(1, 5 if end else 4, stream, literal(fields + list(extra)))


def message(data):
    size = len(data)
    varint = bytes([size]) if size < 128 else bytes([size & 127 | 128, size >> 7])
    body = b"\n" + varint + data
    return b"\0" + len(body).to_bytes(4, "big") + body


def head(line, fields="", host="Host: lab.test\r\n"):
    return f"{line}\r\n{host}{fields}\r\n".encode()


def websocket_requests(path):
    get = f"GET {path} HTTP/1.1"
    wrong = head("GET /wrong HTTP/1.1")
    return {
        "upgrade": [head(get, UPGRADE)],
        "upgrade-early-data": [head(get, UPGRADE + "Sec-WebSocket-Protocol: AAAA\r\n")],
        "upgrade-query": [head(f"GET {path}?ed=2048 HTTP/1.1", UPGRADE)],
        "upgrade-without-key": [head(get, "Connection: Upgrade\r\nUpgrade: websocket\r\n")],
        "upgrade-http10": [head(f"GET {path} HTTP/1.0", UPGRADE)],
        "upgrade-wrong-path": [head("GET /wrong HTTP/1.1", UPGRADE)],
        "plain": [head(get)],
        "wrong-path": [wrong],
        "root": [head("GET / HTTP/1.1")],
        "longer-path": [head(f"GET {path}/more HTTP/1.1")],
        "unclean-path": [head(f"GET /{path} HTTP/1.1")],
        "dotted-path": [head(f"GET /a/..{path}?b=c HTTP/1.1")],
        "absolute-url": [head("GET http://other.test/wrong HTTP/1.1")],
        "head-method": [head("HEAD /wrong HTTP/1.1")],
        "options-star": [head("OPTIONS * HTTP/1.1")],
        "connect": [head("CONNECT lab.test:443 HTTP/1.1")],
        "post-body": [head("POST /wrong HTTP/1.1", "Content-Length: 5\r\n") + b"hello" + wrong],
        "post-chunked": [
            head("POST /wrong HTTP/1.1", "Transfer-Encoding: chunked\r\n") + b"5\r\nhello\r\n0\r\n\r\n" + wrong,
        ],
        "post-body-missing": [head("POST /wrong HTTP/1.1", "Content-Length: 5\r\n")],
        "expect-continue": [
            head("POST /wrong HTTP/1.1", "Content-Length: 5\r\nExpect: 100-continue\r\n"),
        ],
        "expect-unknown": [head("GET /wrong HTTP/1.1", "Expect: other\r\n")],
        "keep-alive": [wrong, head(get), head(get, UPGRADE)],
        "pipelined": [wrong + head(get) + head("GET / HTTP/1.1")],
        "connection-close": [head("GET /wrong HTTP/1.1", "Connection: close\r\n")],
        "http10": [head("GET /wrong HTTP/1.0")],
        "http10-keep-alive": [head("GET /wrong HTTP/1.0", "Connection: keep-alive\r\n")],
        "http10-without-host": [head("GET /wrong HTTP/1.0", host="")],
        "without-host": [head("GET /wrong HTTP/1.1", host="")],
        "two-hosts": [head("GET /wrong HTTP/1.1", "Host: other.test\r\n")],
        "bad-host": [head("GET /wrong HTTP/1.1", host="Host: a b\r\n")],
        "bad-line": [b"GET /wrong\r\n\r\n"],
        "bad-method": [head("G=T /wrong HTTP/1.1")],
        "bad-target": [head("GET wrong HTTP/1.1")],
        "bad-escape": [head("GET /%zz HTTP/1.1")],
        "bad-version": [head("GET /wrong HTTP/3.7")],
        "version-12": [head("GET /wrong HTTP/1.2")],
        "bad-header": [head("GET /wrong HTTP/1.1", "no colon\r\n")],
        "bad-header-name": [head("GET /wrong HTTP/1.1", "A B: c\r\n")],
        "bad-header-value": [head("GET /wrong HTTP/1.1", "A: b\x01c\r\n")],
        "bad-length": [head("POST /wrong HTTP/1.1", "Content-Length: x\r\n")],
        "bad-encoding": [head("POST /wrong HTTP/1.1", "Transfer-Encoding: gzip\r\n")],
        "bare-newlines": [b"GET /wrong HTTP/1.1\nHost: lab.test\n\n"],
        "leading-newline": [b"\r\n" + wrong],
        "http2-preface": [PREFACE + frame(4, 0, 0)],
        "garbage": [bytes(range(1, 60)) + b"\r\n\r\n"],
        "tls-hello": [bytes.fromhex("1603010005010000010000")],
        "partial": [b"GET /wro", None],
        "nothing": [None],
    }


def grpc_requests(protocol_request):
    kind = ("content-type", "application/grpc")
    opening = PREFACE + frame(4, 0, 0)
    good = request("POST", "/lab/Tun", kind, ("te", "trailers"))
    return {
        "settings": [PREFACE + frame(4, 0, 0)],
        "stream": [opening + good],
        "stream-echo": [
            opening + good + frame(0, 0, 1, message(protocol_request)),
            frame(0, 0, 1, message(b"again")), frame(0, 1, 1),
        ],
        "wrong-path": [opening + request("POST", "/wrong", kind)],
        "wrong-path-twice": [
            opening + request("POST", "/wrong", kind, end=True),
            request("POST", "/wrong", kind, stream=3, end=True),
        ],
        "wrong-type": [opening + request("POST", "/lab/Tun", ("content-type", "text/plain"))],
        "wrong-method": [opening + request("GET", "/lab/Tun", kind, end=True)],
        "head-method": [opening + request("HEAD", "/wrong", end=True)],
        "unclean-path": [opening + request("GET", "//wrong", end=True)],
        "grpc-type-prefix": [opening + request("POST", "/lab/Tun", ("content-type", "application/grpc-web"))],
        "malformed-message": [opening + good + frame(0, 0, 1, b"not a grpc message")],
        "ping": [opening + frame(6, 0, 0, b"12345678")],
        "http1": [head("GET / HTTP/1.1")],
        "http1-websocket": [head("GET /ws HTTP/1.1", UPGRADE)],
        "bad-preface": [b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"],
        "garbage": [bytes(range(1, 60)) + b"\r\n\r\n"],
    }


def xhttp_requests():
    padding = "x_padding=" + "X" * 100
    referer = f"Referer: https://lab.test/x/?{padding}\r\n"
    opening = PREFACE + frame(4, 0, 0)
    field = ("referer", f"https://lab.test/x/?{padding}")
    http1_requests = {
        "wrong-path": [head("GET /wrong HTTP/1.1")],
        "root": [head("GET / HTTP/1.1")],
        "unclean-path": [head("GET //wrong HTTP/1.1")],
        "head-method": [head("HEAD /wrong HTTP/1.1")],
        "options-star": [head("OPTIONS * HTTP/1.1")],
        "connection-close": [head("GET /x/ HTTP/1.1", "Connection: close\r\n")],
        "without-padding": [head("GET /x/ HTTP/1.1")],
        "options": [head("OPTIONS /x/ HTTP/1.1", "Origin: https://lab.test\r\n")],
        "options-preflight": [head(
            "OPTIONS /x/ HTTP/1.1", "Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: a\r\n",
        )],
        "get-without-session": [head("GET /x/ HTTP/1.1", referer)],
        "download": [head(f"GET /x/{UUID} HTTP/1.1", referer)],
        "packet": [head(f"POST /x/{UUID}/0 HTTP/1.1", referer + "Content-Length: 5\r\n") + b"hello"],
        "packet-empty": [head(f"POST /x/{UUID}/0 HTTP/1.1", referer + "Content-Length: 0\r\n")],
        "packet-bad-sequence": [head(f"POST /x/{UUID}/a HTTP/1.1", referer + "Content-Length: 5\r\n") + b"hello"],
        "stream-up": [head(f"POST /x/{UUID} HTTP/1.1", referer + "Transfer-Encoding: chunked\r\n")],
        "stream-one": [head("POST /x/ HTTP/1.1", referer + "Transfer-Encoding: chunked\r\n")],
        "keep-alive": [head("GET /wrong HTTP/1.1"), head("GET /x/ HTTP/1.1")],
        "without-host": [head("GET /x/ HTTP/1.1", host="")],
        "bad-line": [b"GET /wrong\r\n\r\n"],
        "garbage": [bytes(range(1, 60)) + b"\r\n\r\n"],
    }
    http2_requests = {
        "settings": [opening],
        "wrong-path": [opening + request("GET", "/wrong", end=True)],
        "unclean-path": [opening + request("GET", "//wrong", end=True)],
        "head-method": [opening + request("HEAD", "/x/", end=True)],
        "without-padding": [opening + request("GET", "/x/", end=True)],
        "options": [opening + request("OPTIONS", "/x/", ("origin", "https://lab.test"), end=True)],
        "download": [opening + request("GET", f"/x/{UUID}", field, end=True)],
        "packet": [opening + request("POST", f"/x/{UUID}/0", field) + frame(0, 1, 1, b"hello")],
        "stream-up": [opening + request("POST", f"/x/{UUID}", field)],
        "stream-one": [opening + request("POST", "/x/", field)],
    }
    return http1_requests, http2_requests


def vless_request(port):
    return (b"\0" + bytes.fromhex(UUID.replace("-", "")) + b"\0\1" + port.to_bytes(2, "big")
            + b"\1" + socket.inet_aton(LOOPBACK) + b"first payload")


def observe(binary, only=None):
    from reload_cases import available_ports
    from run import running_service
    from shadowsocks_cases import stream_origin

    vless = {"type": "vless", "users": [{"username": "u", "uuid": UUID}], "allow-insecure": True}
    vmess = {"type": "vmess", "users": [{"username": "u", "uuid": UUID, "alterId": 0}]}
    trojan = {"type": "trojan", "users": [{"username": "u", "password": PASSWORD}], "allow-insecure": True}
    grpc = {"grpc-service-name": "lab"}
    xhttp = {"xhttp-config": {"path": "/x", "x-padding-bytes": "100"}}
    inbounds = {
        "vless-ws": vless | {"ws-path": "/ws"},
        "vmess-ws": vmess | {"ws-path": "/ws"},
        "trojan-ws": trojan | {"ws-path": "/ws"},
        "vless-ws-tree": vless | {"ws-path": "/ws/"},
        "vless-grpc": vless | grpc,
        "vmess-grpc": vmess | grpc,
        "trojan-grpc": trojan | grpc,
        "vless-both": vless | grpc | {"ws-path": "/ws"},
        "vless-xhttp": vless | xhttp,
        "vless-all": vless | xhttp | grpc | {"ws-path": "/ws"},
    }
    if only:
        inbounds = {name: value for name, value in inbounds.items() if name in only}
    results = {}
    with stream_origin() as origin, ThreadPoolExecutor(24) as pool:
        ready, *ports = available_ports(len(inbounds) + 1)
        config = {
            "mixed-port": ready,
            "listeners": [
                {"name": name, "listen": LOOPBACK, "port": port, **fields}
                for (name, fields), port in zip(inbounds.items(), ports)
            ],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), ready):
            pending = {}
            for (name, fields), port in zip(inbounds.items(), ports):
                groups = []
                if "ws-path" in fields:
                    groups.append((http1, "", websocket_requests(fields["ws-path"].rstrip("/"))))
                if "grpc-service-name" in fields:
                    groups.append((http2, "h2-", grpc_requests(vless_request(origin))))
                if "xhttp-config" in fields:
                    first, second = xhttp_requests()
                    groups += [(http1, "xhttp-", first), (http2, "xhttp-h2-", second)]
                for probe, prefix, requests in groups:
                    for label, writes in requests.items():
                        if label == "stream-echo" and fields["type"] != "vless":
                            continue
                        if probe is http2 and label.startswith(("http1", "bad-preface", "garbage")):
                            pending[f"{name}-{prefix}{label}"] = pool.submit(http1, port, *writes)
                            continue
                        if label == "http2-preface" and "grpc-service-name" in fields:
                            pending[f"{name}-{prefix}{label}"] = pool.submit(http2, port, *writes)
                            continue
                        if prefix.startswith("xhttp"):
                            # 会话由路径标识，各用例错开。
                            session = f"{prefix}{label}".encode()
                            writes = [data.replace(UUID.encode(), session.ljust(36, b"-")) for data in writes]
                        pending[f"{name}-{prefix}{label}"] = pool.submit(probe, port, *writes)
            results = {name: future.result() for name, future in pending.items()}
    return results


def main():
    import run

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        reference = run.install_reference(args.reference_archive, Path(directory))
        expected = observe(reference, args.only)
        run.compare(expected, observe(reference, args.only), "reference repeat")
        if args.observe:
            print(json.dumps(expected, indent=1, ensure_ascii=False))
        if args.candidate:
            run.compare(expected, observe(args.candidate.resolve(), args.only), "candidate")
            print(f"Candidate matches reference on {len(expected)} transport answers.")


if __name__ == "__main__":
    main()
