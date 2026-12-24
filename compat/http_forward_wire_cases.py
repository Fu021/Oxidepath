"""HTTP 代理转发时线路上的请求与应答，与固定版逐字节对比。

客户端和源站都是裸 TCP。每个用例发送一段原始请求，记录源站收到的字节，再由源站返回一段原始应答，记录
客户端收到的字节，以及两侧连接是否保持。端口在比较前替换为占位符。

`KEPT` 中的用例只比较源站一侧。Oxidepath 对 HTTP/1.0 客户端以 HTTP/1.0 应答且不用分块编码，源站没有给出长度时
改用分块编码并保持连接，拒绝升级时声明 `Connection: close`，状态行缺少原因短语时不重复状态码，HEAD 应答不带
分块标头。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402
from http_origin_idle_cases import CLIENT, OK, warm  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "http_forward_wire_expected.json"
KEEP = "Proxy-Connection: keep-alive"
AGENT = "User-Agent: probe/1.0"


def request(*fields, method="GET", path="/", version="1.1", body=b""):
    return "\r\n".join((f"{method} http://{{host}}{path} HTTP/{version}", *fields, "", "")).encode() + body


def reply(*fields, status="200 OK", version="1.1", body=b"ok", length=True):
    lengths = (f"Content-Length: {len(body)}",) if length else ()
    return "\r\n".join((f"HTTP/{version} {status}", *lengths, *fields, "", "")).encode() + body


HOST = "Host: {host}"
PLAIN = request(HOST, AGENT, KEEP)
CHUNKED = b"3\r\nabc\r\n0\r\n\r\n"
REQUESTS = {
    "plain": PLAIN,
    "no-agent": request(HOST, KEEP),
    "empty-agent": request(HOST, "User-Agent:", KEEP),
    "two-agents": request(HOST, "User-Agent: a", "User-Agent: b", KEEP),
    "order-and-case": request(
        "x-lower: 1", "ACCEPT: */*", "X-Upper-CASE: 2", HOST, "cookie: a=1", "accept-Language: zh", AGENT,
        "Cookie: b=2", "X-Repeated: 1", "etag: x", "x-repeated: 2", "WWW-authenticate: x", KEEP,
    ),
    "odd-names": request(HOST, AGENT, "x_under_score: 1", "x.dot: 2", "1digit: 3", "a--b: 4", KEEP),
    "odd-values": request(HOST, AGENT, "X-Spaces:   padded value  ", "X-Empty:", "X-Tab: a\tb", "X-High: \u00e9", KEEP),
    "hop-by-hop": request(
        HOST, AGENT, "Connection: X-Named, keep-alive", "X-Named: 1", "Keep-Alive: timeout=9", "TE: trailers",
        "Proxy-Authorization: Basic YTpi", "Proxy-Authenticate: x", "Trailers: x", KEEP,
    ),
    "content-length": request(HOST, AGENT, "Content-Type: text/plain", "Content-Length: 4", KEEP, method="POST", body=b"body"),
    "post-without-length": request(HOST, AGENT, KEEP, method="POST"),
    "post-zero-length": request(HOST, AGENT, "Content-Length: 0", KEEP, method="POST"),
    "get-zero-length": request(HOST, AGENT, "Content-Length: 0", KEEP),
    "get-with-body": request(HOST, AGENT, "Content-Length: 4", KEEP, body=b"body"),
    "chunked": request(HOST, AGENT, "Transfer-Encoding: chunked", KEEP, method="POST", body=CHUNKED),
    "chunked-empty": request(HOST, AGENT, "Transfer-Encoding: chunked", KEEP, method="PUT", body=b"0\r\n\r\n"),
    "chunked-trailer": request(
        HOST, AGENT, "Trailer: X-Sum", "Transfer-Encoding: chunked", KEEP, method="POST",
        body=b"3\r\nabc\r\n0\r\nX-Sum: 1\r\n\r\n",
    ),
    "old-client": request(HOST, AGENT, version="1.0"),
    "old-client-keep": request(HOST, AGENT, KEEP, version="1.0"),
    "no-host": request(AGENT, KEEP),
    "other-host": request("Host: other.test:{port}", AGENT, KEEP),
    "no-keep-alive": request(HOST, AGENT),
    "query": request(HOST, AGENT, KEEP, path="/a%20b/../c?x=1&y=%zz"),
    "raw-path": request(HOST, AGENT, KEEP, path="//double//slash;p=1?"),
    "no-path": request(HOST, AGENT, KEEP, path=""),
    "query-without-path": request(HOST, AGENT, KEEP, path="?x=1"),
    "quoted-path": request(HOST, AGENT, KEEP, path="/\"<>|^`{{}}"),
    "escaped-path": request(HOST, AGENT, KEEP, path="/a%2fb%20c(d)[e]!*'"),
    "escaped-and-quoted-path": request(HOST, AGENT, KEEP, path="/a%2fb(d)|é#x"),
    "odd-query": request(HOST, AGENT, KEEP, path="/?q={{a}}|^`[b]\\'é"),
    "credentials": b"GET http://us%65r:pass@{host}/ HTTP/1.1\r\nHost: {host}\r\nUser-Agent: a\r\n" + KEEP.encode() + b"\r\n\r\n",
    "credentials-and-header": (
        b"GET http://user:pass@{host}/ HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer x\r\nUser-Agent: a\r\n"
        + KEEP.encode() + b"\r\n\r\n"
    ),
    "client-closes": request(HOST, AGENT, "Connection: close", KEEP),
    "old-client-connection": request(HOST, AGENT, "Connection: keep-alive", KEEP, version="1.0"),
    "options": request(HOST, AGENT, KEEP, method="OPTIONS", path=""),
    "custom-method": request(HOST, AGENT, KEEP, method="PROPFIND"),
    "range": request(HOST, AGENT, "Range: bytes=0-1", "If-None-Match: \"x\"", KEEP),
}
REPLIES = {
    "order-and-case": reply(
        "x-lower: 1", "SERVER: s", "set-cookie: a=1", "Date: now", "Set-Cookie: b=2", "etag: \"x\"", "Content-type: text/plain",
    ),
    "hop-by-hop": reply("Connection: X-Named", "X-Named: 1", "Keep-Alive: timeout=9", "Proxy-Connection: x", "Upgrade: h2c"),
    "custom-reason": reply(status="200 Fine"),
    "no-reason": reply(status="200 "),
    "bare-status": reply(status="200"),
    "unknown-status": reply(status="299 Odd Reason"),
    "large-status": reply(status="799 Large"),
    "error-reason": reply(status="404 Nothing Here"),
    "no-content": reply(status="204 No Content", body=b"", length=False),
    "no-content-length": reply(status="204 No Content", body=b""),
    "not-modified": reply("ETag: x", status="304 Not Modified", body=b"", length=False),
    "not-modified-length": reply("Content-Length: 9", status="304 Not Modified", body=b"", length=False),
    "empty": reply(body=b""),
    "chunked": reply("Transfer-Encoding: chunked", body=b"2\r\nok\r\n0\r\n\r\n", length=False),
    "chunked-trailer": reply(
        "Trailer: X-Sum", "Transfer-Encoding: chunked", body=b"2\r\nok\r\n0\r\nX-Sum: 1\r\n\r\n", length=False,
    ),
    "until-close": reply(length=False),
    "empty-until-close": reply(body=b"", length=False),
    "old-origin": reply(version="1.0"),
    "old-origin-until-close": reply(version="1.0", length=False),
    "origin-closes": reply("Connection: close"),
    "early-hints": b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + OK,
    "continue": b"HTTP/1.1 100 Continue\r\n\r\n" + OK,
    "odd-values": reply("X-Spaces:   padded  ", "X-Empty:", "X-High: \u00e9"),
    "gzip": reply("Content-Encoding: gzip", "Vary: Accept-Encoding"),
}
KEPT = {
    "reply-bare-status", "reply-chunked-to-old-client", "reply-empty-until-close", "reply-head-chunked",
    "reply-head-without-length", "reply-old-origin-until-close", "reply-until-close",
    "reply-until-close-to-old-client", "request-old-client", "request-old-client-connection",
    "request-old-client-keep", "upgrade-refused",
}
UPGRADE = request(HOST, AGENT, "Connection: Upgrade", "Upgrade: websocket", "sec-websocket-key: x", "accept: */*")
SWITCH = b"HTTP/1.1 101 Changing\r\nupgrade: websocket\r\nconnection: Upgrade\r\nx-lower: 1\r\n\r\n"


def cases():
    for name, sent in REQUESTS.items():
        yield f"request-{name}", (sent, OK, False)
    for name, answer in REPLIES.items():
        yield f"reply-{name}", (PLAIN, answer, "until-close" in name)
    head = request(HOST, AGENT, KEEP, method="HEAD")
    yield "reply-head", (head, OK[:-2], False)
    yield "reply-head-without-length", (head, b"HTTP/1.1 200 OK\r\n\r\n", False)
    yield "reply-head-chunked", (head, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", False)
    old = REQUESTS["old-client-keep"]
    yield "reply-chunked-to-old-client", (old, REPLIES["chunked"], False)
    yield "reply-until-close-to-old-client", (old, REPLIES["until-close"], True)
    yield "reply-chunked-without-keep-alive", (REQUESTS["no-keep-alive"], REPLIES["chunked"], False)
    yield "upgrade-accepted", (UPGRADE, SWITCH, False)
    yield "upgrade-refused", (UPGRADE, reply("x-lower: 1", status="426 No Way"), False)


def read(stream, wait):
    """读到停顿或结束。"""
    data = b""
    stream.settimeout(wait)
    try:
        while received := stream.recv(65536):
            data += received
            stream.settimeout(.3)
    except TimeoutError:
        return data, "open"
    except ConnectionError:
        return data, "reset"
    return data, "closed"


def measure(proxy, sent, answer, closes):
    with socket.create_server((LOOPBACK, 0)) as origin, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as client:
        origin.settimeout(1.5)
        port = origin.getsockname()[1]
        client.sendall(sent.replace(b"{host}", f"{LOOPBACK}:{port}".encode()).replace(b"{port}", str(port).encode())
                       .replace(b"{{", b"{").replace(b"}}", b"}"))

        def text(data):
            return data.decode("latin-1").replace(str(port), "PORT")

        try:
            site, _ = origin.accept()
        except TimeoutError:
            received, state = read(client, .5)
            return {"origin": None, "client": text(received), "client-state": state}
        with site:
            seen, _ = read(site, 2)
            site.sendall(answer)
            if closes:
                site.shutdown(socket.SHUT_WR)
            received, state = read(client, 1.5)
            rest, site_state = read(site, .3)
        return {
            "origin": text(seen + rest), "client": text(received), "client-state": state,
            "origin-state": None if closes else site_state,
        }


def exercise(binary):
    from reload_cases import available_ports
    from run import running_service

    proxy, = available_ports(1)
    config = {"mixed-port": proxy, "rules": ["MATCH,DIRECT"], "hosts": {"other.test": LOOPBACK}}
    plans = dict(cases())
    with running_service(binary, json.dumps(config), proxy), ThreadPoolExecutor(8) as pool:
        warm(proxy)
        observed = dict(zip(plans, pool.map(lambda plan: measure(proxy, *plan), plans.values())))
    return {name: {"origin": result["origin"]} if name in KEPT else result for name, result in observed.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite http_forward_wire_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
        for name in sorted(failures):
            print(f"{name}:\n  expected {expected.get(name)}\n  observed {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"http-forward-wire: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
