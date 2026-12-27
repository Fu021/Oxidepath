"""HTTP 代理转发时线路上的请求与应答，与固定版逐字节对比。

客户端和源站都是裸 TCP。每个用例发送一段原始请求，记录源站收到的字节，再由源站返回一段原始应答，记录
客户端收到的字节，以及两侧连接是否保持。端口在比较前替换为占位符。

`KEPT` 中的用例只比较源站一侧。源站没有给出长度时，Oxidepath 对 HTTP/1.1 源站的应答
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
from http_origin_idle_cases import CLIENT, OK, receive, warm  # noqa: E402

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
    "old-post": request(HOST, AGENT, KEEP, "Content-Length: 3", method="POST", version="1.0", body=b"abc"),
    "old-post-connection": request(HOST, AGENT, KEEP, "Connection: keep-alive", "Content-Length: 3",
                                   method="POST", version="1.0", body=b"abc"),
    "post-closes": request(HOST, AGENT, KEEP, "Connection: close", "Accept: */*", "Content-Length: 3",
                           method="POST", body=b"abc"),
    "expect": request(HOST, AGENT, KEEP, "Expect: 100-continue", "Content-Length: 3", method="POST", body=b"abc"),
    "expect-case": request(HOST, AGENT, KEEP, "Expect: 100-Continue", "Content-Length: 3", method="POST", body=b"abc"),
    "expect-other": request(HOST, AGENT, KEEP, "Expect: yes", "Content-Length: 3", method="POST", body=b"abc"),
    "expect-opaque": request(HOST, AGENT, KEEP, "Expect: !100-continue", "Content-Length: 3", method="POST", body=b"abc"),
    "expect-empty": request(HOST, AGENT, KEEP, "Expect:", "Content-Length: 3", method="POST", body=b"abc"),
    "expect-custom": request(HOST, AGENT, KEEP, "X-Oxidepath-Forward-Expect: user", "Expect: yes"),
    "expect-twice": request(HOST, KEEP, "Expect: 100-continue", "Expect: next", "Content-Length: 3",
                            method="POST", body=b"abc"),
    "expect-last": request(HOST, KEEP, "Expect: first", "Expect: 100-continue", "Content-Length: 3",
                           method="POST", body=b"abc"),
    "expect-hop": request(HOST, KEEP, "Connection: Expect", "Expect: 100-continue", "Content-Length: 3",
                          method="POST", body=b"abc"),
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
    "reply-bare-status", "reply-empty-until-close", "reply-head-chunked", "reply-head-without-length",
    "reply-until-close", "reply-until-close-to-old-client", "upgrade-refused",
}
UPGRADE = request(HOST, AGENT, "Connection: Upgrade", "Upgrade: websocket", "sec-websocket-key: x", "accept: */*")
SWITCH = b"HTTP/1.1 101 Changing\r\nupgrade: websocket\r\nconnection: Upgrade\r\nx-lower: 1\r\n\r\n"


def cases():
    for name, sent in REQUESTS.items():
        yield f"request-{name}", (sent, OK, False)
    for name, answer in REPLIES.items():
        yield f"reply-{name}", (PLAIN, answer, "until-close" in name)
    # 源站先发最终响应。客户端暂不补齐 POST 正文，观察上游是否及时断开。
    for name, framing, start in (
        ("expect", ("Expect: 100-continue", "Content-Length: 3"), b""),
        ("length", ("Content-Length: 3",), b""),
        ("partial", ("Content-Length: 3",), b"a"),
        ("chunked", ("Transfer-Encoding: chunked",), b""),
    ):
        sent = request(HOST, AGENT, KEEP, *framing, method="POST", body=start)
        for code in ("200 OK", "417 Expectation Failed"):
            yield f"reply-early-final-{name}-{code[:3]}", (sent, reply(status=code), False)
    head = request(HOST, AGENT, KEEP, method="HEAD")
    yield "reply-head", (head, OK[:-2], False)
    yield "reply-head-without-length", (head, b"HTTP/1.1 200 OK\r\n\r\n", False)
    yield "reply-head-chunked", (head, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", False)
    old = REQUESTS["old-client-keep"]
    yield "reply-chunked-to-old-client", (old, REPLIES["chunked"], False)
    yield "reply-chunked-to-old-without-keep-alive", (REQUESTS["old-client"], REPLIES["chunked"], False)
    yield "reply-old-to-old-client", (old, REPLIES["old-origin"], False)
    yield "reply-old-until-close-to-old-client", (old, REPLIES["old-origin-until-close"], True)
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


def reuse(proxy, first_version, second_version):
    """分块应答结束后在同一个客户端连接上访问另一源站，验证两个方向的版本切换。"""
    with socket.create_server((LOOPBACK, 0)) as first, socket.create_server((LOOPBACK, 0)) as second, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as client:
        def exchange(origin, query, response):
            origin.settimeout(TIMEOUT)
            host = f"{LOOPBACK}:{origin.getsockname()[1]}".encode()
            client.sendall(query.replace(b"{host}", host))
            peer, _ = origin.accept()
            with peer:
                peer.settimeout(TIMEOUT)
                receive(peer, b"\r\n\r\n")
                peer.sendall(response)
            data, state = read(client, TIMEOUT)
            return {"client": data.decode("latin-1"), "client-state": state}

        result = [exchange(first, request(HOST, AGENT, KEEP, version=first_version), REPLIES["chunked"])]
        if result[0]["client-state"] == "open":
            result.append(exchange(second, request(HOST, AGENT, version=second_version), OK))
        return result


def wait_continue(proxy, version, scenario, provisional):
    """请求头先到，正文稍后再发送。分别记录主动、源站临时和最终应答。"""
    with socket.create_server((LOOPBACK, 0)) as origin, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as client:
        origin.settimeout(TIMEOUT)
        host = f"{LOOPBACK}:{origin.getsockname()[1]}".encode()
        query = request(HOST, AGENT, KEEP, "Expect: 100-continue", "Content-Length: 3",
                        method="POST", version=version)
        client.sendall(query.replace(b"{host}", host))
        peer, _ = origin.accept()
        with peer:
            peer.settimeout(TIMEOUT)
            head = receive(peer, b"\r\n\r\n")
            unsolicited, _ = read(client, .2)
            if provisional:
                peer.sendall(provisional)
            early, _ = read(client, TIMEOUT if scenario == "reject" else .2)
            try:
                client.sendall(b"abc")
            except ConnectionError:
                if scenario != "reject":
                    raise
            body, origin_state = read(peer, 1)
            if scenario != "reject":
                peer.sendall(OK)
            final, _ = read(client, .3 if scenario == "reject" else TIMEOUT)
            return {
                "origin": head.replace(host, b"{host}").decode("latin-1"),
                "before-reply": unsolicited.decode("latin-1"), "before-body": early.decode("latin-1"),
                "body": body.decode("latin-1"), "final": final.decode("latin-1"),
                "origin-closed-on-rejection": scenario == "reject" and origin_state != "open",
            }


def overlapping_bodies(proxy, framing, code):
    """源站写完部分应答后再传请求正文，完整应答后尝试复用上游。"""
    with socket.create_server((LOOPBACK, 0)) as origin, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as client:
        origin.settimeout(TIMEOUT)
        host = f"{LOOPBACK}:{origin.getsockname()[1]}".encode()
        chunked = framing == "chunked"
        length = "Transfer-Encoding: chunked" if chunked else "Content-Length: 3"
        fields = ("Expect: 100-continue",) if framing == "expect" else ()
        query = request(HOST, AGENT, KEEP, *fields, length, method="POST")
        client.sendall(query.replace(b"{host}", host))
        peer, _ = origin.accept()
        with peer:
            peer.settimeout(TIMEOUT)
            head = receive(peer, b"\r\n\r\n")
            start, end = b"begin", b"z" * 32768 + b"end"
            response = reply(status=code, body=start + end)
            peer.sendall(response[:-len(end)])
            early = receive(client, start)
            client.sendall(CHUNKED if chunked else b"abc")
            body = receive(peer, b"0\r\n\r\n" if chunked else b"abc")
            peer.sendall(end)
            final = receive(client, b"end")
            client.sendall(PLAIN.replace(b"{host}", host))
            try:
                next_head = receive(peer, b"\r\n\r\n")
            except (EOFError, ConnectionError, TimeoutError):
                next_head = b""
            else:
                peer.sendall(OK)
                receive(client, b"ok")
            return {
                "origin": head.replace(host, b"{host}").decode("latin-1"),
                "early": early.decode("latin-1"), "sent": body.decode("latin-1"),
                "complete": final == end,
                "reused": next_head.replace(host, b"{host}").decode("latin-1"),
            }


def reuse_after_final(proxy, framing):
    """响应已经结束，再补齐 POST 正文。保活连接上的 GET 必须完整抵达新上游。"""
    with socket.create_server((LOOPBACK, 0)) as origin, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as client:
        origin.settimeout(TIMEOUT)
        host = f"{LOOPBACK}:{origin.getsockname()[1]}".encode()
        fields = ("Expect: 100-continue",) if framing == "expect" else ()
        chunked = framing == "chunked"
        length = "Transfer-Encoding: chunked" if chunked else "Content-Length: 3"
        start = b"a" if framing == "partial" else b""
        query = request(HOST, KEEP, *fields, length, method="POST", body=start)
        client.sendall(query.replace(b"{host}", host))
        with origin.accept()[0] as peer:
            peer.settimeout(TIMEOUT)
            receive(peer, b"\r\n\r\n" + start)
            peer.sendall(reply(status="417 Expectation Failed", body=b"no"))
            assert receive(client, b"no").startswith(b"HTTP/1.1 417 ")
            assert peer.recv(1) == b""
        rest = CHUNKED if chunked else b"abc"[len(start):]
        follow = request(HOST, KEEP, path="/next").replace(b"{host}", host)
        client.sendall(rest + follow)
        with origin.accept()[0] as peer:
            peer.settimeout(TIMEOUT)
            assert receive(peer, b"\r\n\r\n").startswith(b"GET /next HTTP/1.1\r\n")
            peer.sendall(OK)
            assert receive(client, b"ok").startswith(b"HTTP/1.1 200 ")


def body_after_head(source):
    """按实际转发的消息边界读取，避免把调用方的分块大小当成线路要求。"""
    head = []
    while True:
        line = source.readline(64 * 1024)
        if line == b"\r\n":
            break
        if not line.endswith(b"\r\n"):
            raise EOFError("incomplete HTTP head")
        head.append(line.lower().strip())
    if b"transfer-encoding: chunked" in head:
        chunks = []
        while True:
            size = int(source.readline().split(b";", 1)[0], 16)
            if size == 0:
                while (line := source.readline()) != b"\r\n":
                    if not line:
                        raise EOFError("incomplete trailer")
                break
            chunks.append(source.read(size))
            if source.read(2) != b"\r\n":
                raise ValueError("missing chunk delimiter")
        data = b"".join(chunks)
    else:
        length = next((int(h.split(b":")[1]) for h in head if h.startswith(b"content-length:")), 0)
        data = source.read(length)
    return head[0].decode(), data


def streamed_upload(proxy, length, framing, last):
    """同一次写入中结束大正文、发送下一条请求，CONNECT 还携带首段隧道数据。"""
    body = (bytes(range(256)) * (length // 256 + 1))[:length]
    with socket.create_server((LOOPBACK, 0)) as first, socket.create_server((LOOPBACK, 0)) as second, \
            socket.create_connection((LOOPBACK, proxy), TIMEOUT, CLIENT) as client, client.makefile("rb") as reader:
        for origin in (first, second):
            origin.settimeout(TIMEOUT)
        a, b = (f"{LOOPBACK}:{s.getsockname()[1]}".encode() for s in (first, second))
        if framing == "length":
            header = f"Content-Length: {length}"
            prefix, tail = body[:-1], body[-1:]
        else:
            header = "Transfer-Encoding: chunked"
            prefix = f"{length - 1:x};test=yes\r\n".encode() + body[:-1]
            tail = b"\r\n1\r\n" + body[-1:] + b"\r\n0\r\n\r\n"
        payload = bytes(range(256)) * 32 + b"tail"
        if last == "get":
            next_request = request(HOST, AGENT, path="/next").replace(b"{host}", b)
        else:
            next_request = b"CONNECT " + b + b" HTTP/1.1\r\nHost: " + b + b"\r\n\r\n" + payload
        head = request(HOST, AGENT, KEEP, header, method="POST", path="/data").replace(b"{host}", a)
        client.sendall(head + prefix)
        peer, _ = first.accept()
        with peer, peer.makefile("rb") as stream:
            peer.settimeout(TIMEOUT)
            client.sendall(tail + next_request)
            line, received = body_after_head(stream)
            assert line == "post /data http/1.1" and received == body
            peer.sendall(OK)
            status, answer = body_after_head(reader)
            assert b"ok" == answer and " 200 " in status
            remote, _ = second.accept()
            with remote, remote.makefile("rb") as dest:
                remote.settimeout(TIMEOUT)
                if last == "get":
                    assert body_after_head(dest) == ("get /next http/1.1", b"")
                    remote.sendall(OK)
                    second_status, answer = body_after_head(reader)
                    assert answer == b"ok"
                    echoed = 0
                else:
                    second_status, _ = body_after_head(reader)
                    received = dest.read(len(payload))
                    assert received == payload
                    remote.sendall(received)
                    assert reader.read(len(payload)) == payload
                    echoed = len(payload)
                assert " 200 " in second_status
        return {"posted": length, "first": status, "next": second_status, "echoed": echoed}


def streamed_cases(proxy):
    return {
        f"streamed-{framing}-{length}-{last}": streamed_upload(proxy, length, framing, last)
        for length in (8191, 8192, 8193, 65537)
        for framing in ("length", "chunked") for last in ("get", "connect")
    }


def exercise(binary, *, check_reuse=False):
    from reload_cases import available_ports
    from run import running_service

    proxy, = available_ports(1)
    config = {"mixed-port": proxy, "rules": ["MATCH,DIRECT"], "hosts": {"other.test": LOOPBACK}}
    plans = dict(cases())
    with running_service(binary, json.dumps(config), proxy), ThreadPoolExecutor(8) as pool:
        warm(proxy)
        observed = dict(zip(plans, pool.map(lambda plan: measure(proxy, *plan), plans.values())))
        responses = {
            "silent": b"",
            "continue": b"HTTP/1.1 100 Continue\r\n\r\n",
            "hints": b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n",
            "reject": reply(status="417 Expectation Failed", body=b"no"),
        }
        overlap = {
            f"overlap-{framing}-{code[:3]}": pool.submit(overlapping_bodies, proxy, framing, code)
            for framing in ("expect", "length", "chunked") for code in ("200 OK", "417 Expectation Failed")
        }
        delayed = {
            f"expect-{version}-{scenario}": pool.submit(wait_continue, proxy, version, scenario, response)
            for version in ("1.0", "1.1") for scenario, response in responses.items()
        }
        observed.update((name, future.result()) for name, future in delayed.items())
        observed.update((name, future.result()) for name, future in overlap.items())
        for first, second in (("1.0", "1.1"), ("1.1", "1.0"), ("1.0", "1.0")):
            observed[f"reuse-chunked-{first}-{second}"] = reuse(proxy, first, second)
        observed.update(streamed_cases(proxy))
        if check_reuse:
            for framing in ("length", "partial", "chunked", "expect"):
                reuse_after_final(proxy, framing)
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
        actual = exercise(args.candidate.resolve(), check_reuse=True)
        failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
        for name in sorted(failures):
            print(f"{name}:\n  expected {expected.get(name)}\n  observed {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"http-forward-wire: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
