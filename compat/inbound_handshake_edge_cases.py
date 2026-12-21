"""HTTP 与 SOCKS5 入站握手的认证与请求边界，与固定版对比。

`authentication` 含冒号密码、空用户名、重复用户名和空密码等记录。HTTP 侧经 mixed 端口发 CONNECT，
覆盖 `Basic` 前缀缺空格或改用制表符、双空格、无填充与末位非规范的 base64、首尾空白、无冒号凭据、
多个 `Proxy-Authorization` 头等写法；SOCKS5 侧覆盖空用户名、空密码、子协商版本号不为 1、
不提供方法的问候和重复用户名。每个 CONNECT 成功后都向回环源站发数据，确认隧道确实建立。
认证通过后的 SOCKS5 请求另覆盖版本号与保留字节不为规定值、BIND 与未知命令、未知地址类型和空域名，
记录应答码或连接被关闭；问候、凭据和请求在一次写入中送达的流水线写法单独记录。
"""

import argparse
import base64
import json
import os
from pathlib import Path
import socket
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, TIMEOUT  # noqa: E402
from inbound_cases import wait_for_tunnel  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "inbound_handshake_edge_expected.json"
USERS = ["operator:pass:word", ":blank", "dup:first", "dup:second", "legacy:", "plain", "url:x>>?"]


def encode(credential):
    return base64.b64encode(credential.encode()).decode()


def noncanonical(credential):
    """Base64 whose last symbol carries non-zero padding bits; lenient decoders accept it."""
    encoded = encode(credential)
    data = encoded.rstrip("=")
    assert data != encoded
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    last = alphabet.index(data[-1])
    assert last & 0b11 == 0
    return data[:-1] + alphabet[last | 0b01] + encoded[len(data):]


def tunnel_works(client, origin):
    client.sendall(b"ping")
    try:
        peer = origin.accept()[0]
    except TimeoutError:
        return "origin-not-reached"
    with peer:
        peer.settimeout(TIMEOUT)
        if peer.recv(4, socket.MSG_WAITALL) != b"ping":
            return False
        peer.sendall(b"pong")
    return client.recv(4, socket.MSG_WAITALL) == b"pong"


def http_connect(port, origin, headers):
    target = f"{LOOPBACK}:{origin.getsockname()[1]}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}", *headers]
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        status = stream.readline().decode().split(" ", 2)[1]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        if status != "200":
            return status
        return [status, tunnel_works(client, origin)]


def socks_connect(port, origin, greeting, subnegotiation):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        client.sendall(greeting)
        replies = [client.recv(2, socket.MSG_WAITALL).hex()]
        if replies[0] != "0502":
            return replies
        client.sendall(subnegotiation)
        try:
            replies.append(client.recv(2, socket.MSG_WAITALL).hex())
        except ConnectionResetError:
            replies.append("reset")
        if replies[-1] != "0100":
            return replies
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + origin.getsockname()[1].to_bytes(2, "big"))
        replies.append(client.recv(10, socket.MSG_WAITALL)[:2].hex())
        replies.append(tunnel_works(client, origin))
        return replies


def socks_request(port, origin, request):
    """Authenticates, sends a raw SOCKS5 request and reports the reply code or how the server ended."""
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        client.sendall(b"\x05\x01\x02")
        assert client.recv(2, socket.MSG_WAITALL) == b"\x05\x02"
        client.sendall(subnegotiation("operator", "pass:word"))
        assert client.recv(2, socket.MSG_WAITALL) == b"\x01\x00"
        client.sendall(request.replace(b"PORT", origin.getsockname()[1].to_bytes(2, "big")))
        client.settimeout(2)
        try:
            reply = client.recv(2, socket.MSG_WAITALL)
        except TimeoutError:
            return "waiting"
        except ConnectionResetError:
            return "reset"
        if len(reply) < 2:
            return "closed"
        if reply[1] != 0:
            return reply.hex()
        client.recv(8, socket.MSG_WAITALL)
        return [reply.hex(), tunnel_works(client, origin)]


def socks_pipelined(port, origin, payload):
    """Sends the greeting, credentials and request in one write and records every reply until close."""
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        client.sendall(payload.replace(b"PORT", origin.getsockname()[1].to_bytes(2, "big")))
        client.settimeout(2)
        received = b""
        try:
            while len(received) < 14 and (chunk := client.recv(14 - len(received))):
                received += chunk
        except TimeoutError:
            return [received.hex(), "waiting"]
        except ConnectionResetError:
            return [received.hex(), "reset"]
        if len(received) < 14:
            return [received.hex(), "closed"]
        return [received[:6].hex(), tunnel_works(client, origin)]


def subnegotiation(user, password, version=1):
    user, password = user.encode(), password.encode()
    return bytes([version, len(user)]) + user + bytes([len(password)]) + password


def exercise(binary):
    from run import running_process

    results = {}
    mixed, controller = available_ports(2)
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "authentication": USERS, "log-level": "silent", "rules": ["MATCH,DIRECT"],
    }
    good = encode("operator:pass:word")
    with socket.create_server((LOOPBACK, 0)) as origin, running_process(binary, json.dumps(config), controller):
        origin.settimeout(TIMEOUT)
        wait_for_controller(controller)
        wait_for_tunnel(LOOPBACK, mixed, f"Basic {good}")
        for name, headers in (
            ("valid", [f"Proxy-Authorization: Basic {good}"]),
            ("upper-scheme", [f"Proxy-Authorization: BASIC {good}"]),
            ("scheme-only", ["Proxy-Authorization: Basic"]),
            ("scheme-space", ["Proxy-Authorization: Basic "]),
            ("scheme-tab", [f"Proxy-Authorization: Basic\t{good}"]),
            ("double-space", [f"Proxy-Authorization: Basic  {good}"]),
            ("trailing-space", [f"Proxy-Authorization: Basic {good}   "]),
            ("leading-space", [f"Proxy-Authorization:    Basic {good}"]),
            ("unpadded", [f"Proxy-Authorization: Basic {encode('dup:second').rstrip('=')}"]),
            ("noncanonical", [f"Proxy-Authorization: Basic {noncanonical('dup:second')}"]),
            ("standard-alphabet", [f"Proxy-Authorization: Basic {encode('url:x>>?')}"]),
            ("url-alphabet", [f"Proxy-Authorization: Basic {base64.urlsafe_b64encode(b'url:x>>?').decode()}"]),
            ("no-colon", [f"Proxy-Authorization: Basic {encode('plain')}"]),
            ("empty-user", [f"Proxy-Authorization: Basic {encode(':blank')}"]),
            ("empty-password", [f"Proxy-Authorization: Basic {encode('legacy:')}"]),
            ("duplicate-first", [f"Proxy-Authorization: Basic {encode('dup:first')}"]),
            ("duplicate-second", [f"Proxy-Authorization: Basic {encode('dup:second')}"]),
            ("headers-wrong-first", [
                f"Proxy-Authorization: Basic {encode('dup:first')}", f"Proxy-Authorization: Basic {good}",
            ]),
            ("headers-valid-first", [
                f"Proxy-Authorization: Basic {good}", f"Proxy-Authorization: Basic {encode('dup:first')}",
            ]),
            ("lowercase-header", [f"proxy-authorization: Basic {good}"]),
        ):
            results[f"http-{name}"] = http_connect(mixed, origin, headers)
        for name, greeting, payload in (
            ("valid", b"\x05\x01\x02", subnegotiation("operator", "pass:word")),
            ("version-five", b"\x05\x01\x02", subnegotiation("operator", "pass:word", 5)),
            ("version-zero", b"\x05\x01\x02", subnegotiation("operator", "pass:word", 0)),
            ("no-methods", b"\x05\x00", subnegotiation("operator", "pass:word")),
            ("only-no-auth", b"\x05\x01\x00", subnegotiation("operator", "pass:word")),
            ("empty-user", b"\x05\x01\x02", subnegotiation("", "blank")),
            ("empty-password", b"\x05\x01\x02", subnegotiation("legacy", "")),
            ("duplicate-first", b"\x05\x01\x02", subnegotiation("dup", "first")),
            ("duplicate-second", b"\x05\x01\x02", subnegotiation("dup", "second")),
            ("no-colon-user", b"\x05\x01\x02", subnegotiation("plain", "plain")),
        ):
            results[f"socks-{name}"] = socks_connect(mixed, origin, greeting, payload)
        address = b"\x01" + socket.inet_aton(LOOPBACK) + b"PORT"
        for name, request in (
            ("request-valid", b"\x05\x01\x00" + address),
            ("request-version-four", b"\x04\x01\x00" + address),
            ("request-reserved", b"\x05\x01\xff" + address),
            ("request-bind", b"\x05\x02\x00" + address),
            ("request-unknown-command", b"\x05\x09\x00" + address),
            ("request-unknown-address", b"\x05\x01\x00\x02" + socket.inet_aton(LOOPBACK) + b"PORT"),
            ("request-empty-domain", b"\x05\x01\x00\x03\x00PORT"),
        ):
            results[f"socks-{name}"] = socks_request(mixed, origin, request)
        credentials = b"\x05\x01\x02" + subnegotiation("operator", "pass:word")
        results["socks-pipelined-auth"] = socks_pipelined(mixed, origin, credentials)
        results["socks-pipelined-request"] = socks_pipelined(mixed, origin, credentials + b"\x05\x01\x00" + address)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite inbound_handshake_edge_expected.json.")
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
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"inbound-handshake-edge: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
