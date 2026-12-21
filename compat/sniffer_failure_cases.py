"""TCP 域名探测的失败计数，与固定版对比。

开启 HTTP 探测和 `parse-pure-ip`，规则 `DOMAIN,blocked.test,REJECT` 拒绝探测出该域名的连接，其余直连
回环回显源站。客户端经 SOCKS5 向同一 IP 和端口先发若干次无法识别的数据（或 1.5 秒不发数据），再发
`Host: blocked.test` 的 HTTP 请求：仍被探测时连接被拒绝，跳过探测时请求直连并收到回显。各组依次覆盖
失败 5 次与 6 次（被规则拒绝的请求同样算探测成功，会清零计数）、成功探测后清零、超时未发数据计为失败、
不同端口分别计数，`force-domain` 命中的域名目标不受失败计数影响，以及失败表只保留最近 128 个目标：
再有 127 个其他地址失败时原目标仍被跳过，再有 128 个时原目标被淘汰并重新探测。固定版 v1.19.35 起，
客户端未发任何数据就关闭（FIN 或 RST）不计为失败，发出部分数据后关闭仍计为失败。
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "sniffer_failure_expected.json"
GARBAGE = b"garbage\r\n\r\n"
BLOCKED = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n"
ALLOWED = b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
SILENT = None
CLOSE = "close"
RESET = "reset"
PARTIAL = "partial"


def attempt(mixed, host, port, payload):
    """Sends `payload` through a SOCKS5 CONNECT and reports whether the origin echoed it."""
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        client.recv(2)
        if host[0].isdigit():
            address = b"\x01" + socket.inet_aton(host)
        else:
            address = b"\x03" + bytes([len(host)]) + host.encode()
        client.sendall(b"\x05\x01\x00" + address + port.to_bytes(2, "big"))
        if len(client.recv(10)) < 2:
            return False
        if payload in (CLOSE, RESET, PARTIAL):
            if payload == PARTIAL:
                client.sendall(b"GET / HTTP/1.1\r\n")
                time.sleep(0.1)
            if payload == RESET:
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            client.close()
            # Let the proxy see the close before the next connection.
            time.sleep(0.2)
            return None
        if payload is SILENT:
            time.sleep(1.5)
            payload = b"late"
        client.sendall(payload)
        client.settimeout(2)
        try:
            echoed = b""
            while len(echoed) < len(payload):
                chunk = client.recv(65536)
                if not chunk:
                    break
                echoed += chunk
            return echoed == payload
        except OSError:
            return False


def exercise(binary):
    from run import running_process

    results = {}
    with ExitStack() as stack:
        origins = [stack.enter_context(stream_origin()) for _ in range(10)]
        ready = stack.enter_context(stream_origin())
        mixed, controller = available_ports(2)
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "hosts": {"x.forced.test": LOOPBACK, "allowed.test": LOOPBACK},
            "sniffer": {
                "enable": True, "parse-pure-ip": True, "force-domain": ["+.forced.test"],
                "sniff": {"HTTP": {"ports": origins}},
            },
            "rules": [
                f"DST-PORT,{ready},DIRECT", "IP-CIDR,127.0.1.0/24,REJECT", "DOMAIN,blocked.test,REJECT", "MATCH,DIRECT",
            ],
        }
        stack.enter_context(running_process(binary, json.dumps(config), controller))
        wait_for_controller(controller)
        wait_for_stream(mixed, ready)

        def sequence(host, port, payloads):
            return [attempt(mixed, host, port, payload) for payload in payloads]

        # A sniffed request counts as a success even when the rule then rejects it, so each
        # sequence uses its own port.
        five, six, reset, silent, other, kept, evicted, closed, aborted, partial = origins
        results["five-failures"] = sequence(LOOPBACK, five, [GARBAGE] * 5 + [BLOCKED])
        results["six-failures"] = sequence(LOOPBACK, six, [GARBAGE] * 6 + [BLOCKED, BLOCKED, ALLOWED])
        results["success-resets"] = sequence(LOOPBACK, reset, [GARBAGE] * 5 + [ALLOWED] + [GARBAGE] * 5 + [BLOCKED])
        results["silent-failures"] = sequence(LOOPBACK, silent, [SILENT] * 6 + [BLOCKED])
        results["other-port"] = sequence(LOOPBACK, other, [BLOCKED])
        results["closed-not-counted"] = sequence(LOOPBACK, closed, [CLOSE] * 6 + [BLOCKED])
        results["reset-not-counted"] = sequence(LOOPBACK, aborted, [RESET] * 6 + [BLOCKED])
        results["partial-close-counted"] = sequence(LOOPBACK, partial, [PARTIAL] * 6 + [BLOCKED])
        results["forced-domain"] = sequence("x.forced.test", six, [BLOCKED] + [GARBAGE] * 6 + [BLOCKED])
        # The failure table holds 128 destinations; other addresses on the same port fill it.
        for port, fillers in (("kept", (kept, 127)), ("evicted", (evicted, 128))):
            target, count = fillers
            first = sequence(LOOPBACK, target, [GARBAGE] * 6)
            for index in range(count):
                attempt(mixed, f"127.0.1.{index + 1}", target, GARBAGE)
            results[f"capacity-{port}"] = first + sequence(LOOPBACK, target, [BLOCKED])
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite sniffer_failure_expected.json.")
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
            print(f"sniffer-failure: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
