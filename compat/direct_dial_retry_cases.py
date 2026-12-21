"""直连拨号失败后的重试，与固定版对比。

固定版对每次 TCP 拨号都按 10 毫秒起、逐次翻倍、上限 1 秒的随机退避最多尝试 10 次，总时长受
5 秒拨号期限约束；找不到 IP、地址族不可用和回环拒绝的错误不重试。用例经 HTTP 正向代理、HTTP
CONNECT 和 SOCKS5 访问已关闭的回环端口与无法解析的域名，出站分别为内置 `DIRECT` 和命名的
`type: direct` 节点，记录应答以及耗时落在哪个区间：不足 0.5 秒视为未重试，0.5 到 5.5 秒视为
重试后在期限内放弃。
"""

import argparse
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

EXPECTED = Path(__file__).resolve().parent / "direct_dial_retry_expected.json"
UNRESOLVED = "oxidepath-direct-retry.invalid"


def bucket(elapsed):
    if elapsed < 0.5:
        return "immediate"
    return "retried" if elapsed < 5.5 else "slow"


def read_all(client):
    received = b""
    try:
        while chunk := client.recv(4096):
            received += chunk
    except (TimeoutError, ConnectionResetError):
        pass
    return received


def http_forward(port, host, target_port):
    with socket.create_connection((LOOPBACK, port), timeout=10) as client:
        started = time.monotonic()
        authority = f"{host}:{target_port}"
        client.sendall(f"GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
        reply = read_all(client)
        return [reply.split(b"\r\n", 1)[0].decode(), bucket(time.monotonic() - started)]


def http_connect(port, host, target_port):
    with socket.create_connection((LOOPBACK, port), timeout=10) as client:
        started = time.monotonic()
        client.sendall(f"CONNECT {host}:{target_port} HTTP/1.1\r\n\r\n".encode())
        reply = read_all(client)
        return [reply.split(b"\r\n", 1)[0].decode(), bucket(time.monotonic() - started)]


def socks5(port, host, target_port):
    with socket.create_connection((LOOPBACK, port), timeout=10) as client:
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2) == b"\x05\x00"
        started = time.monotonic()
        name = host.encode()
        client.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + target_port.to_bytes(2, "big"))
        reply = read_all(client)
        return [reply[:2].hex(), bucket(time.monotonic() - started)]


def exercise(binary):
    from run import running_process

    mixed, socks, controller, closed = available_ports(4)
    results = {}
    with stream_origin() as echo:
        for outbound in ("builtin", "named"):
            proxy = "DIRECT" if outbound == "builtin" else "Local"
            config = {
                "mixed-port": mixed, "socks-port": socks,
                "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [{"name": "Local", "type": "direct"}],
                "rules": [f"DST-PORT,{echo},DIRECT", f"MATCH,{proxy}"],
            }
            with running_process(binary, json.dumps(config), controller):
                wait_for_controller(controller)
                wait_for_stream(mixed, echo)
                for client, port, function in (
                    ("http", mixed, http_forward), ("connect", mixed, http_connect), ("socks5", socks, socks5),
                ):
                    for target, host in (("refused", LOOPBACK), ("unresolved", UNRESOLVED)):
                        results[f"{outbound}-{client}-{target}"] = function(port, host, closed)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite direct_dial_retry_expected.json.")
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
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"direct-dial-retry: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
