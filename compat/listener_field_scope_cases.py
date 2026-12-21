"""命名监听器按类型读取字段，与固定版对比。

固定版按监听器类型选用各自的选项结构解码，其他类型的字段无论取值类型是否正确都被忽略。
键名没有精确匹配时，忽略大小写并把 `_` 视为 `-` 再匹配。用例先在每种监听器上加入其他类型的
字段，并故意写成错误的取值类型，比较 `-t` 的退出码；同类型字段取值错误作为对照。随后启动一份
配置，用大写或下划线写法的端口、用户和证书键，以及同时出现精确键与变体键的监听器，检查端口
是否监听、HTTP 是否要求认证以及是否启用 TLS。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "listener_field_scope_expected.json"
KINDS = {
    "http": {},
    "socks": {},
    "mixed": {},
    "tproxy": {},
    "redir": {},
    "tunnel": {"target": "127.0.0.1:9", "network": ["tcp"]},
    "shadowsocks": {"cipher": "aes-128-gcm", "password": "p"},
    "snell": {"psk": "abc"},
    "vmess": {"users": [{"username": "u", "uuid": UUID, "alterId": 0}]},
    "vless": {"users": [{"username": "u", "uuid": UUID}]},
    "trojan": {"users": [{"username": "u", "password": "p"}]},
    "anytls": {"users": {"u": "p"}},
    "hysteria2": {"users": {"u": "p"}, "certificate": "", "private-key": ""},
    "tuic": {"users": {UUID: "p"}, "certificate": "", "private-key": ""},
    "sudoku": {"key": "k"},
    "mieru": {"transport": "TCP", "users": {"u": "p"}},
}
# Options of other listener types, each with a value of the wrong type.
FOREIGN = {
    "padding-scheme": [1],
    "cipher": {"a": 1},
    "password": [1],
    "simple-obfs": "x",
    "psk": [1],
    "version": "abc",
    "mode": [1],
    "obfs-opts": "x",
    "target": [1],
    "network": "tcp",
    "ss-option": "x",
    "token": {"a": 1},
    "decryption": [1],
    "ws-path": [1],
    "key": [1],
    "transport": [1],
    "congestion-controller": [1],
    "up": "abc",
    "obfs": [1],
    "allow-insecure": "abc",
    "reality-config": "x",
    "xhttp-config": "x",
    "udp": "abc",
}
OWN = {
    "padding-scheme": "anytls",
    "cipher": "shadowsocks",
    "password": "shadowsocks",
    "simple-obfs": "shadowsocks",
    "psk": "snell",
    "version": "snell",
    "mode": "snell",
    "obfs-opts": "snell",
    "target": "tunnel",
    "network": "tunnel",
    "ss-option": "trojan",
    "token": "tuic",
    "decryption": "vless",
    "ws-path": "trojan",
    "key": "sudoku",
    "transport": "mieru",
    "congestion-controller": "tuic",
    "up": "hysteria2",
    "obfs": "hysteria2",
    "allow-insecure": "trojan",
    "reality-config": "vless",
    "xhttp-config": "vless",
    "udp": "socks",
}
READERS = {
    "padding-scheme": {"anytls"},
    "cipher": {"shadowsocks"},
    "password": {"shadowsocks"},
    "simple-obfs": {"shadowsocks"},
    "psk": {"snell"},
    "version": {"snell"},
    "mode": {"snell"},
    "obfs-opts": {"snell"},
    "target": {"tunnel"},
    "network": {"tunnel"},
    "ss-option": {"trojan"},
    "token": {"tuic"},
    "decryption": {"vless"},
    "ws-path": {"trojan", "vless", "vmess"},
    "key": {"sudoku"},
    "transport": {"mieru"},
    "congestion-controller": {"tuic"},
    "up": {"hysteria2"},
    "obfs": {"hysteria2"},
    "allow-insecure": {"trojan", "vless", "anytls"},
    "reality-config": {"http", "socks", "mixed", "vless", "vmess", "trojan"},
    "xhttp-config": {"vless"},
    "udp": {"socks", "mixed", "tproxy", "shadowsocks", "snell"},
}


def listener(kind, **fields):
    return {"name": "L", "type": kind, "listen": LOOPBACK, "port": 30001, **KINDS[kind], **fields}


def check_cases():
    cases = {}
    for kind in KINDS:
        cases[f"{kind}-plain"] = listener(kind)
        for field, value in FOREIGN.items():
            if kind not in READERS[field]:
                cases[f"{kind}-foreign-{field}"] = listener(kind, **{field: value})
    for field, kind in OWN.items():
        cases[f"{kind}-own-{field}"] = listener(kind, **{field: FOREIGN[field]})
    cases["upper-type-key"] = {key.upper() if key == "type" else key: value for key, value in listener("http").items()}
    cases["upper-type-value"] = listener("http") | {"type": "HTTP"}
    return cases


def http_state(port):
    try:
        with socket.create_connection((LOOPBACK, port), timeout=1) as client:
            client.settimeout(1)
            client.sendall(f"CONNECT {LOOPBACK}:9 HTTP/1.1\r\nHost: {LOOPBACK}:9\r\n\r\n".encode())
            try:
                reply = client.recv(64)
            except (TimeoutError, ConnectionResetError):
                return "not-http"
            if reply.startswith(b"HTTP/1.1 407"):
                return "auth"
            if reply.startswith(b"HTTP/1.1 "):
                return "open"
            return "not-http"
    except ConnectionRefusedError:
        return "stopped"


def key_pair(directory):
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
            "-keyout", str(directory / "key.pem"), "-out", str(directory / "cert.pem"),
        ],
        check=True,
        capture_output=True,
    )
    return (directory / "cert.pem").read_text(), (directory / "key.pem").read_text()


def runtime_listeners(ports, certificate, private_key):
    user = [{"username": "u", "password": "p"}]
    base = {"type": "http", "listen": LOOPBACK}
    return {
        "upper-port": ([ports[0]], base | {"name": "upper-port", "PORT": ports[0]}),
        "mixed-case-port": ([ports[1]], base | {"name": "mixed-case-port", "pOrT": ports[1]}),
        "upper-users": ([ports[2]], base | {"name": "upper-users", "port": ports[2], "USERS": user}),
        "exact-port-wins": (
            [ports[3], ports[4]], base | {"name": "exact-port-wins", "port": ports[3], "PORT": ports[4]},
        ),
        "underscore-tls": (
            [ports[5]],
            base | {"name": "underscore-tls", "port": ports[5], "Certificate": certificate, "private_key": private_key},
        ),
        "foreign-typed": (
            [ports[6]],
            {"name": "foreign-typed", "type": "socks", "listen": LOOPBACK, "port": ports[6], "target": [1], "cipher": {}},
        ),
    }


def exercise(binary):
    from run import check_config, running_process

    results = {}
    for label, entry in check_cases().items():
        results[f"check-{label}"] = check_config(binary, json.dumps({"listeners": [entry]}))["exit"]
    controller, *ports = available_ports(8)
    with tempfile.TemporaryDirectory() as directory:
        certificate, private_key = key_pair(Path(directory))
    listeners = runtime_listeners(ports, certificate, private_key)
    config = {
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "listeners": [entry for _, entry in listeners.values()],
    }
    with running_process(binary, json.dumps(config), controller):
        wait_for_controller(controller)
        time.sleep(1)
        for label, (probe_ports, _) in listeners.items():
            results[f"run-{label}"] = [http_state(port) for port in probe_ports]
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite listener_field_scope_expected.json.")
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
            print(f"listener-field-scope: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
