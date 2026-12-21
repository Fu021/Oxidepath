"""Shadowsocks 各加密方法与固定版互通。

每种方法分两轮：被测程序作为出站连接固定版的 Shadowsocks 入站，以及固定版出站连接
被测程序的入站。每轮比较配置检查、经混合端口的 TCP 大块回显和 UDP 往返。对照组两端
都是固定版。另比较入站接受的大写及 `AEAD_` 别名、`dummy`、无密码的 `none`，以及非
AEAD 方法配置多用户时监听器无法启动。AEAD-2022 各方法同样双向比较，并覆盖多用户身份头、
过长和过短的 Base64 密钥。
"""

import argparse
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from shadowsocks_cases import stream_origin, stream_probe  # noqa: E402
from udp_cases import round_trip, udp_socket  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "shadowsocks_cipher_expected.json"
PASSWORD = "oxidépath-cipher-password"
PAYLOAD = bytes(range(256)) * 97
METHODS = (
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "chacha8-ietf-poly1305", "xchacha8-ietf-poly1305", "rabbit128-poly1305",
    "aes-128-ccm", "aes-192-ccm", "aes-256-ccm", "aes-128-gcm-siv", "aes-256-gcm-siv",
    "aegis-128l", "aegis-256", "aez-384", "deoxys-ii-256-128",
    "lea-128-gcm", "lea-192-gcm", "lea-256-gcm", "ascon128", "ascon128a",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "rc4-md5", "chacha20-ietf", "xchacha20", "chacha20", "none",
)
# AEAD-2022 方法及其密钥字节数。
METHODS_2022 = {
    "2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32, "2022-blake3-chacha8-poly1305": 32,
    "2022-blake3-aes-128-ccm": 16, "2022-blake3-aes-256-ccm": 32,
}


def key(length, seed=1):
    return base64.b64encode(bytes((seed + 13 * index) % 256 for index in range(length))).decode()


# 入站别名：(入站方法, 出站方法)。
INBOUND_ALIASES = (
    ("AES-256-CFB", "aes-256-cfb"),
    ("Chacha20-IETF", "chacha20-ietf"),
    ("AEAD_AES_128_GCM", "aes-128-gcm"),
    ("AES-128-GCM", "aes-128-gcm"),
    ("AEAD_XCHACHA20_POLY1305", "xchacha20-ietf-poly1305"),
    ("DUMMY", "none"),
    ("Aegis-128L", "aegis-128l"),
)


def wait_tcp(proxy, origin):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            if stream_probe(proxy, LOOPBACK, origin, b"ready", timeout=0.5):
                return True
        except OSError:
            pass
        time.sleep(0.05)
    return False


def udp_works(proxy):
    from run import socks_address

    with udp_socket() as client, udp_socket() as server:
        address = socks_address(*server.getsockname())
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                round_trip(client, proxy, server, address, address, payload=b"cipher-udp")
                return True
            except (TimeoutError, AssertionError):
                pass
        return False


def server_config(method, port, password=PASSWORD, users=None):
    inbound = {"name": "server", "type": "shadowsocks", "listen": LOOPBACK, "port": port,
               "cipher": method, "password": password, "udp": True}
    if users is not None:
        inbound["users"] = users
    return f"listeners: {json.dumps([inbound])}\nrules: ['MATCH,DIRECT']\n"


def client_config(method, proxy, upstream, password=PASSWORD):
    outbound = {"name": "SS", "type": "ss", "server": LOOPBACK, "port": upstream, "cipher": method,
                "password": password, "udp": True}
    return f"mixed-port: {proxy}\nproxies: {json.dumps([outbound])}\nrules: ['MATCH,SS']\n"


def exchange(server, client, server_method, client_method, origin, *, password=PASSWORD, users=None,
             client_password=None):
    from run import check_config, running_process

    if client_password is None:
        client_password = password if users is None else "first-password"
    upstream, proxy = available_ports(2)
    served = server_config(server_method, upstream, password, users)
    dialed = client_config(client_method, proxy, upstream, client_password)
    result = {
        "server-config": check_config(server, served)["exit"],
        "client-config": check_config(client, dialed)["exit"],
    }
    if result["server-config"] or result["client-config"]:
        return result
    try:
        with running_process(server, served, upstream), running_process(client, dialed, proxy):
            result["tcp"] = wait_tcp(proxy, origin) and stream_probe(proxy, LOOPBACK, origin, PAYLOAD, timeout=5)
            result["udp"] = result["tcp"] and udp_works(proxy)
    except RuntimeError:
        result["started"] = False
    return result


def observe(binary, reference):
    results = {}
    with stream_origin() as origin:
        for method in METHODS:
            results[f"outbound-{method}"] = exchange(reference, binary, method, method, origin)
            results[f"inbound-{method}"] = exchange(binary, reference, method, method, origin)
        for server_method, client_method in INBOUND_ALIASES:
            results[f"inbound-alias-{server_method}"] = exchange(binary, reference, server_method, client_method, origin)
        results["outbound-none-without-password"] = exchange(reference, binary, "none", "none", origin, password="")
        results["inbound-none-without-password"] = exchange(binary, reference, "none", "none", origin, password="")
        users = {"first": "first-password"}
        for method in ("aes-128-gcm", "aes-128-cfb", "AES-128-GCM", "none"):
            results[f"inbound-users-{method}"] = exchange(
                binary, reference, method, method.lower(), origin, password="", users=users,
            )
        for method, length in METHODS_2022.items():
            password = key(length)
            results[f"outbound-{method}"] = exchange(reference, binary, method, method, origin, password=password)
            results[f"inbound-{method}"] = exchange(binary, reference, method, method, origin, password=password)
        for method in ("2022-blake3-aes-128-ccm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha8-poly1305"):
            length = METHODS_2022[method]
            identity, user = key(length, 3), key(length, 7)
            results[f"outbound-users-{method}"] = exchange(
                reference, binary, method, method, origin, password=identity, users={"first": user},
                client_password=f"{identity}:{user}",
            )
            # 固定版出站拒绝 ChaCha 的身份头密码，入站改用单个用户密钥观察监听器能否启动。
            results[f"inbound-users-{method}"] = exchange(
                binary, reference, method, method, origin, password=identity, users={"first": user},
                client_password=f"{identity}:{user}" if "aes" in method else user,
            )
        for label, length in (("long", 40), ("short", 8)):
            for method in ("2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305"):
                password = key(length, 5)
                results[f"outbound-{label}-key-{method}"] = exchange(
                    reference, binary, method, method, origin, password=password,
                )
                results[f"inbound-{label}-key-{method}"] = exchange(
                    binary, reference, method, method, origin, password=password,
                    client_password=key(METHODS_2022[method], 5),
                )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite shadowsocks_cipher_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = observe(reference, reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = observe(args.candidate.resolve(), reference)
            failures = [name for name, value in expected.items() if actual.get(name) != value]
            for name in failures:
                print(f"{name}: expected {expected[name]}, got {actual.get(name)}")
            if failures:
                raise SystemExit(1)
            print(f"shadowsocks-cipher: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
