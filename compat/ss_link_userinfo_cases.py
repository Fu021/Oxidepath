"""Shadowsocks 分享链接用户信息的 Base64 解码，与固定版对比。

固定版先按无填充 URL 安全字母表解码用户信息，失败时改用带填充的标准字母表并忽略错误，取出错前
已解码的完整分组；方法与密码通不过 sing-shadowsocks 的校验（未知方法、空密码、AEAD-2022 密钥
无效或过短）时，再按无填充标准字母表解码一次。长度不是 4 的倍数且含 `+`、`/` 的无填充标准编码，
以及含 `-`、`_` 的带填充 URL 安全编码会因此截断密码。每个用例由固定版 Shadowsocks 监听器按原始
方法和密码接收连接，记录候选端是否列出节点以及 TCP 回显能否成功。
"""

import argparse
import base64
import json
import os
from pathlib import Path
import random
import sys
import tempfile
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from group_cases import select, selector  # noqa: E402
from proxy_provider_cases import wait_for_members  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, stream_probe  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "ss_link_userinfo_expected.json"


def std(text, pad):
    encoded = base64.b64encode(text.encode()).decode()
    return encoded if pad else encoded.rstrip("=")


def url_safe(text, pad):
    encoded = base64.urlsafe_b64encode(text.encode()).decode()
    return encoded if pad else encoded.rstrip("=")


def find(cipher, encode, accept):
    """The first `pw…` password whose encoded user info satisfies `accept`."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789~?>"
    for index in range(1000000):
        suffix = ""
        while True:
            index, digit = divmod(index, len(alphabet))
            suffix += alphabet[digit]
            if not index:
                break
        password = f"pw{suffix}"
        encoded = encode(f"{cipher}:{password}")
        if accept(encoded):
            return password, encoded
    raise AssertionError("no password found")


def special(encoded, characters):
    return any(character in encoded for character in characters)


def build_cases():
    cases = {}

    def add(name, cipher, password, userinfo):
        cases[name] = (cipher, password, userinfo)

    for cipher in ("aes-128-gcm", "chacha20-ietf-poly1305"):
        password, encoded = find(cipher, lambda text: url_safe(text, False), lambda value: not special(value, "-_"))
        add(f"{cipher}-raw-url", cipher, password, encoded)
        password, encoded = find(
            cipher, lambda text: std(text, False), lambda value: special(value, "+/") and len(value) % 4,
        )
        add(f"{cipher}-raw-std-special", cipher, password, encoded)
        password, encoded = find(
            cipher, lambda text: std(text, False), lambda value: special(value, "+/") and not len(value) % 4,
        )
        add(f"{cipher}-raw-std-aligned", cipher, password, encoded)
        password, encoded = find(
            cipher, lambda text: std(text, True), lambda value: special(value, "+/") and "=" in value,
        )
        add(f"{cipher}-std-padded", cipher, password, encoded)
        add(f"{cipher}-std-padded-escaped", cipher, password, encoded.replace("=", "%3D"))
        password, encoded = find(
            cipher, lambda text: url_safe(text, True), lambda value: special(value, "-_") and "=" in value,
        )
        add(f"{cipher}-url-padded", cipher, password, encoded)
        password, encoded = find(
            cipher, lambda text: url_safe(text, False), lambda value: special(value, "-_") and len(value) % 4,
        )
        add(f"{cipher}-raw-url-special", cipher, password, encoded)
    # Outer Base64 of a Base64 key never yields `+`, `/`, `-` or `_`, so AEAD-2022 keys only
    # differ by padding.
    for cipher, size in (("2022-blake3-aes-128-gcm", 16), ("2022-blake3-aes-256-gcm", 32)):
        key = base64.b64encode(random.Random(size).randbytes(size)).decode()
        add(f"{cipher}-raw-std", cipher, key, std(f"{cipher}:{key}", False))
        add(f"{cipher}-std-padded", cipher, key, std(f"{cipher}:{key}", True))
    password, encoded = find(
        "AES-128-GCM", lambda text: std(text, False), lambda value: special(value, "+/") and len(value) % 4,
    )
    add("upper-cipher-raw-std-special", "AES-128-GCM", password, encoded)
    password, encoded = find("rc4-md5", lambda text: std(text, False), lambda value: special(value, "+/") and len(value) % 4)
    add("stream-raw-std-special", "rc4-md5", password, encoded)
    return cases


CASES = build_cases()


def exercise(binary, reference):
    from run import running_process

    results = {}
    ports = available_ports(len(CASES) + 2)
    proxy, controller, servers = ports[0], ports[1], ports[2:]
    listeners = []
    files = {}
    for (name, (cipher, password, userinfo)), port in zip(CASES.items(), servers):
        listeners.append({
            "name": name, "type": "shadowsocks", "listen": LOOPBACK, "port": port,
            "cipher": cipher.lower(), "password": password, "udp": False,
        })
        files[f"{name}.txt"] = f"ss://{userinfo}@{LOOPBACK}:{port}#{quote(name)}\n"
    server = json.dumps({"listeners": listeners, "rules": ["MATCH,DIRECT"]})
    client = json.dumps({
        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent",
        "proxy-providers": {name: {"type": "file", "path": f"{name}.txt"} for name in CASES},
        "proxy-groups": [selector("Use", ["DIRECT"], use=list(CASES))], "rules": ["MATCH,Use"],
    })
    with (
        stream_origin() as origin,
        running_process(reference, server, servers[0]),
        running_process(binary, client, proxy, files),
    ):
        wait_for_controller(controller)
        for name in CASES:
            response = request(controller, f"/providers/proxies/{quote(name)}")
            if not response["body"]["proxies"]:
                # The reference fails the whole provider when the decoded password is empty.
                results[name] = "not-loaded"
                continue
            assert select(controller, "Use", name)["status"] == 204
            try:
                results[name] = stream_probe(proxy, LOOPBACK, origin, b"userinfo", timeout=2)
            except (ConnectionError, TimeoutError):
                results[name] = False
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite ss_link_userinfo_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference, reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = json.loads(json.dumps(exercise(args.candidate.resolve(), reference)))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"ss-link-userinfo: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
