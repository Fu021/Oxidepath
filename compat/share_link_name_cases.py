"""分享链接节点名的去重计数，与固定版对比。

固定版用 `uniqueName` 给同名节点加 `-01`、`-02` 后缀，计数只记原始名称。Shadowsocks、VLESS 和
VMess（Xray 格式）链接在取名之后才检查服务器、端口、早期数据长度和用户信息，失败的链接也占用一次
计数；SOCKS、HTTP 和 AnyTLS 在取名之前检查，失败时不占用；Mieru 链接的无效端口在取名后跳过。
生成的名称与后来同名的显式名称冲突时，订阅只保留第一个。每组链接放进单独的文件订阅，记录控制器
列出的节点名。VMess JSON 链接只读第一个 JSON 值，其后的内容被忽略。
"""

import argparse
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "share_link_name_expected.json"
# 固定版生成的名称与显式名称相同时会丢掉一个节点（#2931）。Oxidepath 继续编号，四个节点都保留，原因见兼容性矩阵。
KEPT = {"generated-collision": [[name, "Socks5"] for name in ("A", "A-01", "A-01-01", "A-01-02")]}
UUID = "20c69ac0-c42a-405d-b78e-4733c4341950"
SS = "ss://" + base64.urlsafe_b64encode(b"aes-128-gcm:pw").decode().rstrip("=") + "@h.test:8388#A"
VALID = "socks5://h.test:1080#A"


def vmess_json(name, suffix=""):
    document = {"v": "2", "ps": name, "add": "h.test", "port": "443", "id": UUID, "aid": "0", "net": "tcp"}
    return "vmess://" + base64.b64encode((json.dumps(document) + suffix).encode()).decode()


GROUPS = {
    "baseline": [VALID, VALID, VALID],
    "vless-empty-host": [f"vless://{UUID}@:443#A", VALID],
    "vless-empty-port": [f"vless://{UUID}@h.test#A", VALID],
    "vless-bad-early-data": [f"vless://{UUID}@h.test:443?type=ws&ed=x#A", VALID],
    "vmess-empty-port": [f"vmess://{UUID}@h.test#A", VALID],
    "ss-url-error": ["ss://%%%#A", VALID],
    "ss-bad-legacy": ["ss://abc!#A", VALID],
    "ss-bad-userinfo": ["ss://" + base64.urlsafe_b64encode(b"nocolon").decode().rstrip("=") + "@h.test:8388#A", VALID],
    "ss-valid": [SS, VALID],
    "socks-empty-host": ["socks5://:1080#A", VALID],
    "socks-empty-port": ["socks5://h.test#A", VALID],
    "anytls-empty-host": ["anytls://pw@:443#A", VALID],
    "url-error": ["socks5://h.test:1080/%zz#A", VALID],
    "mieru-bad-port": ["mierus://u:p@h.test?port=x&protocol=TCP#M", "socks5://h.test:1080#M:x/TCP"],
    "vmess-json-shared": [vmess_json("A"), VALID, vmess_json("A")],
    "vmess-json-missing-name": [vmess_json(None), VALID],
    "vmess-json-trailing": [vmess_json("T", "} trailing"), vmess_json("U", "\xff")],
    "generated-collision": [VALID, VALID, "socks5://h.test:1081#A-01", "socks5://h.test:1082#A-01"],
    "empty-name": ["trojan://pw@h.test:443", "trojan://pw@h.test:443"],
}


def exercise(binary):
    from run import running_process

    providers = {name: {"type": "file", "path": f"{name}.txt"} for name in GROUPS}
    files = {f"{name}.txt": "\n".join(links) + "\n" for name, links in GROUPS.items()}
    mixed, controller = available_ports(2)
    config = json.dumps({
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent", "proxy-providers": providers, "rules": ["MATCH,DIRECT"],
    })
    results = {}
    with running_process(binary, config, mixed, files):
        wait_for_controller(controller)
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            if request(controller, "/providers/proxies/baseline")["body"].get("proxies"):
                break
            time.sleep(0.05)
        time.sleep(0.5)
        for name in GROUPS:
            response = request(controller, f"/providers/proxies/{quote(name)}")
            proxies = response["body"]["proxies"] if response["status"] == 200 else None
            results[name] = [[entry["name"], entry["type"]] for entry in proxies] if proxies else "not-loaded"
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite share_link_name_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference)
            print(json.dumps(observed, indent=2, sort_keys=True, ensure_ascii=False))
            if args.update:
                EXPECTED.write_text(
                    json.dumps(observed, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8",
                )
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8")) | KEPT
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"share-link-name: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
