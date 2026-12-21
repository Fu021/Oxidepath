"""代理订阅文件中异常节点条目的处理，与固定版对比。

固定版把 `proxies` 解码为映射列表，元素不是映射（整数、字符串、列表）时整份 YAML 解析失败，改按
分享链接解析；`name` 缺失或不是字符串的条目被跳过。只有设置了 `exclude-type` 时才先检查
`type`，缺失或不是字符串的条目被跳过；否则交给节点解析器，类型缺失、不是字符串、大小写不符或
未知时整个订阅加载失败，顶层 `proxies` 中的同类条目使 `-t` 失败。每份内容放进单独的文件订阅，记录控制器列出的节点名，未加载时记为
`not-loaded`。
"""

import argparse
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "provider_entry_expected.json"


def node(name, **fields):
    return {"name": name, "type": "socks5", "server": LOOPBACK, "port": 1080} | fields


def document(*entries):
    return json.dumps({"proxies": list(entries)})


VALID = node("A")
CASES = {
    "valid": (document(VALID), {}),
    "missing-type": (document(VALID, {"name": "B", "server": LOOPBACK, "port": 1080}), {}),
    "missing-type-excluded": (
        document(VALID, {"name": "B", "server": LOOPBACK, "port": 1080}), {"exclude-type": "vmess"},
    ),
    "integer-type": (document(VALID, node("B", type=5)), {}),
    "integer-type-excluded": (document(VALID, node("B", type=5)), {"exclude-type": "vmess"}),
    "empty-type": (document(VALID, node("B", type="")), {}),
    "empty-type-trailing-bar": (document(VALID, node("B", type="")), {"exclude-type": "vmess|"}),
    "upper-type": (document(VALID, node("B", type="SOCKS5")), {}),
    "upper-type-excluded": (document(VALID, node("B", type="SOCKS5")), {"exclude-type": "socks5"}),
    "unknown-type": (document(VALID, node("B", type="nope")), {}),
    "unknown-type-excluded": (document(VALID, node("B", type="nope")), {"exclude-type": "NOPE"}),
    "integer-name": (document(VALID, node(7)), {}),
    "missing-name": (document(VALID, {"type": "socks5", "server": LOOPBACK, "port": 1080}), {}),
    "null-entry": (document(VALID, None), {}),
    "integer-entry": (document(VALID, 3), {}),
    "string-entry": (document(VALID, "socks5://127.0.0.1:1080#S"), {}),
    "list-entry": (document(VALID, [1]), {}),
    "duplicate-name": (document(VALID, node("A", port=1081)), {}),
    "null-proxies": (json.dumps({"proxies": None}), {}),
    "empty-proxies": (json.dumps({"proxies": []}), {}),
    "missing-proxies": (json.dumps({"other": 1}), {}),
    "list-document": (json.dumps([VALID]), {}),
    "bad-entry-filtered": (document(VALID, node("B", type="nope")), {"filter": "A"}),
    "bad-entry-excluded-name": (document(VALID, node("B", type="nope")), {"exclude-filter": "B"}),
}


# Top-level proxies go through the same proxy parser, so a bad type fails `-t`.
CONFIG_TYPES = {"config-integer-type": 5, "config-missing-type": None, "config-upper-type": "SOCKS5"}


def check_config(binary, kind):
    entry = node("X") | {"type": kind}
    if kind is None:
        del entry["type"]
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "config.yaml"
        path.write_text(json.dumps({"proxies": [entry], "rules": ["MATCH,DIRECT"]}), encoding="utf-8")
        return subprocess.run(
            [binary, "-t", "-d", directory, "-f", path], capture_output=True, timeout=60,
        ).returncode


def exercise(binary):
    from run import running_process

    providers = {
        name: {"type": "file", "path": f"{name}.yaml"} | options for name, (_, options) in CASES.items()
    }
    files = {f"{name}.yaml": contents + "\n" for name, (contents, _) in CASES.items()}
    mixed, controller = available_ports(2)
    config = json.dumps({
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent", "proxy-providers": providers, "rules": ["MATCH,DIRECT"],
    })
    results = {}
    with running_process(binary, config, mixed, files):
        wait_for_controller(controller)
        # Providers load in the background; the valid one marks the end of loading.
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            if request(controller, "/providers/proxies/valid")["body"].get("proxies"):
                break
            time.sleep(0.05)
        time.sleep(0.5)
        for name in CASES:
            response = request(controller, f"/providers/proxies/{quote(name)}")
            proxies = response["body"]["proxies"] if response["status"] == 200 else None
            results[name] = (
                [[entry["name"], entry["type"]] for entry in proxies] if proxies else "not-loaded"
            )
    for name, kind in CONFIG_TYPES.items():
        results[name] = check_config(binary, kind)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite provider_entry_expected.json.")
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
            print(f"provider-entry: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
