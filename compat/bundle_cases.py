"""规则包：规则订阅的 `path-in-bundle` 从配置目录的 `BundleMRS.7z` 读取初始内容。

归档由 `sevenzip.py` 生成，覆盖 LZMA2 与 Copy 编码、编码头部、文件名大小写和缺少归档，以及解压成功或失败时的
`[Provider]` 日志。
"""

import argparse
import json
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from remote_provider_cases import requests_for, rule_origin, set_response  # noqa: E402
from run import check_config, install_reference, running_process  # noqa: E402
import sevenzip  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "bundle_expected.json"
# 2001-02-03T04:05:06Z，早于任何订阅间隔。
BUNDLE_TIME = 981173106
BUNDLED = "payload:\n  - one.bundle.test\n  - two.bundle.test\n  - three.bundle.test\n"
SEEDED = "payload:\n  - one.cache.test\n  - two.cache.test\n"
REMOTE = "payload:\n  - remote.test\n"
TEXT = "one.text.test\ntwo.text.test\n"
FILES = [
    ("http/fresh.yaml", BUNDLED.encode(), BUNDLE_TIME),
    ("text/rules.txt", TEXT.encode(), BUNDLE_TIME),
    ("bad.yaml", b"payload: [", BUNDLE_TIME),
]
SEEDS = {"cached.yaml": SEEDED, "broken.yaml": "payload: [", "rules/.keep": ""}
CACHES = {
    "bundled": "bundled.yaml", "forced": "forced.yaml", "missing": "missing.yaml",
    "local": "local.yaml", "cached": "cached.yaml", "broken": "broken.yaml",
    "text": "text.txt", "invalid": "invalid.yaml",
}


def providers(base):
    def http(name, bundle, **extra):
        value = {"type": "http", "behavior": "domain", "url": f"{base}/{name}", "path-in-bundle": bundle}
        if name in CACHES:
            value["path"] = "./" + CACHES[name]
        return value | extra

    return {
        "bundled": http("bundled", "http/fresh.yaml"),
        "forced": http("forced", "http/fresh.yaml", interval=3600),
        "missing": http("missing", "absent.yaml"),
        "local": {"type": "file", "behavior": "domain", "path": "./local.yaml", "path-in-bundle": "http/fresh.yaml"},
        "cached": http("cached", "http/fresh.yaml"),
        "broken": http("broken", "http/fresh.yaml"),
        "text": http("text", "text/rules.txt", format="text"),
        "invalid": http("invalid", "bad.yaml"),
        "hashed": http("hashed", "http/fresh.yaml"),
        "inline": {"type": "inline", "behavior": "domain", "payload": ["inline.test"], "path-in-bundle": "http/fresh.yaml"},
    }


def classify(updated):
    if updated.startswith("0001-"):
        return "zero"
    if updated.startswith("2001-02-03T04:05:06"):
        return "bundle"
    return "recent"


def settled(controller, names):
    """等待各订阅完成首次加载，返回 {名称: (规则数, 更新时间类别)}。"""
    deadline = time.monotonic() + 5
    previous = None
    while time.monotonic() < deadline:
        body = request(controller, "/providers/rules").get("body", {})
        current = {
            name: (value["ruleCount"], classify(value["updatedAt"]))
            for name, value in body.get("providers", {}).items() if name in names
        }
        if current == previous and len(current) == len(names):
            return current
        previous = current
        time.sleep(0.5)
    return previous


def observe(binary, bundle_name, archive):
    proxy, controller = available_ports(2)
    results = {}
    with rule_origin() as server:
        base = f"http://{LOOPBACK}:{server.server_address[1]}"
        configured = providers(base)
        for name in configured:
            set_response(server, f"/{name}", REMOTE)
        contents = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\n"
            f"rule-providers: {json.dumps(configured)}\n"
            "rules:\n" + "".join(f"  - RULE-SET,{name},REJECT\n" for name in configured) + "  - MATCH,DIRECT\n"
        )
        files = dict(SEEDS)
        if archive is not None:
            files[bundle_name] = archive
        results["config-check"] = check_config(
            binary, contents, files=None if archive is None else {bundle_name: archive}
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with running_process(binary, contents, proxy, files, directory=root):
                wait_for_controller(controller)
                loaded = settled(controller, set(configured))
                time.sleep(0.5)
                for name, (count, updated) in loaded.items():
                    value = {"count": count, "updated": updated, "fetched": len(requests_for(server, f"/{name}"))}
                    path = root / CACHES[name] if name in CACHES else None
                    if path is not None:
                        value["cache"] = (
                            "absent" if not path.exists() else
                            "bundle" if path.read_text() == BUNDLED else
                            "text" if path.read_text() == TEXT else
                            "remote" if path.read_text() == REMOTE else
                            "seed" if path.read_text() in (SEEDED, "payload: [") else "other"
                        )
                    results[name] = value
                hashed = [path for path in (root / "rules").iterdir() if path.name != ".keep"]
                results["hashed"]["cache"] = [path.read_text() == BUNDLED for path in hashed]
            results["log"] = provider_log(root, base)
    return results


def provider_log(root, base):
    from provider_log_cases import provider_log as lines

    return [line.replace(str(root), "<dir>") for line in lines(root, base) if "[Provider]" in line]


def exercise(binary):
    return {
        "lzma2": observe(binary, "BundleMRS.7z", sevenzip.archive(FILES)),
        "copy-encoded-header": observe(
            binary, "BundleMRS.7z", sevenzip.archive(FILES, compression="copy", encode_header=True)
        ),
        "lowercase-name": observe(binary, "bundlemrs.7Z", sevenzip.archive(FILES)),
        "absent": observe(binary, "BundleMRS.7z", None),
        "corrupt": observe(binary, "BundleMRS.7z", b"7z\xbc\xaf\x27\x1cbroken"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite bundle_expected.json.")
    args = parser.parse_args()
    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [
            (variant, name) for variant, cases in expected.items() for name, value in cases.items()
            if actual.get(variant, {}).get(name) != value
        ]
        for variant, name in failures:
            print(f"{variant}/{name}: expected {expected[variant][name]}, got {actual.get(variant, {}).get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"bundle: {sum(map(len, expected.values()))} cases passed")


if __name__ == "__main__":
    main()
