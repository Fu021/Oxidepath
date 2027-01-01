"""控制器测速接口的参数校验，与固定版对比。

`GET /proxies/{name}/delay` 和 `GET /group/{name}/delay` 在缺少或无法解析 `timeout`、超出
范围、`expected` 无法解析时返回 `400`，名称不存在时返回 `404`，单节点的 `timeout` 不大于 0 时立即
返回 `504`。用例逐项记录状态码与 JSON 正文，测速目标为回环上未监听的端口。
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "delay_query_expected.json"


def exercise(binary):
    from run import running_process

    controller, closed = available_ports(2)
    url = f"http://{LOOPBACK}:{closed}/"
    config = {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "proxy-groups": [{"name": "Group", "type": "select", "proxies": ["DIRECT"]}],
    }
    cases = {
        "missing-query": {},
        "missing-timeout": {"url": url},
        "text-timeout": {"url": url, "timeout": "abc"},
        "zero-timeout": {"url": url, "timeout": "0"},
        "negative-timeout": {"url": url, "timeout": "-1"},
        "large-timeout": {"url": url, "timeout": "70000"},
        "text-expected": {"url": url, "timeout": "500", "expected": "abc"},
        "open-range-expected": {"url": url, "timeout": "500", "expected": "200-"},
    }
    results = {}
    with running_process(binary, json.dumps(config), controller):
        wait_for_controller(controller)
        for prefix, path in (("proxy", "/proxies/DIRECT/delay"), ("group", "/group/Group/delay")):
            for label, query in cases.items():
                if prefix == "group" and label in ("zero-timeout", "negative-timeout"):
                    continue
                response = request(controller, f"{path}?{urlencode(query)}" if query else path)
                results[f"{prefix}-{label}"] = [response["status"], response["body"]]
            for label, first in (
                ("bad-escape", "timeout=%zz"), ("truncated", "timeout=%2"),
                ("semicolon", "timeout=abc;x"), ("escaped-semi", "timeout=abc%3Bx"),
                ("duplicate", "time%6Fut=abc"), ("empty-first", "timeout="),
                ("expected-bad-escape", "expected=%zz"), ("expected-semicolon", "expected=abc;x"),
                ("expected-escaped", "expected=abc%3Bx"), ("bad-other", "extra=%zz"),
            ):
                query = urlencode({"url": url, "timeout": "500", "expected": "204"})
                response = request(controller, f"{path}?{first}&{query}")
                results[f"{prefix}-{label}"] = [response["status"], response["body"]]
        query = urlencode({"url": url, "timeout": "500"})
        for label, path in (
            ("unknown-proxy", "/proxies/Unknown/delay"),
            ("unknown-group", "/group/Unknown/delay"),
            ("group-for-proxy", "/group/DIRECT/delay"),
        ):
            response = request(controller, f"{path}?{query}")
            results[label] = [response["status"], response["body"]]
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite delay_query_expected.json.")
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
            print(f"delay-query: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
