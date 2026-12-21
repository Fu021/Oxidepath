"""TCP 域名探测失败计数的 10 分钟期限，与固定版对比。

沿用 `sniffer_failure_cases.py` 的配置：开启 HTTP 探测和 `parse-pure-ip`，`DOMAIN,blocked.test,REJECT`
拒绝探测出该域名的连接。端口 A 先失败 6 次，第 300 秒和第 610 秒各发一次 `Host: blocked.test` 请求：
仍被跳过时请求直连并收到回显，期限已过时重新探测并被拒绝，同时验证跳过探测不会延长期限。端口 B
先失败 5 次，第 300 秒再失败 1 次，第 610 秒检查期限是否从最近一次失败重新计算。用例约 11 分钟。
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin, wait_for_stream  # noqa: E402
from sniffer_failure_cases import BLOCKED, GARBAGE, attempt  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "sniffer_failure_age_expected.json"


def exercise(binary):
    from run import running_process

    results = {}
    with ExitStack() as stack:
        first, second = (stack.enter_context(stream_origin()) for _ in range(2))
        ready = stack.enter_context(stream_origin())
        mixed, controller = available_ports(2)
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "sniffer": {"enable": True, "parse-pure-ip": True, "sniff": {"HTTP": {"ports": [first, second]}}},
            "rules": [f"DST-PORT,{ready},DIRECT", "DOMAIN,blocked.test,REJECT", "MATCH,DIRECT"],
        }
        stack.enter_context(running_process(binary, json.dumps(config), controller))
        wait_for_controller(controller)
        wait_for_stream(mixed, ready)

        start = time.monotonic()

        def at(seconds):
            time.sleep(max(0.0, start + seconds - time.monotonic()))

        results["a-failures"] = [attempt(mixed, LOOPBACK, first, GARBAGE) for _ in range(6)]
        results["b-failures"] = [attempt(mixed, LOOPBACK, second, GARBAGE) for _ in range(5)]
        at(300)
        results["a-skipped-at-300"] = attempt(mixed, LOOPBACK, first, BLOCKED)
        results["b-sixth-failure-at-300"] = attempt(mixed, LOOPBACK, second, GARBAGE)
        at(610)
        results["a-skipped-at-610"] = attempt(mixed, LOOPBACK, first, BLOCKED)
        results["b-skipped-at-610"] = attempt(mixed, LOOPBACK, second, BLOCKED)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite sniffer_failure_age_expected.json.")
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
            print(f"sniffer-failure-age: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
