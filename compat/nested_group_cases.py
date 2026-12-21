"""嵌套代理组的自动选路，与固定版对比。

HTTP 节点 A、B、C 指向按设定延迟回复 CONNECT 的回环伪代理（见 `url_test_tolerance_cases`）。内层
`url-test` 组 Inner 包含 A、B；外层 `url-test` 组 Outer 与 `fallback` 组 Backup 都包含 Inner 和 C。
外层组测速时经 Inner 当前选中的节点拨号，因此结果取决于 Inner 是否已测速。各轮依次：只测外层组、
再测 Inner 后测外层组、Inner 的成员全部不可用、恢复后只测外层组，以及手动选择 Inner 的成员后测外层组，
记录各组当前节点与测速返回的成员集合。
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from url_test_tolerance_cases import DEAD, TEST_URL, delayed_proxy  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "nested_group_expected.json"
NODES = ("A", "B", "C")
GROUPS = ("Inner", "Outer", "Backup")
# Phase name, delays of A, B and C, groups to test in order, and an optional (group, member)
# selection applied before testing.
PHASES = [
    ("outer-only", (600, 100, 300), ("Outer", "Backup"), None),
    ("inner-then-outer", (600, 100, 300), ("Inner", "Outer", "Backup"), None),
    ("inner-dead", (DEAD, DEAD, 300), ("Inner", "Outer", "Backup"), None),
    ("recovered-outer-only", (600, 100, 300), ("Outer", "Backup"), None),
    ("inner-recovered", (600, 100, 300), ("Inner", "Outer", "Backup"), None),
    ("inner-fixed", (600, 100, 300), ("Outer", "Backup"), ("Inner", "A")),
]


def exercise(binary):
    from run import running_process

    delays = dict.fromkeys(NODES, 600)
    results = {}
    with ExitStack() as stack:
        ports = {name: stack.enter_context(delayed_proxy(delays, name)) for name in NODES}
        mixed, controller = available_ports(2)
        common = {"url": TEST_URL, "interval": 3600}
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [{"name": name, "type": "http", "server": LOOPBACK, "port": port} for name, port in ports.items()],
            "proxy-groups": [
                {"name": "Inner", "type": "url-test", "proxies": ["A", "B"], **common},
                {"name": "Outer", "type": "url-test", "proxies": ["Inner", "C"], **common},
                {"name": "Backup", "type": "fallback", "proxies": ["Inner", "C"], **common},
            ],
            "rules": ["MATCH,Outer"],
        }
        stack.enter_context(running_process(binary, json.dumps(config), controller))
        wait_for_controller(controller)
        # The reference controller listens before it applies the configuration.
        deadline = time.monotonic() + 10
        while request(controller, "/proxies/Backup")["status"] != 200:
            if time.monotonic() > deadline:
                raise RuntimeError("the groups did not load")
            time.sleep(0.05)
        query = f"/delay?url={quote(TEST_URL, safe='')}&timeout=3000"
        for phase, values, tested, selection in PHASES:
            delays.update(zip(NODES, values))
            observed = {}
            if selection is not None:
                group, member = selection
                observed["select"] = request(controller, f"/proxies/{group}", "PUT", value={"name": member})["status"]
            for name in tested:
                response = request(controller, f"/group/{name}{query}")
                observed[name + "-tested"] = (
                    sorted(response["body"]) if response["status"] == 200 else response
                )
            for name in GROUPS:
                observed[name] = request(controller, f"/proxies/{name}")["body"]["now"]
            results[phase] = observed
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite nested_group_expected.json.")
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
            print(f"nested-group: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
