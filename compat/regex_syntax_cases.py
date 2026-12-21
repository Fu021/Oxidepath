"""`DOMAIN-REGEX` 的正则语法与匹配语义，与固定版对比。

固定版用 .NET 风格的 regexp2（忽略大小写）编译规则正则。每个用例先用 `-t` 检查只含一条
`DOMAIN-REGEX,<模式>,REJECT` 的配置；能通过时启动进程，经 SOCKS5 按域名连接回环源站，
被规则拒绝记为 `reject`，直连收到回显记为 `direct`。用例覆盖 Unicode 的 `\\d`、`\\w` 与大小写折叠、
占有量词与原子组、定长与变长后行断言、命名组的两种写法、平衡组与条件分组、字符类减法、
POSIX 字符类、Unicode 脚本名与区块名、`\\u`、`\\x{}`、八进制转义、`\\A`、`\\Z`、`\\z`、注释组、
`(?x)`、`(?n)`、`{,n}` 量词、`\\K` 等写法。

代理集合的 `override.proxy-name` 用 regexp2 的 `Replace`，替换串按 .NET 规则展开 `$n`、`${name}`、
`$&`、`` $` ``、`$'`、`$+`、`$_`、`$$`，不存在的组保持原文。每个替换用例是一个只含一个节点的内联集合，
记录控制器列出的节点名；策略组和代理集合的 `filter`/`exclude-filter` 同样用 regexp2（区分大小写），
记录各组的成员。
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin  # noqa: E402
from sniffer_failure_cases import attempt  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "regex_syntax_expected.json"
CASES = {
    "digit-unicode": (r"^d\d\.test$", ["d1.test", "d١.test"]),
    "word-unicode": (r"^w\w\.test$", ["wa.test", "wé.test", "w_.test"]),
    "ignore-case": (r"^case\.test$", ["CASE.test", "case.test"]),
    "ignore-case-unicode": (r"^é\.test$", ["É.test"]),
    "case-disabled": (r"^(?-i)cs\.test$", ["cs.test", "CS.test"]),
    "case-disabled-upper-pattern": (r"^(?-i)CS\.test$", ["cs.test", "CS.test"]),
    "possessive": (r"^p++\.test$", ["pp.test"]),
    "atomic": (r"^(?>a+)\.test$", ["aa.test"]),
    "lookbehind-fixed": (r"(?<=^l)x\.test$", ["lx.test"]),
    "lookbehind-variable": (r"(?<=^l+)x\.test$", ["llx.test", "x.test"]),
    "lookahead-negative": (r"^(?!no)[a-z]+\.test$", ["no.test", "yes.test"]),
    "named-angle": (r"^(?<n>r)\k<n>\.test$", ["rr.test"]),
    "named-quote": (r"^(?'n'r)\k'n'\.test$", ["rr.test"]),
    "named-python": (r"^(?P<n>r)(?P=n)\.test$", ["rr.test"]),
    "backreference": (r"^(b)\1\.test$", ["bb.test", "ba.test"]),
    "balancing": (r"^(?<o>b)(?<-o>c)\.test$", ["bc.test"]),
    "conditional": (r"^(?<o>q)?(?(o)x|y)\.test$", ["qx.test", "y.test", "qy.test"]),
    "class-subtraction": (r"^[a-z-[aeiou]]\.test$", ["b.test", "a.test"]),
    "posix-class": (r"^[[:alpha:]]\.test$", ["a.test", "[.test"]),
    "script-name": (r"^\p{Greek}\.test$", ["α.test"]),
    "block-name": (r"^\p{IsGreekandCoptic}\.test$", ["α.test"]),
    "category": (r"^\p{L}\.test$", ["α.test", "_.test"]),
    "escape-u": (r"^\u0061\.test$", ["a.test"]),
    "escape-x-brace": (r"^\x{61}\.test$", ["a.test"]),
    "escape-octal": (r"^\141\.test$", ["a.test"]),
    "start-a": (r"\Aa\.test$", ["a.test"]),
    "end-upper-z": (r"^z\.test\Z", ["z.test"]),
    "end-lower-z": (r"^z\.test\z", ["z.test"]),
    "unanchored": (r"test", ["any.test"]),
    "comment-group": (r"^c(?#note)\.test$", ["c.test"]),
    "verbose": (r"(?x)^ e \. test $", ["e.test"]),
    "explicit-capture": (r"(?n)^(g)\.test$", ["g.test"]),
    "brace-open-min": (r"^x{,2}\.test$", ["x.test", "xx.test"]),
    "brace-literal": (r"^x{a}\.test$", ["x{a}.test"]),
    "keep-out": (r"^k\Kk\.test$", ["kk.test"]),
    "word-boundary": (r"\bb\.test$", ["b.test", "ab.test"]),
    "dot-unicode": (r"^.\.test$", ["é.test"]),
    "invalid": (r"^[\.test$", ["a.test"]),
}

# Name, pattern, target.
REPLACEMENTS = {
    "swap": ("ab-cd", r"(\w+)-(\w+)", "$2-$1"),
    "named": ("node12", r"(?<n>\d+)", "<${n}>"),
    "named-bare": ("a1", r"(?<n>a)", "$n"),
    "specials": ("abc", r"b", "[$`|$&|$'|$_|$$|$+]"),
    "missing-groups": ("abc", r"(b)", "[$9|${x}|$10|${1]"),
    "empty-match": ("ab", r"x*", "-"),
    "last-group": ("ab", r"(a)|(b)", "<$+>"),
    "balancing": ("ab a", r"(?<o>a)(?<-o>b)?", "[$1]"),
    "lookbehind": ("🇺🇸 US", r"(?<=🇺🇸)\s*", ""),
    "inline-case": ("east-1", r"(?i)EAST", "E"),
    "unicode-word": ("é-1", r"\w+", "W"),
}
# Replacement strings that the reference rejects while loading the configuration.
INVALID_REPLACEMENTS = {"out-of-range": "$99999999999", "braced-out-of-range": "${99999999999}"}
MEMBERS = ["Alpha", "alpha", "β-1", "x1", "HK-01"]
FILTERS = {
    "lookbehind": {"filter": "(?<=H)K"},
    "case-sensitive": {"filter": "^a"},
    "inline-case": {"filter": "(?i)^a"},
    "digit": {"filter": r"\d"},
    "exclude-script": {"filter": r"\d", "exclude-filter": r"\p{Greek}"},
    "backtick": {"filter": "^x`^H"},
}


def exercise_names(binary):
    from run import check_config, running_process

    upstream = {"type": "socks5", "server": LOOPBACK, "port": 9}
    results = {}
    for name, target in INVALID_REPLACEMENTS.items():
        provider = {
            "type": "inline", "payload": [{"name": "a", **upstream}],
            "override": {"proxy-name": [{"pattern": "(a)", "target": target}]},
        }
        results[f"proxy-name-{name}"] = check_config(
            binary, json.dumps({"proxy-providers": {"R": provider}, "rules": ["MATCH,DIRECT"]}),
        )["exit"]
    providers = {
        f"R-{name}": {
            "type": "inline", "payload": [{"name": member, **upstream}],
            "override": {"proxy-name": [{"pattern": pattern, "target": target}]},
        }
        for name, (member, pattern, target) in REPLACEMENTS.items()
    }
    providers["Members"] = {"type": "inline", "payload": [{"name": member, **upstream} for member in MEMBERS]}
    providers["Filtered"] = {
        "type": "inline", "payload": [{"name": f"p-{member}", **upstream} for member in MEMBERS],
        "filter": "(?<!x)1$",
    }
    mixed, controller = available_ports(2)
    config = json.dumps({
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent", "proxy-providers": providers,
        "proxy-groups": [
            {"name": f"G-{name}", "type": "select", "use": ["Members"], **options}
            for name, options in FILTERS.items()
        ],
        "rules": ["MATCH,DIRECT"],
    }, ensure_ascii=False)
    with running_process(binary, config, mixed):
        wait_for_controller(controller)
        for name in REPLACEMENTS:
            response = request(controller, f"/providers/proxies/R-{name}")
            results[f"proxy-name-{name}"] = (
                [entry["name"] for entry in response["body"]["proxies"]]
                if response["status"] == 200 else response["status"]
            )
        response = request(controller, "/providers/proxies/Filtered")
        results["provider-filter"] = [entry["name"] for entry in response["body"]["proxies"]]
        for name in FILTERS:
            results[f"group-filter-{name}"] = request(controller, f"/proxies/G-{name}")["body"]["all"]
    return results


def exercise(binary):
    from run import check_config, running_process

    results = {}
    with stream_origin() as origin:
        for name, (pattern, hosts) in CASES.items():
            mixed, controller = available_ports(2)
            config = json.dumps({
                "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "hosts": {"+.test": LOOPBACK, "control.example": LOOPBACK}, "log-level": "silent",
                "rules": [f"DOMAIN-REGEX,{pattern},REJECT", "DOMAIN,control.example,DIRECT", "MATCH,DIRECT"],
            })
            checked = check_config(binary, config)["exit"]
            if checked != 0:
                results[name] = "invalid"
                continue
            with running_process(binary, config, mixed):
                wait_for_controller(controller)
                # The reference drops connections until the whole configuration is running.
                deadline = time.monotonic() + 10
                while not attempt(mixed, "control.example", origin, b"ping"):
                    if time.monotonic() > deadline:
                        raise RuntimeError("configuration did not start")
                    time.sleep(0.05)
                results[name] = {
                    host: "direct" if attempt(mixed, host, origin, b"ping") else "reject" for host in hosts
                }
    return results | exercise_names(binary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite regex_syntax_expected.json.")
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
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"regex-syntax: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
