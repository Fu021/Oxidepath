"""`override-expr` 中 `test` 与 `sub` 的正则语法和替换规则，与固定版对比。

固定版在这两个函数里用 Go 标准库的 RE2 语法：`\\d`、`\\w`、`\\s`、`\\b` 只认 ASCII，不支持后行断言、
反向引用和 `(?x)`，重复次数上限为 1000，支持 `\\Q…\\E` 与八进制转义，字符类中的 `[`、`&&` 按字面匹配。
替换串按 Go 的 `Expand` 规则展开 `$name`（取最长的字母数字下划线序列）与 `${name}`。每个用例是只含一个
节点的内联代理集合，表达式无效时记录 `-t` 的退出码，否则记录控制器列出的节点名。
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "go_regexp_expected.json"
# Node name, pattern; the node is renamed to "yes" when `test` matches.
TESTS = {
    "digit-ascii": ("١", r"^\d$"),
    "digit-plain": ("1", r"^\d$"),
    "word-ascii": ("é", r"^\w$"),
    "space-ascii": ("a\u00a0b", r"a\sb"),
    "boundary-ascii": ("éa", r"\ba"),
    "unicode-class": ("١", r"^\pN$"),
    "script": ("α", r"^\p{Greek}$"),
    "unknown-property": ("a", r"\p{Emoji}"),
    "posix-word": ("_", r"^[[:word:]]$"),
    "class-bracket": ("[", r"^[[a]$"),
    "class-intersection": ("&", r"^[a&&b]$"),
    "class-digit": ("5", r"^[\d]$"),
    "class-not-digit": ("x", r"^[\D]$"),
    "quote": ("a.b", r"^\Qa.b\E$"),
    "quote-open": ("a.b", r"^\Qa.b"),
    "octal": ("a", r"^\141$"),
    "octal-zero": ("\u0000", r"^\0$"),
    "backreference": ("aa", r"^(a)\1$"),
    "lookahead": ("a", r"a(?=b)"),
    "lookbehind": ("a", r"(?<=b)a"),
    "atomic": ("a", r"(?>a)"),
    "possessive": ("a", r"a++"),
    "verbose": ("a", r"(?x) a"),
    "ungreedy": ("aa", r"(?U)^a+$"),
    "flags-group": ("A", r"(?i:a)"),
    "named-angle": ("a", r"(?<n>a)"),
    "named-python": ("a", r"(?P<n>a)"),
    "named-invalid": ("a", r"(?P<n-1>a)"),
    "repeat-limit": ("a", r"a{1000}|a"),
    "repeat-over": ("a", r"a{1001}|a"),
    "repeat-nested": ("a", r"(a{100}){100}|a"),
    "end-upper-z": ("a", r"a\Z"),
    "end-lower-z": ("a", r"a\z"),
    "start-a": ("a", r"\Aa"),
    "fold": ("ſ", r"(?i)^s$"),
    "fold-kelvin": ("\u212a", r"(?i)^k$"),
    "dot-newline": ("a\nb", r"a.b"),
    "dollar-newline": ("a\n", r"a$"),
    "escape-hex": ("a", r"^\x{61}$"),
    "escape-unknown": ("a", r"\ya"),
    "escape-control": ("a", r"\ca"),
    "empty-alternative": ("a", r"a|"),
    "brace-literal": ("x{a}", r"^x{a}$"),
    "brace-open-min": ("x{,2}", r"^x{,2}$"),
}
# Node name, pattern, replacement.
SUBS = {
    "group": ("ab-cd", r"(\w+)-(\w+)", "$2-$1"),
    "braced": ("ab", r"(a)", "${1}x"),
    "longest-name": ("ab", r"(a)", "$1x"),
    "named": ("ab", r"(?P<n>a)", "<$n>"),
    "dollar": ("ab", r"a", "$$"),
    "dollar-invalid": ("ab", r"a", "$-"),
    "dollar-end": ("ab", r"a", "x$"),
    "brace-open": ("ab", r"(a)", "${1"),
    "whole": ("ab", r"a", "[$0]"),
    "missing": ("ab", r"a", "[$7]"),
    "empty-match": ("ab", r"x*", "-"),
    "empty-after": ("baaa", r"a*", "-"),
    "first-only": ("aa", r"^a", "b"),
}


def exercise(binary):
    from run import check_config, running_process

    upstream = {"type": "socks5", "server": LOOPBACK, "port": 9}
    expressions = {
        f"test-{name}": (member, f'(select(.name | test({json.dumps(pattern)})) | .name) = "yes"')
        for name, (member, pattern) in TESTS.items()
    } | {
        f"sub-{name}": (member, f".name |= sub({json.dumps(pattern)}, {json.dumps(replacement)})")
        for name, (member, pattern, replacement) in SUBS.items()
    }
    results = {}
    valid = {}
    for name, (member, expression) in expressions.items():
        provider = {
            "type": "inline", "payload": [{"name": member, **upstream}],
            "override": {"override-expr": [expression]},
        }
        checked = check_config(binary, json.dumps({"proxy-providers": {"P": provider}}))["exit"]
        if checked == 0:
            valid[name] = provider
        else:
            results[name] = "invalid"
    mixed, controller = available_ports(2)
    config = json.dumps({
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent", "proxy-providers": valid, "rules": ["MATCH,DIRECT"],
    })
    with running_process(binary, config, mixed):
        wait_for_controller(controller)
        for name in valid:
            response = request(controller, f"/providers/proxies/{name}")
            results[name] = [entry["name"] for entry in response["body"]["proxies"]]
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite go_regexp_expected.json.")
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
            print(f"go-regexp: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
