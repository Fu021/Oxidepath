"""Use the pinned command line processor on local, disposable configuration files."""

import os
from pathlib import Path
import stat
import subprocess
import tempfile


CONFIG = """# example
mixed-port: 7890
mode: rule  # current
allow-lan: false
dns:
  enable: true
  nameserver: [1.1.1.1, "127.0.0.1"]
proxies:
  - name: alpha
    type: ss
    port: 1080
  - {name: "beta", type: direct}
proxy-groups:
  - name: 测试
    proxies: [alpha, beta]
rules:
  - MATCH,DIRECT
"""
JSON = '{"n":1,"value":"hi", "group":{"item":true}}'
MULTI = "v: 1\n---\nv: 2\n"

QUERIES = {
    "identity": ".",
    "hyphen-key": ".mixed-port",
    "scalar": ".mode",
    "boolean": ".allow-lan",
    "missing": ".absent",
    "nested": ".dns.enable",
    "block-sequence": ".proxies",
    "flow-sequence": ".dns.nameserver",
    "unicode": ".proxy-groups[0].name",
    "quoted-key": '."proxy-groups"[0].proxies[0]',
    "bracket-key": '.["proxy-groups"][0].name',
    "each": ".proxies[].name",
    "negative-index": ".proxies[-1].name",
    "out-of-range": ".proxies[2].name",
    "length": ".proxies | length",
    "map": ".proxies | map(.name)",
    "filter": '.proxies[] | select(.type == "ss") | .name',
    "filter-next": '.proxies[] | select(.type != "ss").name',
    "collect": "[.proxies[].name]",
    "join-scalar-error": '.proxies[].name | join(",")',
    "join": '.dns.nameserver | join(",")',
    "nested-keys": ".dns | keys",
    "keys": "keys",
    "default-false": ".allow-lan // true",
    "default-absent": '.absent // "default"',
    "has": 'has("dns")',
    "add": ".mixed-port + 1",
    "assign": ".mixed-port = 7891",
    "assign-comment": '.mode = "global"',
    "assign-nested": ".dns.enable = false",
    "append": '.dns.nameserver += ["8.8.8.8"]',
    "delete": "del(.dns)",
    "assign-filter": '(.proxies[] | select(.type == "ss")).port = 1234',
    "create-map": ".new.item = true",
    "comma": ".mode, .mixed-port",
    "type": ".dns | type",
    "tag": ".dns | tag",
    "pipe-each": ".proxies | .[].type",
    "default-many": ".proxies[].port // 1234",
    "pipe-index": ".proxies | .[0].name",
    "split": '.rules[] | split(",")',
    "upper": ".mode | upcase",
    "contains": '.mode | contains("ul")',
    "regex": '.proxies[] | select(.name | test("^a")) | .name',
    "select-none": '.proxies[].name | select(. == "none")',
    "strenv": "strenv(OXIDE_YQ_TEST)",
    "env": "env(OXIDE_YQ_TEST)",
    "strenv-type": "strenv(OXIDE_YQ_TEST) | type",
    "env-type": "env(OXIDE_YQ_TEST) | type",
    "name-pattern": '.proxies[] | select(.name == "b*").type',
    "nested-filter": '.proxies[] | select(has("port") and .port >= 80).name',
    "interpolation": r'.proxies[] | "\(.name):\(.type)"',
    "substitute": '.mode | sub("^r"; "R")',
    "replace-quoted": '.proxies[1].name = "other"',
    "delete-missing": "del(.missing)",
    "delete-sequence": "del(.proxies[0])",
    "delete-filter": 'del(.proxies[] | select(.type == "ss"))',
    "reverse": ".proxies | reverse | .[].name",
    "join-names": '[.proxies[].name] | join("|")',
    "sort": "[.proxies[].type] | sort",
    "unique": '["a", "b", "a"] | unique',
    "keys-index": ".proxies | keys",
    "path": ".proxies[0].name | path",
    "index-key": ".proxies[] | key",
    "recursive": '.. | select(tag == "!!bool")',
    "multi-update": '.mode = "direct" | .allow-lan = true',
    "relative-update": ".mixed-port |= . + 1",
    "env-update": ".mixed-port = env(OXIDE_YQ_TEST)",
    "create-array": '.empty[0].name = "new"',
    "combine-object": '.dns * {"enable": false}',
    "concat": '.mode + "-test"',
    "base64": ".mode | @base64",
    "load": 'load("in.json").value',
    "sort-by-name": ".proxies | sort_by(.name) | .[].type",
    "sort-by-type": ".proxies | sort_by(.type) | .[].name",
    "unique-by": '.proxies + .proxies | unique_by(.type) | .[].name',
    "unique-keys": '.proxies | unique_by(.missing) | .[].name',
    "map-values": '.dns | map_values(type)',
    "map-select": '.proxies | map(select(.port != null) | .name)',
    "to-entries": '.dns | to_entries',
    "to-entries-index": '.proxies | to_entries | .[].key',
    "from-entries": '.dns | to_entries | from_entries',
    "entries-rename": '.dns | with_entries(.key |= upcase)',
    "keys-sorted": '.dns | sort_keys(.)',
    "add-compact": ".mixed-port+1",
    "json-inline": '.dns | to_json(0)',
    "json-read": 'load_str("in.json") | from_json | .value',
    "yaml-inline": '.dns | to_yaml',
    "typed-int": '"123" | to_number',
    "typed-bool": '.allow-lan | to_string | type',
    "typed-json": '.allow-lan | to_json',
    "fallback-inplace": '.new //= "demo"',
    "plus-map": '.dns + {"enable": false}',
    "deep-merge-append": '.dns *+ {"nameserver": ["9.9.9.9"]}',
    "merge-defaults": '.dns *n {"enable": false, "another": true}',
    "merge-existing": '.dns *? {"enable": false, "another": true}',
    "docs-name": '.proxies[] | .name as $n | $n + "-p"',
    "reduce-sum": '[1, 3, 5] | .[] as $v ireduce (0; . + $v)',
    "count-selected": '[.proxies[] | select(.port == 1080)] | length',
    "deref-default": '.dns.nameserver[0] // "8.8.8.8"',
    "kinds": '(.mode, .dns, .rules) | kind',
    "array-wildcard": '.proxies[*].name',
    "set-filter-relative": '(.proxies[] | select(.type == "ss") | .name) |= . + "-2"',
    "default-env": 'strenv(OXIDE_YQ_TEST_EMPTY) // "no"',
    "load-string": 'load_str("expr.txt")',
}


def exercise_yq(binary):
    results = {}
    program = Path(binary).resolve()
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        (directory / 'in.json').write_text(JSON)
        (directory / 'expr.txt').write_text('.proxies[].name')
        (directory / 'other.yaml').write_text('dns:\n  enable: false\nport: 8080\n')
        source = directory / 'in.yaml'

        def check(name, *args, data=CONFIG):
            source.write_text(CONFIG)
            source.chmod(0o640)
            process = subprocess.run(
                [program, "yq", *args], input=data, cwd=directory,
                text=True, encoding="utf-8", capture_output=True, timeout=10,
                env=os.environ | {"OXIDE_YQ_TEST": "123", "OXIDE_YQ_TEST_EMPTY": ""},
            )
            observed = [process.returncode, process.stdout, process.stderr]
            if "-i" in args or "--inplace" in args:
                observed.extend([source.read_text(), oct(stat.S_IMODE(source.stat().st_mode))])
            assert "yq-" + name not in results
            results["yq-" + name] = observed

        for name, expression in QUERIES.items():
            check(name, expression)
        check("merge-reduce", "ea", ". as $item ireduce ({}; . * $item)", "in.yaml", "other.yaml")
        check("multi-reduce", "ea", ". as $x ireduce ({}; . * $x)", data="a: 1\n---\nb: 2\n")
        check("order-preserve", '.a | sort_by(.n) | .[].name', data="a: [{n: 10, name: c}, {n: 2, name: a}, {n: 2, name: b}]\n")
        check("float-json", "-oj", "-I0", ".", data="a: 1.5\nb: 2.0\nc: 0xFF\nd: yes\n")
        check("typed-string", "-oy", "-r=false", ".", data='value: "001"\n')
        check("null-collection", ".[]", data="null")
        check("empty", ".", data="")
        check("empty-key", ".x", data="x:\n")
        check("literal", ".message", data="message: |\n  line one\n  line two\n")
        check("quoted", "-r=false", ".mode")
        check("quoted-json", "-o=json", ".mode")
        check("raw-json", "-o=json", "-r", ".mode")
        check("json", "-o=json", ".proxies")
        check("json-compact", "-o=json", "-I=0", ".")
        check("json-map", "-o=j", "-I0", ".proxies | map(.name)")
        check("json-stream", "-oj", "-I0", ".proxies[].name")
        check("json-in", "-p=json", "-oy", ".", data=JSON)
        check("json-auto", ".", "in.json")
        check("json-key", ".value", "in.json")
        check("json-file-as-yaml", "-oy", ".", "in.json")
        check("pretty", "-P", ".proxies")
        check("indent", "-I4", ".dns")
        check("compact-indent", "-I4", "-c", ".proxies")
        check("null-input", "-n", ".port = 1000")
        check("null-map", "-n", '{"x":1, "tag":"foo"}')
        check("null-scalar", "-n", '"hello"')
        check("null-array", "--null-input", "[1, 2, 3]")
        check("missing-file", "-N", ".mode", ".invalidfile")
        check("missing-exit", "-e", ".absent")
        check("false-exit", "-e", ".allow-lan")
        check("no-match-exit", "-e", '.proxies[].name | select(. == "none")')
        check("null-separator", "-0", ".proxies[].name")
        check("stdin", ".", "-")
        check("implicit", "in.yaml")
        check("eval", "eval", ".mode", "in.yaml")
        check("short-eval", "e", "-N", ".mode", "in.yaml")
        check("multi", ".v", "-", data=MULTI)
        check("no-doc", "-N", ".v", data=MULTI)
        check("multi-json", "-oj", "-I0", ".v", data=MULTI)
        check("multi-doc-index", "select(documentIndex == 1) | .v", data=MULTI)
        check("eval-all", "ea", "[.v]", data=MULTI)
        check("merge-files", "eval-all", "select(fi == 0) * select(fi == 1)", "in.yaml", "other.yaml")
        check("merge-mixed", "ea", "select(fileIndex == 0) * select(fileIndex == 1)", "in.yaml", "in.json")
        check("expr-file", "--from-file", "expr.txt", "in.yaml")
        check("expr-flag", "--expression", ".mode", "in.yaml")
        check("no-env", "--security-disable-env-ops", "strenv(OXIDE_YQ_TEST)")
        check("no-load", "--security-disable-file-ops", 'load("in.json")')
        check("alias-traverse", ".b.num", data="a: &id\n  num: 1\nb: *id\n")
        check("alias-whole", ".", data="a: &id\n  num: 1\nb: *id\n")
        check("commented-key", ".a.k = true", data="# head\na: # note\n  k: false # key\n  x: | # text\n    one\n# foot\n")
        check("commented-list", ".list[1] = 9", data="list: # my list\n  - 1\n  - 2 # two\nother: ok\n")
        check("commented-siblings", ".a.b = 2", data="a:\n  b: 1\n# second group\nb:\n  c: 3\n")
        check("commented-link", ".x = 3", data="# header\nx: 2 # top\n# comment\ny: 42\n")
        check("commented-foot", ".a.b = 2", data="a:\n  b: 1\n  # b\n# a\n")
        check("compact-operation", "-n", "1+1")
        check("select-env-var", '.proxies[] | .name as $n | select($n == "alpha") | .type')
        check("each-sum", '.proxies[].name as $name ireduce (""; . + $name)')
        check("sorted-mixed", ". | sort_keys(.)", data="z: true\na: false\n")
        check("nested-decode", '.x | from_yaml | .value', data='x: "value: true"\n')
        check("reencode-json", '.dns | to_json | from_json | .enable')
        check("sort-flow", ".names | sort_by(.number)", data='names: [{number: 3, v: a}, {number: 2, v: b}]\n')
        check("merge-sequence", ".a * .b", data="a: [a, b]\nb: [c]\n")
        check("merge-sequence-append", ".a *+ .b", data="a: [a, b]\nb: [c]\n")
        check("boolean-not", ".allow-lan | not")
        check("row-exit-status", "-e", ".mixed-port, .allow-lan")
        check("zero-exit-status", "-e", "-n", "0")
        check("empty-exit-status", "-e", "-n", '""')
        check("base64-output", "-o=base64", ".mode")
        check("base64url-output", "-o=base64url", ".mode")
        check("uri-output", "-o=uri", ".x", data="x: a b+c\n")
        check("base64-input", "-p=base64", ".", data="dGVzdA==")
        check("uri-input", "-p=uri", ".", data="a+b%2Bc")
        check("shell", "-o=shell", ".", data="mixed-port: 7890\nproxy:\n  name: a b\n  enabled: true\n")
        check("inplace", "-i", ".mixed-port = 8080", "in.yaml")
        check("inplace-multiple", "--inplace", '.mode = "direct" | .dns.enable = false', "in.yaml")
        check("inplace-stdin", "-i", ".mode = \"direct\"", "-")
    return results
