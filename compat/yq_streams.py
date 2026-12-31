"""条件、动态路径、多文档输出、转置和字符串转换。"""

BRANCHES = """mode: rule
port: 7890
field: .port
filter: .proxies[] | select(.port == 80) | .name
proxies:
  - {name: edge, port: 80, udp: true}
  - {name: relay, port: 443, udp: false}
  - {name: final, port: 8080}
rules:
  - MATCH,DIRECT
  - DOMAIN,example.org,REJECT
"""


def check_conditions(check):
    for name, condition in {
        "true": "true", "false": "false", "zero": "0", "one": "1", "str": '""',
        "nil": "null", "name": ".mode", "missing": ".missing", "seq": "[]",
        "map": "{}", "eq": '.mode == "rule"', "none": "select(false)",
        "any": ".proxies[].udp", "last": ".proxies | reverse | .[].udp",
        "stop": "false, true", "pass": "true, false", "two": "true, true",
    }.items():
        check("if-truth-" + name, f'if {condition} then "yes" else "no" end', data=BRANCHES)
    for name, expression in {
        "terse": 'if .port then .mode end',
        "terse-false": 'if .missing then .mode end',
        "elif": 'if .missing then 1 elif .mode then 2 else 3 end',
        "elif-end": 'if false then 1 elif false then 2 end',
        "multi": 'if .missing then 1 elif .missing then 2 elif .mode then .port else 3 end',
        "nested": 'if .port then if .mode then 1 else 2 end else 3 end',
        "else-if": 'if false then 1 else if .port then 2 else 3 end end',
        "parens": 'if (.port > 1024 and .mode != "direct") then (.port + 1) else 0 end',
        "pipe": 'if .mode then .proxies[] | .name else .mode end',
        "chain": 'if .mode then .proxies else [] end | .[].name',
        "concat": '(if .missing then "bad" else .mode end) + "!"',
        "quoted": 'if "if" == "end" then "then" else "end" end',
        "object": '{"x": if .mode then .port else 80 end}',
        "collect": '[.proxies[] | if .udp then .name else .port end]',
        "per-row": '.proxies[] | if .udp then .name else .port end',
        "per-elif": '.proxies[] | if .udp then "udp" elif .port == 443 then "tls" else "tcp" end',
        "per-missing": '.proxies[] | if .udp then .name end',
        "map": '.proxies | map(if .udp then .name else .port end)',
        "values": '.proxies[] | if .udp then .name, .port else .name end',
        "filter": '.proxies[] | if .udp then .name else select(false) end',
        "paths": '.proxies[] | if .udp then .name else .port end | path',
        "lhs": '(if .mode then .port else .other end) = 1',
        "rhs": '.port = if .mode then 1 else 2 end',
        "update": '.proxies[] |= if .udp then .port = 81 else . end',
        "assign": 'if .port then .mode = "direct" else . end',
        "skipped": 'if .port then 1 else load("unknown.yaml") end',
        "variable": '.mode as $m | if $m == "rule" then $m else 0 end',
        "then-var": 'if .mode then .mode as $m | $m else 0 end',
        "key": '.if = .then | .else = .end',
        "input": '.proxies[] | if .port == 443 then . else .name end',
        "cond-pipe": 'if .rules | length > 0 then .mode else .port end',
        "comment": 'if .port # value\nthen .mode\nelse .port end',
        "no-end": 'if .mode then .port else 0',
        "no-then": 'if .mode .port else 0 end',
    }.items():
        check("if-" + name, expression, data=BRANCHES)


def check_dynamic_paths(check):
    for name, expression in {
        "direct": 'eval(".mode")', "path": 'eval(.field)', "filter": 'eval(.filter)',
        "nested": 'eval("eval(.field)")', "concat": 'eval("." + strenv(OXIDE_YQ_KEY))',
        "var": '.field as $key | eval($key)', "scope": '.mode as $m | eval("$m")',
        "lambda": '.proxies[] | eval(".name")', "parent": '.proxies[] | eval("parent") | length',
        "each": '.proxies[] | eval(".name, .port")', "array": '[eval(".proxies[].name")]',
        "refs": 'eval(".proxies[].name") | path', "index": 'eval(".proxies[1].port")',
        "interpolate": 'eval(".proxies[\\(strenv(OXIDE_YQ_ID))].name")',
        "multiple": 'eval(.field, .filter)', "empty": 'eval("")',
        "scalar": 'eval(.port)', "null": 'eval(.missing)', "seq": 'eval(.rules)',
        "map": 'eval(.proxies[0])', "bool": 'eval(false)',
        "object": r'eval("{\"port\": .port}")', "wrong": 'eval("noOp")',
        "selection": 'eval(select(false))', "empty-seq": 'eval([])',
        "update": 'eval(.field) = 80', "relative": 'eval(.field) |= . + 1',
        "create": 'eval(".dns.enable") = true', "change": r'eval(".mode = \"direct\"")',
        "rename": '(eval(".mode") | key) = "policy"', "inside": '.mode = eval(.field)',
        "delete": 'del(eval(.filter))', "target": 'eval(.filter) = "first"',
        "within": 'with(eval(".proxies[]"); .port += 1)', "condition": 'eval("if .mode then 1 else 2 end")',
        "env": 'eval("env(OXIDE_YQ_TEST)")', "load": 'eval(load_str("expr.txt"))',
    }.items():
        check("dynamic-" + name, expression, data=BRANCHES)
    check("dynamic-no-env", "--security-disable-env-ops", 'eval("env(OXIDE_YQ_TEST)")')
    check("dynamic-no-files", "--security-disable-file-ops", r'eval("load(\"in.json\")")')
    for name, target in {
        "then": 'if .port then .port = 8080 else . end', "else": 'if .missing then . else .mode = "global" end',
        "lookup": 'eval(.field) = 10080', "missing": 'eval(".dns.listen") = "127.0.0.1:5353"',
    }.items():
        check("dynamic-file-" + name, "-i", target, "in.yaml", original=BRANCHES)
    for name, expr in {
        "name": ".[] | eval(.x)", "value": ".[] | eval(.k)", "nil": ".[] | eval(.y)",
        "sub": ".[] | eval(.expr)", "file": ".[] | eval(\".k\")", "calc": ".[] | eval(1)",
        "path": ".[] | eval(\".\")", "length": ".[] | eval(\".k\") | length",
        "bool": ".[] | if .k then .x else 1 end",
    }.items():
        check("dynamic-vector-" + name, expr, data='- {x: .k, k: 1, expr: ".x"}\n- {x: .x, k: 2, expr: ".k"}\n')


def check_partitions(check):
    for name, items in {
        "map": "{a: [1, 2], b: [3, 4]}", "map-missing": "{a: [1, 2], b: [3]}",
        "fields": "{a: {x: 1, y: 2}, b: {x: 3, y: 4}}", "flat-map": "{a: 1, b: 2}",
        "seq": "[[1, 2], [3, 4]]", "ragged": "[[1, 2, 3], [4], [], [5, 6]]",
        "nodes": "[{a: 1, b: 2}, {b: 4, a: 3}]", "sparse": "[{b: 2}, {a: 3}, {a: 4, b: 5}]",
        "mixed": "[[1, 2], {a: 1}]", "mixed-reverse": "[{a: 1}, [1, 2]]",
        "empty-map": "{}", "empty-seq": "[]", "empty-rows": "[[], []]", "empty-maps": "[{}, {}]",
        "list": "[1, 2, 3]", "strings": '["hello", "world"]', "map-string": "{s: x}",
        "plain": "edge", "number": "2", "null": "null",
        "empty-node": "[{}, {a: 1}]", "empty-row": "[[], [1]]", "first": "[[1], [2, 3]]",
        "list-null": "[{name: a}, null, {name: b}]", "map-null": "{a: [1], b: null}",
        "names": '[{name: "a", port: 80}, {name: b, udp: true}]',
        "inner": "[{name: [x,y]}, {name: [z]}]", "matrix": "a: [1, 2]\nb: [3, 4, 5]",
    }.items():
        check("columns-" + name, "pivot", data=items + "\n")
    for name, expression in {
        "root": ".", "alias": ".proxies[] | splitDoc", "items": ".proxies[] | split_doc",
        "names": ".proxies[].name | split_doc", "id": ".proxies[] | split_doc | di",
        "meta": ".proxies[] | split_doc | [di, fi, key, line, path]",
        "parent": ".proxies[] | split_doc | parent | length",
        "field": ".proxies[] | split_doc | .name", "filter": ".proxies[] | split_doc | select(.udp) | .name",
        "rows": ".proxies[] | split_doc | .name, .port", "wrap": "[.proxies[] | split_doc | .name]",
        "reduced": ".proxies[] | split_doc | [.name, .port]", "map": ".proxies[] | split_doc | {\"name\":.name}",
        "update": ".proxies[] | split_doc | .port += 1", "again": ".proxies[] | split_doc | .[] | split_doc",
        "array": ".rules | split_doc", "computed": "(.port, .mode, .missing) | split_doc",
        "many": ".proxies[] | split_doc | (.name, .port)", "input": ".proxies[] | split_doc | . | di",
        "join": ".rules[] | split_doc | split(\",\")", "empty": "select(false) | split_doc",
        "columns": ".proxies | pivot", "back": ".proxies | pivot | pivot", "columns-name": ".proxies | pivot | .name",
        "columns-key": ".proxies | pivot | keys",
    }.items():
        check("partition-" + name, expression, data=BRANCHES)
    for name, expression in {
        "field": ".v[] | split_doc", "meta": ".v[] | split_doc | di", "index": ".v[] | split_doc | [di, fi, .]",
        "if": "if .v[0] > 2 then .v[0] else .v[1] end", "lookup": 'eval(".v[]")',
    }.items():
        for cmd in ("e", "ea"):
            check(f"partition-multi-{cmd}-{name}", cmd, expression, data="v: [1, 2]\n---\nv: [3, 4]\n")
    check("partition-json", "-oj", "-I0", ".proxies[] | split_doc", data=BRANCHES)
    check("partition-no-doc", "-N", ".proxies[] | split_doc", data=BRANCHES)
    check("partition-save", "-i", ".proxies[] | split_doc", "in.yaml", original=BRANCHES)
    for name, expr in {
        "path": ".proxies[] | split_doc | path", "path-after": ".proxies[] | split_doc | .name | path",
        "name-path": ".proxies[].name | split_doc | path", "key": ".proxies[].name | split_doc | key",
        "parent": ".proxies[] | split_doc | .name | parent | .name", "literal": ".proxies[] | split_doc | 1",
        "repeat": ".proxies[] | split_doc | split_doc | di", "index": ".proxies[] | split_doc | .name | di",
        "query": ".proxies[] | split_doc | .name | [di, key, path]",
        "env": ".proxies[] | split_doc | .name | upcase", "as": ".proxies[] | split_doc | .name as $n | $n",
        "tag": ".proxies | pivot | tag", "column": ".proxies | pivot | .name | tag",
        "with": ".proxies | pivot | .udp", "update": ".proxies[] | split_doc | .port = di",
    }.items():
        check("partition-info-" + name, expr, data=BRANCHES)
    for name, expr in {
        "raw": '.rules[] | split_doc | @base64', "length": '.rules[] | split_doc | length',
        "matches": '.rules[] | split_doc | test("DIRECT")', "values": '.rules[] | split_doc | .',
        "upper": '.rules[] | split_doc | upcase', "field": '.proxies[] | split_doc | .name | split("l")',
        "select": '.proxies[] | split_doc | .name | select(.)', "list": '.proxies[] | split_doc | [.name]',
        "number": '.proxies[] | split_doc | .port + 10', "json": '.proxies[] | split_doc | @json',
    }.items():
        check("partition-op-" + name, expr, data=BRANCHES)


def check_interpolations(check):
    for name, expr in {
        "value": r'"port=\(.port)"', "chain": r'"\(.proxies[0].name | upcase):\(.port)"',
        "call": r'"\(strenv(OXIDE_YQ_ID))"', "nested": r'"#\(strenv(OXIDE_YQ_ID) | tonumber)"',
        "length": r'"n=\((.proxies | length) + 1)"', "tag": r'"\(.mode | tag)"',
        "selection": r'"\(.proxies[] | select(.port == 80) | .name)"',
        "quotes": r'"\(.proxies[].name | select(. == \"edge\"))"',
        "index": r'"x=\(.proxies[1].name)"', "empty": r'"\(.unknown)"',
        "early": r'"\(.rules[])"', "calc": r'"\((.port + 3) * 2)"',
        "dynamic": r'"\(eval(.field))"', "name": r'"\(.port) (\(.mode))"',
        "loop": r'.proxies[] | "\(.name)-\(.port)"',
    }.items():
        check("embedded-" + name, expr, data=BRANCHES)
    for name, expression in {
        "ascii": r'"abc\(1 + 2)!"', "unicode": r'"端口\(.port)"',
        "calc": r'"port=\(.port + (2 * 2))"', "selection": r'"\(.proxies | length)"',
        "nested": r'"\(.proxies[] | select(.port == 443) | .name)"',
        "two": r'"\(strenv(OXIDE_YQ_ID)):\(strenv(OXIDE_YQ_KEY))"',
        "condition": r'"\(if .mode then .port else 0 end)"',
    }.items():
        check("embedded-more-" + name, expression, data=BRANCHES)


def check_codecs(check):
    for name, value in {
        "string": "simple", "unsafe": '''"abc' d$"''', "unicode": '"雪+/%? #"', "numbers": "40",
        "boolean": "true", "null": "null", "empty": '""', "multi": "'a,b :c'",
        "map": "{dns: {enable: true}, name: alpha}", "seq": "[edge, server]",
    }.items():
        for codec in ("@yaml", "@sh", "@base64url", "@base64"):
            check(f"codec-{codec[1:]}-{name}", codec, data=value + "\n")
    for name, expression in {
        "b64-url": '"8J-Yig==" | @base64urld', "b64-url-padded": '"YQ==" | @base64urld',
        "b64-url-short": '"YQ" | @base64urld', "b64-url-error": '"!" | @base64urld',
        "b64-roundtrip": '"😊" | @base64url | @base64urld',
        "yaml-roundtrip": ".proxies | @yaml | @yamld", "json-roundtrip": ".proxies | @json | @jsond",
        "yaml-from": '"a: 1" | @yamld', "json-from": r'"{\"a\": 1}" | @jsond',
        "yaml-other": '"a: 1" | @jsond', "b64-invalid": '"!?" | @base64d',
        "encode-array": "[.mode, .port] | @sh", "json-array": ".rules | @json",
        "sh-array": ".rules[] | @sh", "shell": '"hello world" | @shell', "sh-end": '"hi.10-test" | @sh',
        "sh-quote": '''"single'quote" | @sh''', "line": r'"line 1\nline 2" | @sh',
        "sh-digits": '"123abc_45" | @sh', "sh-dollar": '"a$b" | @sh',
        "url-ids": ".proxies[].name | @base64url", "base64url-to": ".mode | to_base64url",
        "yaml-meta": ".proxies | @yaml | tag", "yaml-list": ".proxies[].name | @yaml",
        "split-chars": '.mode | split("")', "split-empty": '"" | split("")',
        "split-empty-token": '"" | split(",")', "split-multi": '"示例a😊" | split("")',
        "split-repeated": '"a,,b," | split(",")', "split-none": '"test" | split(" ")',
        "missing": 'load_str("absent.yaml")', "missing-yaml": 'load("absent.yaml")',
    }.items():
        check("codec-" + name, expression, data=BRANCHES)
    check("codec-yaml-json", "-oj", "-I0", ".proxies[] | @yaml", data=BRANCHES)
    for name, expr in {
        "url-char": '"😀" | @base64url', "url-invalid": '"8J+Yig==" | @base64urld',
        "url-extra": '"YQ====" | @base64urld', "urls": '"YQ" | @base64d',
        "b64-num": '1 | @base64d', "b64-bool": 'false | @base64urld',
        "uri-int": '42 | @uri', "uri-null": 'null | @urid',
        "uri-d": '"a%2Bb+c" | @urid', "b64-space": '" YQ==" | @base64d',
        "sh-marks": r'"a b% c$d\ne" | @sh', "sh-double": r'"foo\"bar" | @sh',
        "sh-single": '''"it's an 'item'" | @sh''', "sh-back": r'"a\\b" | @sh',
        "yaml-str": '"hello" | @yaml', "yaml-prop": ".mode | @yaml | @yamld",
        "json-sequence": '"[1, 2]" | @jsond', "json-objects": '"{a: 1}" | @jsond',
        "yaml-numbers": '2 | @yamld', "json-mapping": ".proxies[0] | @jsond",
        "yaml-url": r'"---\na: 1\n---\nb: 2" | @yamld',
        "yaml-data": r'"---\na: 1\n---\nb: 2" | @jsond',
    }.items():
        check("codec-extra-" + name, expr, data=BRANCHES)
    check("codec-sh-chars", ".[] | @sh", data="\n".join(f"- 'a{chr(n)}z'" for n in range(32, 127) if n != 39))
    for name, expr in {
        "simple": r'"---\na: 1" | @yamld', "nested": r'"---\na: 1" | @yamld | .a',
        "docs": r'"---\nx\n---\ny" | @yamld', "header": r'"# sample\n---\na: 1" | @yamld',
        "first": r'"a: 1\n---\nb: 2" | @yamld', "string": '"foo" | @yamld',
        "compact": r'"a: 1\n" | @yamld | @yaml', "single": '"x" | @yamld | @yaml',
        "quote": '"123" | @yaml', "render": '".mode" | @yamld | tag',
    }.items():
        check("codec-doc-" + name, expr)
    check("codec-doc-skip", "-N", r'"---\na: 1" | @yamld')
    check("codec-doc-compose", "-oj", "-I0", r'"---\na: 1" | @yamld')
    for name, source in {
        "single": "x", "word": "one", "newline": r"x\n", "quoted": r"\"x\"",
        "true": "true", "num": "123", "many": r"hello\nworld", "unicode": "例",
        "seq": "[a,b]", "json": r"{\"a\": 1}", "multiple": r"a\n---\nb",
    }.items():
        for stage, expr in {
            "encode": '"%s" | @yaml', "again": '"%s" | @yamld | @yaml',
            "json": '"%s" | @yamld | @yaml | @json',
        }.items():
            check(f"codec-scalar-{stage}-{name}", expr % source)
