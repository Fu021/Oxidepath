"""通过文档根节点、变量引用和本地文件更新代理配置。"""

CONFIG = """mode: rule
port: 7890
nodes:
  - {name: first, port: 80, group: test}
  - {name: last, port: 443, group: auto}
groups: [test, auto]
"""

COMMENTS = """# configuration
mode: rule # current
# listener
port: 7890
nodes: # nodes
  - first # name
  - last
# end
"""


def check_roots(check):
    for name, expr in {
        "self": "root",
        "nested": ".nodes[0].port | root | .mode",
        "repeat": ".nodes[].port | root | .port",
        "columns": "[.nodes[].name | root | .mode]",
        "filter": '.nodes[] | select(.port < root.port) | .name',
        "fallback": ".extra // root.port",
        "missing": ".nodes[0].missing | root | .mode",
        "computed": "(.nodes[0].port + 1) | root",
        "scalar": "123 | root",
        "array": "[.nodes[].name] | root",
        "key": ".mode | key | root | .port",
        "as": ".nodes[1] as $n | $n.name | root | .mode",
        "select": ".nodes[] | root | select(.mode == \"rule\") | .port",
        "key-path": ".nodes[] | root | path",
        "metadata": ".nodes[0] | root | [line, column]",
        "path": ".nodes[0] | root.nodes[1].name",
        "copy": ".nodes[].mode = root.mode",
        "read-copy": ".nodes[].mode = (root | .mode)",
        "read-update": ".nodes[].port |= (root | .port)",
        "read-filter": ".nodes[] | select(.port < (root | .port)) | .name",
        "read-root": ".nodes[0] | (root | .groups[1])",
        "adjust": ".nodes[0].name = \"new\" | .nodes[] | root | .nodes[0].name",
        "properties": ".nodes[0].name as $n | $n | [path, key, line, column, (parent | .port)]",
        "as-child": ".nodes[1] as $n | $n.name | [path, (parent | .port)]",
        "as-list": ".nodes as $list | $list[0] | root | .port",
        "as-assign": ".nodes[1] as $n | $n.name = \"copy\" | .nodes[1].name",
        "keys": ".nodes[1].name | key | root | .nodes[0].name",
        "strings": "(.mode + \"!\") | root | .port",
        "after-replace": ".nodes[0] |= . + {\"name\":\"updated\"} | .nodes[0] | root | .nodes[0].name",
        "update": ".nodes[].port |= root.port",
        "increment": ".port = 9010 | .nodes[0] | root | .port",
        "index": ".nodes[] | root.groups[0]",
        "call": ".nodes | root()",
    }.items():
        check("root-" + name, expr, data=CONFIG)
    for name, operation in {
        "name": ".item.name | root | .mode",
        "get": ".item | root | .item.name",
        "di": ".item | root | di",
        "fi": ".item | root | fi",
        "tag": ".item | root | tag",
    }.items():
        multi = "mode: direct\nitem: {name: first}\n---\nmode: rule\nitem: {name: last}\n"
        check("root-doc-" + name, operation, data=multi)
        check("root-all-" + name, "ea", operation, data=multi)


def check_references(check):
    for name, expr in {
        "get": ".port ref $p | $p",
        "original": ".port ref $p | .mode",
        "set": ".port ref $p | $p = 7891",
        "set-read": ".port ref $p | $p = 7891 | .port",
        "compound": ".port ref $p | $p += 1 | .port",
        "pipe": ".port ref $p | $p |= . + 9",
        "path": ".nodes[1] ref $n | $n.port = 8443",
        "deep": ".nodes ref $arr | $arr[0].name = \"test\" | .nodes[0]",
        "update": ".nodes[0] ref $n | $n.name |= upcase | .nodes",
        "multi-change": ".nodes[0] ref $n | $n.port = 443 | $n.name = \"tls\" | $n",
        "next": ".nodes[0] ref $n | .nodes[0].port = 443 | $n.port",
        "opposite": ".nodes[0].port ref $n | .nodes[0].port += 9 | $n",
        "two": ".port ref $p | .mode ref $m | $p = 456 | $m = \"direct\" | [.mode,.port]",
        "other": ".nodes[0] ref $a | .nodes[1] ref $b | $a.name = $b.name",
        "parent": ".nodes[0].port ref $x | $x | parent | .name",
        "location": ".nodes[0].port ref $x | $x | [path, key, line, column]",
        "root": ".nodes[0] ref $x | $x | root | .mode",
        "new": ".extra ref $p | $p = true",
        "new-map": ".dns ref $d | $d.enable = true | $d.listen = \"localhost\"",
        "new-nested": ".dns.enable ref $e | $e = true",
        "append": ".nodes ref $nodes | $nodes += [{\"name\":\"new\"}] | .nodes",
        "del": ".nodes[0] ref $n | del($n.port)",
        "with": ".nodes[1] ref $s | with($s; .port = 80) | .nodes",
        "filter": "(.nodes[] | select(.port == 80)) ref $n | $n.port = 8080",
        "unset": ".missing ref $x | $x",
        "empty-el": "(.nodes[] | select(false)) ref $empty | .port",
        "null-el": "(.nodes[] | select(false)) ref $empty | $empty // 7",
        "write-null": ".nodes[0].extra ref $x | $x=99",
        "new-slot": ".groups[3] ref $x | $x=\"new\"",
        "missing-default": ".nonexistent ref $x | $x // .mode",
        "filter-empty": "(.nodes[] | select(.port == 1)) ref $n | $n",
        "list": ".nodes[].port ref $p | $p",
        "list-set": ".nodes[].port ref $p | $p += 1 | .nodes[].port",
        "list-read": ".nodes[].port ref $p | .mode",
        "list-copy": ".nodes[] ref $p | $p.group = \"test\" | .nodes",
        "chain": ".nodes ref $a | $a[0] ref $b | $b.name = \"changed\" | .nodes",
        "entire": ". ref $root | $root.mode = \"changed\" | .mode",
        "copy": ".port as $p | $p = 11 | .port",
        "copy-from-ref": ".port ref $p | $p as $old | $p = 11 | [$old, .port]",
        "alias": ".port ref $p | .port ref $x | $p = 11 | $x",
        "style": ".mode ref $m | $m style=\"double\"",
        "comment": ".port ref $p | $p line_comment=\"local\"",
        "string": ".port ref $p | \"port=\\($p)\"",
        "syntax": ".nodes ref foo",
        "missing": ".port ref",
        "sibling": ".nodes[0] ref $a | .nodes[1].name = $a.name | .nodes",
        "sibling-related": ".nodes[0] ref $a | .nodes[1].port |= $a.port | .nodes[].port",
        "length": ".nodes[] ref $n | $n.name | length",
        "filter-set": "(.nodes[] | select(.port > 1)) ref $n | $n.port += 10 | .nodes",
        "all-get": ".nodes[] ref $n | [$n.name, $n.port]",
        "shadow": ".nodes[0] ref $n | .nodes[1] ref $n | $n.port",
        "prior": ".port as $n | .nodes[1] ref $v | $v.port = $n",
        "updated-path": ".nodes[0] ref $v | $v.port = 8080 | .mode | $v.port",
        "created": ".extra ref $n | $n.port = 53 | $n.port",
        "array": ".groups[0] ref $g | $g=\"group\" | .groups[0]",
        "computed": "(.port + 1) ref $n | $n",
        "null": ".missing ref $x | $x // 1",
        "count": ".nodes[] ref $n | [$n.name] | length",
        "with-child": ".nodes[] ref $n | $n.name |= upcase | .nodes",
        "by-key": "(.mode | key) ref $key | $key = \"current\"",
    }.items():
        check("reference-" + name, expr, data=CONFIG)
    multi = "port: 80\n---\nport: 443\n"
    for mode in ("e", "ea"):
        check("reference-doc-" + mode, mode, ".port ref $p | $p += 1 | .port", data=multi)
        check("reference-inplace-" + mode, mode, "-i", ".port ref $p | $p += 2", "in.yaml", original=multi)
    for name, expr in {
        "nested": ".nodes[0] ref $n | $n.port=123",
        "parent": ".nodes[0] ref $n | $n.name |= upcase",
        "mode": ".mode ref $m | $m=\"direct\"",
        "comment": ".mode ref $m | $m line_comment=\"active\"",
    }.items():
        check("reference-write-" + name, "-i", expr, "in.yaml", original=CONFIG)

    named = "group: x\nnodes: [{name: a, port: 1}, {name: b, port: 2}]\n"
    docs = named + "---\n" + "group: y\nnodes: [{name: c, port: 3}]\n"
    for name, expr in {
        "names": ".nodes[].name ref $n | $n",
        "subtree": ".nodes[] ref $n | $n.port += 5 | .nodes",
        "aliases": ".nodes[] ref $n | $n.port ref $p | $p += 1 | $n.name = \"edited\" | .nodes",
        "filter": "(.nodes[] | select(.port == 1)) ref $n | $n.port = 7 | .nodes",
        "peer": ".group ref $g | .nodes[] ref $n | $n.group = $g | .nodes",
        "pair": ".nodes[].port ref $p | $p += 1 | [$p, .nodes[0].port]",
        "first": ".nodes[0] ref $n | $n.name |= upcase | .group",
        "items": ".nodes[] | .name ref $name | $name |= upcase",
        "var": ".nodes[] ref $n | [$n.name, .group]",
        "roots": ".nodes[] ref $n | $n | root | .group",
        "rebind": ".nodes[].name ref $n | $n |= upcase | $n",
        "key": ".nodes[] ref $n | $n | key",
        "scope": ".nodes[] ref $n | $n | di",
    }.items():
        check("reference-many-" + name, expr, data=named)
        check("reference-separate-" + name, "e", expr, data=docs)
        check("reference-together-" + name, "ea", expr, data=docs)
    for name, expr in {
        "null": ".port ref $p | $p = 7890",
        "leaf": ".item.port ref $p | $p = 7891",
        "missing": ".absent ref $p | $p = 7892",
        "nested": ".item ref $i | $i.port ref $p | $p = 7890 | $i.name = \"proxy\"",
        "missing-sequence": ".nodes[3] ref $n | $n.name = \"proxy\"",
        "same": ".item ref $a | $a ref $b | $a.port = 1 | $b.id = $a.port",
    }.items():
        check("reference-edit-" + name, "-i", expr, "in.yaml",
              original="port: null\nitem: {port: null}\nnodes: [{name: a}]\n")


def check_list_mapping(check):
    for name, expr in {
        "list": ".nodes | array_to_map",
        "alias": ".nodes | arraytomap",
        "scalar": ".mode | array_to_map",
        "num": ".port | array_to_map",
        "null": ".missing | array_to_map",
        "map": ".nodes[0] | array_to_map",
        "empty": "[] | array_to_map",
        "values": ".nodes[].name | array_to_map",
        "gaps": "[0, false, null, \"\", [null]] | array_to_map",
        "null-map": "{\"keep\":false,\"drop\":null} | array_to_map",
        "nested": "[[1,2], [], null, true] | array_to_map",
        "string": ".groups | array_to_map",
        "keys": ".groups | array_to_map | keys",
        "entries": ".groups | array_to_map | to_entries",
        "tag": ".groups | array_to_map | keys | .[] | tag",
        "index": ".nodes | array_to_map | .[0].port",
        "query": '.nodes | array_to_map | .["1"].name',
        "assign": ".nodes |= array_to_map",
        "sort": ".nodes | sortKeys(.)",
        "deep": ".nodes[] | sortKeys(.)",
        "mixed": ".nodes | sortKeys(..)",
        "sort-short": "sortKeys",
    }.items():
        for fmt in ("y", "j"):
            check("indexed-map-" + name + "-" + fmt, "-o=" + fmt, expr, data=CONFIG)


def check_raised_errors(check):
    for name, expr in {
        "simple": 'error("bad port")',
        "dynamic": "error(.mode)",
        "expr": 'error("unsupported mode: " + .mode)',
        "num": "error(.port)",
        "zero": "error(0)",
        "bool": "error(false)",
        "null": "error(null)",
        "empty": 'error("")',
        "map": "error(.nodes[0])",
        "items": "error(.nodes[].name)",
        "list": "error(.groups)",
        "none": "error(select(false))",
        "unused": 'if .port then .mode else error("missing port") end',
        "if": 'if .invalid then .mode else error("invalid") end',
        "fallback": '.port // error("missing port")',
        "alt": '.missing // error("missing port")',
        "source": '.nodes[0] | error("problem at \\(.name)")',
        "string": 'error("无法读取配置")',
        "invalid": "error",
    }.items():
        check("raise-" + name, expr, data=CONFIG)
    check("raise-inplace", "-i", '.mode = "changed" | error("stop")', "in.yaml", original=CONFIG)


def check_encoded_files(check, directory):
    (directory / "sub.txt").write_text("bW9kZTogcnVsZQo=\n")
    (directory / "port.txt").write_text("Nzg5MA==")
    (directory / "empty.txt").write_text("")
    (directory / "wrong.txt").write_text("invalid base64\n")
    for name, expr in {
        "string": 'load_base64("sub.txt")',
        "alias": 'loadbase64("sub.txt")',
        "type": 'load_base64("sub.txt") | tag',
        "object": 'load_base64("sub.txt") | from_yaml | .mode',
        "number": 'load_base64("port.txt")',
        "tag": 'load_base64("port.txt") | tag',
        "empty": 'load_base64("empty.txt")',
        "invalid": 'load_base64("wrong.txt")',
        "dynamic": 'load_base64(.from)',
        "append": '.body = load_base64("sub.txt")',
        "missing": 'load_base64("missing.txt")',
    }.items():
        for fmt in ("y", "j"):
            check("encoded-file-" + name + "-" + fmt, "-o=" + fmt, expr, data="from: sub.txt\n")
    for name in ("load", "load_str", "load_base64", "loadbase64"):
        check("encoded-file-disabled-" + name, "--security-disable-file-ops", f'{name}("sub.txt")')
        check("encoded-file-missing-" + name, f'{name}("missing.txt")')
    check("encoded-file-disabled-eval", "--security-disable-file-ops", "eval(.expr)",
          data="expr: load_base64(\"sub.txt\")\n")


def check_all_comments(check):
    for name, expr in {
        "recursive": '... comments = ""',
        "values": '.. comments = ""',
        "mode": '.mode comments = ""',
        "all": '. comments = ""',
        "key": '(.port | key) comments = ""',
        "subset": '.nodes[] comments = ""',
        "nonempty": '.mode comments = "comment"',
        "invalid": 'comments = ""',
    }.items():
        check("clear-" + name, expr, data=COMMENTS)
        check("clear-inplace-" + name, "-i", expr, "in.yaml", original=COMMENTS)

    for name, data in {
        "scalar": "a: 1\nb: 2\n# end\n",
        "seq": "- first\n- last\n# end\n",
        "block": "a:\n  b: 1\n  # inner\n# outer\n",
        "list": "a: [1, 2]\n# end\n",
        "document": "a: 1\n\n# document\n",
        "flow": "{a: 1, b: 2}\n# end\n",
    }.items():
        for label, expr in {
            "get": '[...|select(foot_comment != "")|[path,is_key,foot_comment]]',
            "clear": '... comments = ""',
            "roundtrip": '.',
            "value": '.. comments = ""',
        }.items():
            check(f"tail-comments-{name}-{label}", expr, data=data)
    for name, expr in {
        "set": '.a comments = "hello"',
        "get": '.a comments = "hello" | .a | [head_comment,line_comment,foot_comment]',
        "set-key": '(.b|key) foot_comment = "end"',
        "clear": '.a comments = ""',
    }.items():
        check("tail-comments-edit-" + name, expr, data="a: 1\nb: 2\n")


def check_document_indices(check):
    data = ("group: x\nkey: 0\nnodes: [{name: a, port: 1}, {name: b, port: 2}]\n"
            "---\ngroup: y\nkey: 1\nnodes: [{name: c, port: 3}]\n")
    for key, expr in {
        "positive": ".nodes[0].name",
        "negative": ".nodes[-1].name",
        "both": ".nodes[0,1].name",
        "query": ".nodes[.key].name",
        "child": ".nodes[].name",
        "bracket": '.["group"]',
        "null": ".nodes[2] // null",
        "indices": ".nodes[0] | di",
        "number": "0",
        "computed": "(.key + 1)",
        "single": "select(di == 0) | .nodes[0].name",
        "collection": "[.nodes[0].name]",
        "list": ".nodes | .[0].name",
        "collect": "[.nodes[.key].name]",
        "index-file": ".nodes[0].name | fi",
        "var-first": ".nodes[0] as $n | .group",
        "var-name": ".nodes[0] as $n | $n.name",
        "var-key": ".key as $i | .nodes[$i].name",
        "var-summary": ".group as $g | [$g, .group]",
        "var-each": ".nodes[] as $n | $n.name",
        "var-outer": ".group as $g | .nodes[].name",
        "var-inner": ".nodes[] | .name as $n | $n",
        "ref-first": ".nodes[0] ref $n | $n.name",
        "ref-title": ".nodes[] | .name ref $n | $n",
        "ref-path": ".nodes[] | .name ref $n | $n | path",
        "ref-read": ".nodes[] | .name ref $n | $n |= upcase | $n",
        "ref-parent": ".nodes[] | .name ref $n | $n | parent",
        "ref-key": ".nodes[] | .name ref $n | $n | key",
        "ref-root": ".nodes[] | .name ref $n | $n | root | .group",
        "ref-variable": ".nodes[] | .name ref $n | $n.name",
    }.items():
        check("docindex-each-" + key, "e", expr, data=data)
        check("docindex-together-" + key, "ea", expr, data=data)
