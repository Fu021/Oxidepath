"""排序、按字段分组、去重和映射。包含多键、别名、原始数字拼写及空集合。"""


def check_order(check):
    for label, items in {
        "scalars": "[10, 9, 8, 10, 2, 3]",
        "exponents": "[9.5, 2, 2.0, 2.00, 2e+0, -1.0, 0.3]",
        "mask": "[0x20, 31, 0o40, 32, 010, 10, 9]",
        "bool": "[TRUE, true, false, False, TRUE]",
        "nulls": '[null, ~, NULL, "", null, "null"]',
        "mixed": '[Z, 10, "2", 1, "11", "0", "Z", 2, "10", 3, 20]',
        "special": '[true, 2, "true", "False", false, null, "null", "", ~, 1, "1", ""]',
        "equal": '[2, "2", 2.0, "2.0", "2", 2, true, "true"]',
        "decimal": "[3.0, 3, 10.5, 1, 10, 0.5, 0, -1, 3, 0.50]",
        "names": '[node-10, node-2, Node-10, node-2, "node-2", 🇭🇰, 欧洲, 香港]',
        "dates": '[2024-01-01, 2022-01-01, "2024-01-01", 2024-01-01]',
        "series": "[[2, 1], [1], [2, 1], [], [1, 2]]",
        "maps": "[{name: v1, type: http}, {name: v2}, {type: http, name: v1}, {name: v2}]",
        "sets": "[{key: 2}, [1], x, {}, [], null, 5, {key: 2}, [1]]",
        "tags": "[!a node, !b node, node, 'node', !!str node]",
        "alias": "[&x node, *x, *x, node]",
        "merge": "[&a {k: 1}, *a, {k: 1}, {<<: *a}]",
        "empty": "[]",
        "object": "{beta: two, alpha: one, middle: zero}",
        "null": "null",
        "scalar": "node",
    }.items():
        for op, expr in {
            "sort": "sort",
            "unique": "unique",
            "reverse": "reverse",
            "by": "sort_by(.)",
            "distinct": "unique_by(.)",
            "groups": "group_by(.)",
            "size": "group_by(.) | map(length)",
            "ordered": "unique | sort",
            "present": "sort | reverse | .[0]",
        }.items():
            check(f"ordering-{label}-{op}", f".nodes | {expr}", data=f"nodes: {items}\n")
    for label, items in {
        "ports": "[{name: c, port: 1080}, {name: a, port: 80}, {name: d, port: 80}, {name: b, port: 1080}]",
        "mixed": '[{name: a, port: 80}, {name: b, port: "80"}, {name: c, port: 80.0}, {name: d, port: 8080}, {name: e, port: 88}]',
        "missing": '[{name: a}, {name: b, port: null}, {name: c, port: 443}, {name: d}, {name: e, port: ""}, {name: f, port: 80}]',
        "optional": '[{name: a, port: true}, {name: b, port: false}, {name: c, port: "true"}, {name: d, port: true}]',
        "struct": "[{name: a, port: {a: 1}}, {name: b, port: {a: 2}}, {name: c, port: [1, 2]}, {name: d, port: [1, 2]}]",
        "inline": "{cn: {name: b, port: 88}, eu: {name: a, port: 81}, us: {name: c, port: 88}}",
    }.items():
        for op in ("sort_by", "unique_by", "group_by"):
            for field, expr in {
                "port": ".port",
                "default": ".port // 1",
                "txt": ".port | tostring",
                "multi": ".port, .name",
                "rev": ".port, .name | downcase",
                "sequence": "[.port, .name]",
                "all": ".*",
                "empty": "select(false)",
                "special": 'select(.name == "a") | .port',
            }.items():
                tail = " | map(map(.name))" if op == "group_by" else " | map(.name)"
                check(f"ordering-{label}-{op}-{field}", f".proxies | {op}({expr}){tail}", data=f"proxies: {items}\n")


def check_sort_keys(check):
    sources = {
        "flow": "items: [{name: z, n: 2}, {name: a, n: 1}, {name: b, n: 2}]\n",
        "block": "items:\n  - name: z\n    n: 2\n  - name: a\n    n: 1\n  - name: b\n    n: 2\n",
        "map": "items:\n  z: {name: x, n: 1}\n  x: {name: y, n: 2}\n  y: {name: z, n: 0}\n",
        "inline": "items: {z: {name: x, n: 1}, x: {name: y, n: 2}, y: {name: z, n: 0}}\n",
        "omitted": "items: [{name: b}, {name: a, n: null}, {name: c, n: 1}, {name: d}, {name: e, n: 1}]\n",
    }
    for name, data in sources.items():
        for label, expr in {
            "map": "map(.name)",
            "mapkey": "map(key)",
            "mapnum": "map(.n)",
            "mapall": "map(.name, .n)",
            "sort": "sort",
            "by": "sort_by(.)",
            "bykey": "sort_by(key)",
            "bynum": "sort_by(.n)",
            "byname": "sort_by(.name)",
            "filter": "sort_by(select(.n == 1) | .name)",
            "many": "sort_by(.n, .name)",
            "named": "sort_by(.name) | map(.n)",
            "keys": "sort_by(.n) | keys",
            "byboth": "sort_by(.n, .name) | map(.name)",
            "bytext": "sort_by(.n | tostring) | map(.name)",
            "mapentries": "to_entries | sort_by(.value.n) | from_entries",
            "kind": "sort_by(.n) | kind",
            "first": "sort_by(.n) | .[0]",
            "desc": "sort_by(.n) | reverse",
            "names": "sort_by(.n) | .[].name",
        }.items():
            check(f"bykey-{name}-{label}", f".items | {expr}", data=data)
    for kind, src in {
        "missing": '[{}, {n: null}, {n: "null"}, {n: ""}, {n: ~}, {n: a}, {n: 1}, {n: "1"}, {n: [a]}]',
        "flow": "[{n: {a: 1}}, {n: {b: 2}}, {n: {a: 1}}, {n: [1]}, {n: [2]}, {n: [1]}]",
        "text": '["[a]", [a], "{}", {}, "", ~, null, "null", "!a", !b x, x]',
        "bool": '[false, "true", "False", TRUE, 0, "0", "false", False]',
        "blank": '[null, ~, "", "null", [], {}, null]',
        "strings": '["2", 1, 6, 2, 11, 10, "1", "0"]',
        "many": "[{}, {n: [2]}, {n: [1, 2]}, {n: [1, 20]}, {n: [2, 1]}, {n: [2, 3]}, {n: [1]}, {n: []}]",
    }.items():
        for label, expr in {
            "plain": "unique",
            "same": "unique_by(.)",
            "group": "group_by(.)",
            "order": "sort",
            "key": "unique_by(.n)",
            "groupkey": "group_by(.n)",
            "orderkey": "sort_by(.n)",
            "select": "unique_by(select(false))",
            "filter": "group_by(select(false))",
            "seq": "sort_by(.n[])",
            "entries": "sort_by(.n, .)",
        }.items():
            check(f"distinct-{kind}-{label}", f".values | {expr}", data="values: " + src + "\n")


def check_empty_and_aliases(check):
    for name, src in {
        "proxy": "proxies: [{name: c, type: http, port: 8000}, {name: a, type: socks5, port: 4000}, {name: a, type: http, port: 4000}]\n",
        "empty": "proxies: []\n",
        "empty-map": "proxies: {}\n",
        "missing": "mode: rule\n",
        "null": "proxies: null\n",
        "one": "proxies: [{name: only, type: socks5, port: 1080}]\n",
        "omitted": "proxies: [{name: b, port: 0}, {name: z}, {name: a, port: null}, {name: d, port: 0}]\n",
    }.items():
        for label, op in {
            "map": "map(.name)",
            "collect": "map([.name])",
            "all": "map(.name,.port)",
            "joined": 'map(.name + ":" + (.port|tostring))',
            "pick": 'map(select(.name == "a"))',
            "first": "map(first)",
            "lit": "map(2)",
            "names": "map(.name | upcase)",
            "sort": "sort",
            "order": "sort_by(.port, .name)",
            "desc": "sort_by(.port) | reverse",
            "unique": "unique_by(.name)",
            "group": "group_by(.port)",
            "sortpath": "sort_by(.port) | path",
            "distinctpath": "unique_by(.port) | path",
            "grouppath": "group_by(.name) | path",
            "sortmissing": "sort_by(.absent)",
            "mapmissing": "map(.absent)",
            "mapkey": "map(key)",
        }.items():
            check(f"keyseq-{name}-{label}", f".proxies | {op}", data=src)
    for name, vals in {
        "x": "[&x node, *x, x, '*x', *x, node]",
        "z": "[&z {k: 1}, *z, z, '*z', {k: 1}]",
        "blank": "[null, '', null, {}, [], {k: 1}, [1], '~', ~]",
        "seq": "[[1], '[1]', '[1]\\n', [], '[]', [1]]",
        "values": "[false, TRUE, 1, '1', f, 'true', 1.0, +1, \"1.0\", True]",
        "end": "[{k: []}, {k: [2]}, {k: [1, 2]}, {k: [1]}, {k: [1, 1]}, {}]",
        "pairs": "[{k: 1, l: 9}, {k: 1, l: 8}, {k: 2, l: 8}, {k: 2, l: 9}, {k: 0, l: 0}]",
    }.items():
        for label, op in {
            "sort": "sort",
            "order": "sort_by(.k, .l)",
            "long": "sort_by(.k[])",
            "unique": "unique",
            "ukey": "unique_by(.k, .l)",
            "u": "unique_by(.)",
            "group": "group_by(.)",
            "gkey": "group_by(.k, .l)",
            "reverse": "reverse | sort",
        }.items():
            check(f"sortkey-{name}-{label}", f".items | {op}", data="items: " + vals + "\n")


def check_collections(check):
    check_order(check)
    check_sort_keys(check)
    check_empty_and_aliases(check)
