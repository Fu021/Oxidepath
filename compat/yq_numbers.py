"""Numeric expressions, scalar presentation and arithmetic edits on disposable YAML files."""

DATA = """mixed-port: 7890 # local
timeout: 4500
delay: 2.5
ratio: 2.00
class: 0x2f
mask: 0o640
level: 04
offset: -2
reserve: null
flag: true
label: "node-"
dport: "8081"
proxies:
  - {name: a, port: 80}
  - {name: b, port: 443}
"""


def check_port_arithmetic(check):
    for field in (
        "mixed-port",
        "delay",
        "ratio",
        "class",
        "mask",
        "level",
        "offset",
        "reserve",
        "flag",
        "label",
        "dport",
        "missing",
    ):
        for op, rhs in (
            ("add", " + 2"),
            ("sub", " - 2"),
            ("mul", " * 2"),
            ("div", " / 2"),
            ("frac", " + 0.5"),
            ("mod", " % 3"),
            ("rem", " % 2.0"),
            ("tag", " | tag"),
        ):
            check(f"math-{field}-{op}", f".{field}{rhs}", data=DATA)
    for left in ("mixed-port", "delay", "flag", "label", "dport", "missing"):
        for right in ("flag", "missing", "reserve", "label", "delay", "dport"):
            for op, sym in (("plus", "+"), ("minus", "-")):
                check(f"math-row-{left}-{op}-{right}", f".{left} {sym} .{right}", data=DATA)
    for op, expr in {
        "add-ports": "(.proxies[].port) += 1000",
        "mult-ports": "(.proxies[].port) *= 2",
        "sub-ports": "(.proxies[].port) -= 10",
        "div-ports": "(.proxies[].port) /= 2",
        "mod-ports": "(.proxies[].port) %= 10",
        "total": ".proxies[].port as $p ireduce (0; . + $p)",
        "average": ".proxies | (.[0].port + .[1].port) / length",
        "all": ".proxies[] | [.name,.port,.port % 10,.port / 10]",
        "sel": ".proxies[] | select(.port % 2 == 0) | .name",
        "sel-label": '.proxies[] | .name + ":" + .port',
        "negative": ".offset - 3",
        "merge-num": ".class *d 2",
        "update-class": ".class += 1",
        "mask": ".mask -= 1",
        "bitstr": '"0x80" | tonumber',
        "fromstr": '"0o644" | tonumber',
        "fl": ".delay * 2",
        "wfrac": ".ratio / .delay",
        "small": "1 / 10000000",
        "big": "999999 * 10000.0",
        "small-exp": ".mixed-port * 0.000001",
        "compact": "4-2",
        "no-space": "2+2",
        "mult": "2*3",
        "mul-neg": "2 * -12",
        "compact-dot": ".timeout/1000",
        "dot-plus": ".mixed-port+2",
        "dot-minus": ".mixed-port-2",
        "precedence": ".mixed-port + 10 * 2",
        "order": "10 - 4 - 2",
        "nested": "(.mixed-port + 10) * 2",
        "tag-prod": "(.delay * 2) | tag",
        "tag-half": "(8 / 2) | tag",
        "tag-fraction": "(1 / 2) | tag",
        "tag-mixed": "(1 + 2.0) | tag",
        "bool": "true + false",
        "round": "3.5 | round",
        "floor": "3.5 | floor",
        "ceil": "3.5 | ceil",
        "hex": "0x2f + 1",
        "oct": "0o750 + 1",
        "pad": "003 + 1",
        "float": "0.25 * 4",
        "eq": "1 == 1.0",
        "eq-str": '1 == "1"',
        "gt-str": '2 > "11"',
        "intval": '"0010" | tonumber',
        "fmt": " .level | tostring",
        "nil-assign": ".missing += 1",
        "int-tags": "[.offset,.class,.mask,.ratio,.level] | map(tag)",
        "int-values": "[.offset,.class,.mask,.ratio,.level]",
        "calc": "[.timeout / 1000, .mixed-port / 3, .delay * 2, .ratio * 3, 3.50 + 1.50]",
        "compare-strings": ".proxies | map(.port | tostring) | sort",
        "compare": '["4",10, 2, 12.0, null, 3] | sort',
        "stringify": "[0x2a,01,1.0,0.1] | map(tostring)",
        "format-mix": '"port:" + .mixed-port',
        "int-string": '.mixed-port + "s"',
        "min": "[10, 9.0, 11, 99] | min",
        "max": "[10, 9.0, 11, 99] | max",
        "reduce": "[1,2,3] | add",
        "units": ".timeout = (.timeout / 1000)",
        "delay": ".delay *= 2",
        "scale": ".ratio *= 2.5",
        "sequence": "[1,2,3] * 2",
        "repeat": '"edge" * 2',
        "concat": "1 + [2,3]",
        "loss": "[1,2,3] - 2",
        "cast-tag": '"2.5" | tonumber | tag',
    }.items():
        check("math-expr-" + op, expr, data=DATA)
        if op in {
            "calc",
            "fl",
            "small",
            "nested",
            "hex",
            "oct",
            "int-values",
            "delay",
            "scale",
            "fmt",
            "update-class",
            "mask",
            "div-ports",
            "units",
            "wfrac",
        }:
            check("math-json-" + op, "-oj", "-I0", expr, data=DATA)
    for key, val in {
        "int": "2",
        "bracketed": "01",
        "under": "1_024",
        "negative": "-042",
        "kilo": "1e3",
        "exp": "1.5e-2",
        "hex": "0x1A",
        "mask": "0644",
        "capital": "0X7A",
        "binary": "0b101",
        "oct": "0o644",
        "frac": "0.0500",
        "str": '"123"',
        "text": "one",
        "real": "-0.5",
    }.items():
        for mode, expr in {
            "add": ".val + 1",
            "times": ".val * 2",
            "val": "[.val,(.val | tag)]",
            "edit": ".val += 1",
            "cast": ".val | tonumber",
            "tostr": ".val | tostring",
        }.items():
            check(f"math-value-{key}-{mode}", expr, data=f"val: {val}\n")


def check_operands(check):
    data = """port: 80 # listen
offset: -2
ratio: 2.5
tag: "node"
enabled: true
explicit: null
class: 0x1a
mask: 0o22
padded: 0644
nodes: [one, two]
group: {port: 42}
"""
    for left_label, a in {
        "int": "4",
        "float": "4.4",
        "null": "null",
        "none": ".absent",
        "empty": "(select(false))",
    }.items():
        for label, b in {"null": "null", "none": ".absent", "empty": "(select(false))", "int": "2"}.items():
            for name, op in {"plus": "+", "sub": "-", "mul": "*", "div": "/", "mod": "%"}.items():
                check(f"nums-{left_label}-{name}-{label}", f"{a} {op} {b}", data=data)
    for op, expr in {
        "sum": "1 + 2 - 3",
        "diff": "1 - 2 + 3",
        "subs": "10 - 3 - 1",
        "quot": "20 / 4 / 2",
        "prod": "20 / 4 * 2",
        "divmul": "10 * 4 / 2",
        "mod": "20 % 3 * 2",
        "order": "20 - 4 / 2 * 3 + 1",
        "mix": "3 + 4 % 2",
        "prec": "4 + 2 / 2",
        "prec2": "8 / 2 + 2",
        "dot": ".port/2",
        "dot-map": ".port/2",
        "dotmod": ".port%2",
        "dotprod": ".port*2",
        "divspace": ".port/ 2",
        "divspace2": ".port /2",
        "fallback": ".port//2",
        "compact-sub": "3-1",
        "compact-factor": "3 -1",
        "compact-neg": "3--1",
        "compact-space": "3- 1",
        "subtract-neg": "3 - -1",
        "float-minus": "2.0-1.5",
        "single": "1.2",
        "plus": "1 + 2 * 2 - 9",
        "hex": "0xff + 10",
        "bighex": "0xAB + 2",
        "hexcap": "0XA3",
        "binary": "0b100",
        "hex-diff": "0x3 - 8",
        "hex-mul": "3 * 0x5",
        "oct-sum": "40 + .mask",
        "neg-hex": ".class - 42",
        "neg-oct": ".mask - 42",
        "hex-oct": ".class + .mask",
        "hex-sum": "3 + .class",
        "hex-int": "2 / .class",
        "floats": "1.5 + .class",
        "decimal": ".padded + 1",
        "octal": ".padded + 0.5",
        "int-plain": ".padded / 2",
        "padded-eq": ".padded == 644",
        "padded-gt": ".padded > 500",
        "spaces": "1_000 + 2",
        "small": "0.00000025 + 0",
        "smallfloat": "0.00003 * 10",
        "big": "500000.0 * 2",
        "bigminus": "999999.0 * 1",
        "scientific": "1.205e-7 + 1",
        "scientific2": "2E9 / 1.0",
        "whole": "5 / 5",
        "modzero": "0 % 3",
        "type-class": "(.class + 1) | tag",
        "scaled": "(.ratio * 2) | tag",
        "equal": "(.ratio * 2) == 5",
        "doubled": "(.ratio * 2) + 2",
        "label": ".tag * 3",
        "labelzero": ".tag * 0",
        "label-left": "3 * .tag",
        "label-decimal": ".tag * 2.0",
        "empty": '"" * 3',
        "bool-string": ".enabled + .tag",
        "int-text": "2 - .tag",
        "none-text": ".absent * .tag",
        "none-quoted": ".absent + .tag",
        "explicit-text": ".explicit - .tag",
        "explicit-map": ".explicit - .group",
        "explicit-null": ".explicit - .explicit",
        "text-mod": ".tag % 4",
        "seq-sub": ".nodes - 1",
        "seq-string": '.nodes - "one"',
        "seq-none": ".nodes - .absent",
        "seq-null": ".nodes - null",
        "map-minus": ".group - .group",
        "map-div": ".group / .port",
        "map-mod": ".group % .port",
        "nil-plus": ".absent + .absent",
        "nil-lt": ".absent < .port",
        "cmp-text": "2 < .tag",
        "cmp-num": ".tag > 4",
        "cmp-bool": ".enabled < false",
        "cmp-flag": ".enabled >= 1",
        "cmp-seq": ".nodes > .port",
        "cmp-text-2": '"two" < "three"',
        "cmp-any": ".port > null",
        "cmp-empty": "null >= null",
        "cmp-float": "2.2 >= 2",
        "sort-empty": "[2,1,null,3] | sort",
        "sort-flag": "[false,true,1,null,0] | sort",
        "sort-plain": '["10", 5, "2", 100, 25] | sort',
        "sort-key": '[{"p": 60},{"k":2},{"p":10}] | sort_by(.p) | .[].p',
        "sort-no": '[{"p": 60},{"p": null},{"p":10}] | sort_by(.p) | .[].p',
        "maximum": "[2,null,7,1] | max",
        "minimum": "[2,null,7,1] | min",
        "first": ".port + 1 | [.,.]",
        "second": "1 + .port | [.,.]",
        "array": "[.port * 2,.port % 5,.port / 8,.port - 4,.port + 1]",
        "textrepeat": ".tag *= 3",
        "repeat-math": ".tag * (1 + 2)",
        "ipath": ".group.port - .enabled",
        "idiv": ".enabled / .group.port",
        "minus-missing": ".absent -= 2",
        "multiply-missing": ".absent *= 2",
        "add-nested": ".group.absent + 3",
        "sub-nested": ".group.absent - 4",
        "list-empty": "[] | .[5] - 2",
        "list-absent": "[null] | .[0] - 2",
        "arithmetic-default": "(.absent // 50) / 2",
        "arithmetic-default2": "(.explicit // 50) / 2",
    }.items():
        if op == "dot-map":
            check("nums-op-" + op, expr, data="port/2: 90\nport: 80\n")
        else:
            check("nums-op-" + op, expr, data=data)
        if op in ("whole", "small", "smallfloat", "big", "bigminus", "divmul", "hex", "type-class", "array", "equal"):
            check("nums-j-" + op, "-oj", "-I0", expr, data=data)
    for key, val in {
        "int": "5",
        "plain": "5.00",
        "exp": "5e2",
        "neg": "-0.5",
        "trunc": "6.",
        "dot": ".5",
        "plus": "+2.1",
        "str": '"5.00"',
        "fixed": "085",
        "sign": "-0.00",
        "case": "5E+02",
        "int-pad": "0644",
        "tag": "!!float 4",
        "small": "0.0000001",
        "large": "1000000.0",
        "int-hex": "0x15",
        "floatgap": "1_200.0",
        "negzero": "-0",
        "decimal": "1e+7",
        "upper": "0XAB",
        "oct": "0O75",
    }.items():
        for mode, expr in {"input": ".v", "int": ".v + 2", "times": ".v * 2", "half": ".v / 2"}.items():
            check("nums-json-" + key + "-" + mode, "-oj", "-I0", expr, data=f"v: {val}\n")

    for label, text in {
        "positive": "0x19",
        "negative": "-0x19",
        "upper": "0X0A",
        "negative-oct": "-0o17",
        "upper-oct": "0O41",
        "gap": "0xFF_08",
        "str": '"aa"',
        "blank": "null",
        "flag": "false",
        "empty": "[]",
        "number": "0.4",
    }.items():
        for op, expr in {
            "add": ".v + 2",
            "sub": ".v - 16",
            "mul": ".v * 3",
            "div": ".v / 2",
            "mod": ".v % 2",
            "gt": ".v > 1",
            "le": ".v <= 1",
            "sum": "3 + .v",
            "prod": "3 * .v",
        }.items():
            check(f"nums-data-{label}-{op}", expr, data=f"v: {text}\n")
    for label, text in {
        "ip": "10.0.0.1",
        "user": "foo",
        "plain": "2",
        "float": "2.5",
        "bool": "true",
        "label": '"name"',
    }.items():
        for op, expr in {
            "add": "[.v + 2]",
            "mul": "[.v * 2]",
            "sub": "[.v - 1]",
            "div": "[.v / 2]",
            "mod": "[.v % 3]",
            "style": "(.v * 2) | style",
            "tag": "(.v + 2) | tag",
            "reverse": "[2 + .v]",
        }.items():
            check(f"nums-detail-{label}-{op}", expr, data=f"# head\nv: {text} # original\ndone: true\n")
    for label, expr in {
        "port-ratio": ".port + .ratio",
        "multiply-low": "10 - 4 + 2 - 3",
        "prio1": "10 - 5 + 2",
        "prio2": "10 - 5 - 2 + 1",
        "prio3": "24 / 6 * 2",
        "prio4": "24 * 6 / 2",
        "prio5": "24 % 7 * 2",
        "prio6": "23 / 4 % 2",
        "prio7": "5 * 4 % 3",
        "prio8": "7 + 4 % 2",
        "prio9": "2 * 3 + 4 * 2",
        "prio10": "2 % 3 + 2",
        "prio11": "20 % 7 % 3",
        "modneg": "9 % -4",
        "floatmod": "2.8 % 1.1",
        "sub-hex": "0xA - 0xF",
        "hex-upper": "0XFF + 10",
        "hex-first": "0x10 / 2",
        "hex-underscore": "0xA_0 + 6",
        "hex-low": "0xfF + 0xFf",
        "string-times": '"a" * 0x2',
        "emptystr-times": '"" * 0',
        "nul-times": 'null * "name"',
        "zero": "0.5 - 0.5",
        "floatpow": "1e9 + 3",
        "exp": "1.0e3 + 1",
        "mantissa": "1E9 + 2",
        "floatword": "3.5e-3 + 1",
        "glued": ".port% 10",
        "slash": ".port/one",
        "hash": ".port+1",
        "nonnumeric": "5 - .enabled",
        "prod-note": "[.port * 2]",
        "plus-note": "[.port + 2]",
        "sub-note": "[.port - 2]",
        "mod-note": "[.port % 2]",
        "divide-note": "[.port / 2]",
        "add-after": "[1 + .port]",
        "multiply-left": "[3 * .port]",
        "mix-missing": "[.port + .absent]",
        "str-repetition": '["node" * 3]',
        "float-str": "(2.0 * 2) | tostring",
        "csv": '[.port, (.port - 3), .port] | join(",")',
        "list-value": "[1,2,2] - [2]",
        "divide-label": ".port / .tag",
        "absent-lt": "3 < .missing",
        "truth": "null < 1",
        "ne-null": "1 > null",
        "seq-mod": "[1] % 3",
        "nil-nil": "null - null",
        "subtract-map": "4 - .group",
        "null-times": "0 * null",
        "map-mul": "{} * 3",
        "nil-col": "[.absent + .absent]",
        "nil-quote": "[null + .absent]",
        "select-int": ".port | select(. < 81)",
        "select-str": '.port | select(. > "2")',
        "update-missing": ".new += .missing",
        "times-flag": ".flag *= 3",
    }.items():
        check("nums-extra-" + label, expr, data=data)


def check_numeric_output(check):
    for name, expr in {
        "neg": "-2 * 4",
        "negative-hex": "-0xa",
        "negative-hex-plus": "-0xa + 2",
        "mod": "-3.7 % 2",
        "negmod": "-9 % 4",
        "negfloat": "-0.00 * 2",
        "zeros": "[.port, (.port / 2), (.port * 0), (-0.5 * 0)]",
        "plus": "2 + 3 * 3 - 5",
        "zero": "1 / 10000000",
        "hex": "0x2A",
        "sum": "8 / 2 / 2",
        "pad": "[.v, (.v | tag), (.v + 1), .port]",
    }.items():
        for fm, opts in (("y", []), ("j", ["-oj", "-I0"])):
            check(f"numval-signed-{fm}-{name}", *opts, "--expression", expr, data="port: -0\nv: 0644\n")
    for name, expr in {
        "flag-first": "[true, 1, false, null, 0]",
        "composite": '[true, null, 8, 3, "3", false]',
        "scalar": '["z", 4, true, false, 6, null, "a"]',
        "both": '[100, 3, "26", "7", "0"]',
        "types": '[4, 2, "10", "3", "20", 12]',
        "flags": "[true, false, true, false]",
        "string-first": '["foo",false,true]',
        "flag-null": "[null, true, false, null]",
        "null-first": "[null, 2, 1, null]",
        "num-first": "[2,3,null,1,10]",
        "hex": "[0x1a, 19, 26, 33, 23]",
        "padded": "[088, 10, 70, 074, 04, 60]",
        "list": "[[2],null,[3],[1]]",
        "maps": '[{"k": 3}, {"k": 1}, null]',
        "strings": '["a", "c", "b", ""]',
        "case": '["1","10","3","2"]',
    }.items():
        check("numval-sort-" + name, expr + " | sort", data="")
    for name, expr in {
        "left": "[] + 2",
        "prepend": "[3] + 2",
        "pair": "[3] + [2]",
        "empty-seq": "[] + [1, 2]",
        "flow-seq": ".nodes + [1,2]",
        "flow-item": ".nodes + 2",
        "empty-flow": ".empty + 3",
        "empty-two": ".empty + [1,2]",
        "empty-plus": ".empty + .nodes",
        "empty-nil": ".empty + null",
        "seq-scalar": '[4] + "end"',
        "seq-null": "[2] + null",
        "empty-str": '"a" * 0',
        "string-right": "[2 * .tag]",
        "string-left": "[.tag * 2]",
        "sum-str": "[.tag + 2]",
        "sum-quoted": '["foo" + "bar"]',
        "sum-int": "[.port + .tag]",
        "join": "[2 + .tag]",
        "addnote": '[(.tag + "!") | line_comment]',
        "multiply": "(.tag * 2) | style",
        "derived": "(.port + 1) | line_comment",
        "outer-held": "[.port - 1]",
        "extend": ".port + .missing",
        "json-pretty": "[.port, .delay,.ratio, (.ratio * 2), (.port / 2)]",
    }.items():
        check(
            "numval-copy-" + name,
            expr,
            data='tag: "edge" # set\nnodes: [a,b]\nempty: []\nport: 80 # listen\ndelay: 1e+5\nratio: 2.00\n',
        )
    for label, v in {
        "upperbin": "0B11",
        "bin": "0b101",
        "upperoctal": "0O64",
        "octal": "0o64",
        "hex": "0x22",
        "pad": "090",
        "normal": "0",
        "neg": "-0",
        "zerofloat": "-0.0",
        "plus": "+1.00",
        "nonint": "3.",
        "leading": ".050",
        "trail": "03.50",
        "frac": "-3.1e+3",
        "signed": "-0x22",
        "underscore": "3_000.5",
        "integer": "1_000",
        "old": "0644",
        "high": "1e7",
        "real": "3.500",
    }.items():
        for name, expr in {"plain": ".v", "next": ".v + 1", "mul": ".v * 0", "div": ".v / 2", "nested": "."}.items():
            check("numval-json-" + label + "-" + name, "-oj", "-I0", expr, data=f"v: {v}\n")
    for name, expr in {
        "loop": "(.proxies[].port) += 100",
        "times": "(.proxies[].port) *= 3",
        "minus": "(.proxies[].port) -= 42",
        "quot": "(.proxies[].port) |= . / 2",
        "port": ".mixed-port += 1",
        "shift": ".mixed-port = (.mixed-port + 10 * 2)",
        "ratio": ".ratio *= 2",
        "ratio-one": ".ratio += 0.5",
        "ico": ".mark += 3",
        "tagged": ".name *= 3",
        "missing": ".unknown += 5",
        "null": ".other -= 1",
        "together": ".delay -= 250 | .ratio *= 3 | .mark += 1",
    }.items():
        check(
            "numval-write-" + name,
            "-i",
            expr,
            "in.yaml",
            original='mixed-port: 7890 # local\nname: "edge"\nproxies: [{port: 80}, {port: 443}]\ndelay: 1250\nratio: 1.2\nother: null\nmark: 0x20\n',
        )


def check_precision(check):
    values = {
        "even": "140737488355328.125",
        "odd": "140737488355328.375",
        "neg": "-140737488355328.125",
        "smaller": "-0.000019073486328125",
        "zeros": "0.000100",
        "large": "1000000.00",
        "small": "5e-324",
        "max": "1.7976931348623157e+308",
        "exp": "-3.777E+12",
        "separators": "50_000.0",
        "point": ".125",
        "short": "1.",
        "plus": "+234.500",
        "plus-exp": "+1.2e-09",
        "minus": "-0.0",
        "minus-zero": "-0",
        "minus-pad": "-0644",
        "pad": "00.234",
        "negh": "-0x10",
        "negeo": "-0o70",
        "giant": "9007199254740993",
        "low": "3.141592653589793",
    }
    for name, v in values.items():
        source = f"timeout: {v}\n"
        for part, expr in {
            "mul": ".timeout * 1",
            "half": ".timeout / 2",
            "tag": ".timeout | tag",
            "text": ".timeout | tostring",
            "as-int": ".timeout | to_number",
            "compare": ".timeout > 1",
            "eq": ".timeout == 1",
        }.items():
            check(f"precision-{name}-{part}", expr, data=source)
        for part, expr in {"json": ".", "quot": ".timeout / 2", "scaled": ".timeout * 1"}.items():
            check(f"precision-{name}-{part}", "-oj", "-I0", expr, data=source)
    for name, v in {
        **values,
        "hex": "0x30",
        "decimal": "0644",
        "octal": "0o640",
        "binary": "0b101",
        "separated": "1_000",
    }.items():
        for part, expr in {
            "value": ".v | tonumber",
            "next": "(.v | tonumber) + 1",
            "kind": ".v | tonumber | tag",
        }.items():
            check(f"numparse-{name}-{part}", expr, data=f'v: "{v}"\n')
    for name, expr in {
        "even": "1125899906842625 / 8",
        "upper": "1125899906842627 / 8",
        "lower": "1125899906842623 / 8",
        "short": "5 / 1000000000",
        "negative": "(0 - 1125899906842625) / 8",
        "scale": "1.23 * 1000000",
    }.items():
        check(f"precision-division-{name}", expr, data="a: 1\n")
        check(
            f"precision-edit-{name}",
            "-i",
            f".timeout = ({expr})",
            "in.yaml",
            data="",
            original="timeout: 30 # seconds\n",
        )


def check_fallback(check):
    vals = {
        "exp": "+1.2e-9",
        "tiny": "+1e-21",
        "edge": "+5e-324",
        "large": "+1.2345e+23",
        "int": "+1e6",
        "even": "+140737488355328.125",
        "pad": "00.4e-8",
        "padint": "00090",
        "zero": "-00.0",
        "point": "-.7",
        "trail": "30.",
        "exp-point": "-.25e-8",
        "precise": "1_000.001_000",
        "padded-decimal": "00.2340",
        "bin": "0b101",
        "plus-bin": "+0b0110",
        "neg-bin": "-0b10",
        "hex": "0x70",
        "octal": "0o22",
        "legacy": "0070",
        "overflow": "9223372036854775808",
        "negative": "-9223372036854775809",
        "zero-hex": "-0x000",
        "zero-oct": "0o00",
        "neg": "-1.0e+20",
        "partial": "2.e3",
        "lower": "1E-6",
        "max": "1.80e308",
    }
    for label, value in vals.items():
        check("fallback-" + label + "-json", "-oj", "-I0", ".", data="rate: " + value + "\n")
        check("fallback-" + label + "-cast", ".rate | tonumber | [., tag]", data=f'rate: "{value}"\n')
        check("fallback-" + label + "-typed", ".rate | tonumber | [., tag]", data=f"rate: {value}\n")
        check("fallback-" + label + "-add", ".rate + 1", data=f"rate: {value}\n")


def check_numbers(check):
    check_port_arithmetic(check)
    check_operands(check)
    check_numeric_output(check)
    check_precision(check)
    check_fallback(check)
