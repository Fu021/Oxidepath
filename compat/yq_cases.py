"""Use the pinned command line processor on local, disposable configuration files."""

import os
import re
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

# Preserve the edited comments on block values, avoid logging the input on
# type errors and keep nested substitutions literal. Check the whole document.
_OUTPUT = CONFIG.replace("rule  # current", "rule # current")
YQ_DEVIATIONS = {
    "yq-comment-map": [0, _OUTPUT.replace("\ndns:", "\ndns: # dns data"), ""],
    "yq-comment-map-foot": [0, _OUTPUT.replace("\nproxies:", "\n\n# dns data\nproxies:"), ""],
    "yq-yaml-last": [0, _OUTPUT.replace("\nrules:", "\nrules: # last!"), ""],
    "yq-yaml-block-foot": [0, _OUTPUT.replace("\nproxy-groups:", "\n\n# end nodes\nproxy-groups:"), ""],
    "yq-env-num": [1, "", "Error: cannot substitute with !!int, can only substitute strings. "
                          "Hint: Most often you'll want to use '|=' over '=' for this operation\n"],
    "yq-env-nested-default": [0, "${OXIDE_YQ_KEY}\n", ""],
}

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

    # Dynamic keys, paths, merge flags, filters and string conversions.
    "key-proxy": '.proxies[0]["name"]',
    "key-list": '.["mixed-port", "mode"]',
    "key-env": '.[strenv(OXIDE_YQ_KEY)]',
    "key-env-nested": '.dns[strenv(OXIDE_YQ_NS)]',
    "key-env-update": '.[strenv(OXIDE_YQ_KEY)] = "global"',
    "key-env-create": '.proxy-providers[strenv(OXIDE_YQ_KEY)].type = "http"',
    "key-env-item": '.proxies[env(OXIDE_YQ_ID)].name',
    "key-env-string": '.proxies[strenv(OXIDE_YQ_ID)].name',
    "key-env-minus": '.proxies[env(OXIDE_YQ_MINUS)].name',
    "key-env-concat": '.["mi" + "xed-port"]',
    "key-var": '"mode" as $key | .[$key]',
    "key-var-edit": '"mode" as $k | .[$k] = "direct"',
    "key-var-index": '1 as $i | .proxies[$i].name',
    "key-var-loop": '["mode", "mixed-port"][] as $k | .[$k]',
    "key-local": '.proxies[.proxies | length - 1].name',
    "key-identity": '.dns[. | keys | .[0]]',
    "key-each": '.dns[. | keys | .[]]',
    "key-union": '.proxies[1,0].name',
    "key-union-update": '(.proxies[1,0].tls) = true',
    "key-negative": '.proxies[-2].name',
    "key-number": '.dns[1]',
    "key-missing": '.[strenv(OXIDE_YQ_EMPTY)]',
    "key-missing-int": '.proxies[env(OXIDE_YQ_BIG)].name',
    "slice": '.proxies[0:1]',
    "slice-negative": '.proxies[-1:]',
    "subsequence": '.proxies | .[0], .[1] | .name',
    "pick": 'pick(["mixed-port","proxies"])',
    "omit": 'omit(["proxies","proxy-groups"])',
    "array-pick": '.proxies | pick([1])',
    "array-omit": '.proxies | omit([0])',
    "all": '[true, false] | all',
    "any": '[true, false] | any',
    "all-c": '.proxies | all_c(has("name"))',
    "any-c": '.proxies | any_c(.type == "direct")',
    "any-missing": '.proxies | any_c(.port > 5000)',
    "first": '.proxies | first',
    "last": '.proxies | last',
    "first-filter": 'first(.proxies[] | select(.port != null)).name',
    "extra-filter": '.proxies | filter(.type == "ss")',
    "group": '.proxies | group_by(.type)',
    "flatten": '[.proxies, .proxies] | flatten | length',
    "flatten-one": '[1, [2, [3]], 4] | flatten(1)',
    "parent": '.proxies[0].type | parent | .name',
    "parent-filter": '.proxies[].type | select(. == "ss") | parent.name',
    "parent-index": '.proxies[0].type | parent | key',
    "assign-parent": '(.proxies[].type | select(. == "ss") | parent.port) = 1234',
    "path-select": '.. | select(has("type")) | .name',
    "key-select": '.dns | to_entries[] | select(.key == "enable").value',
    "sequence-select": '.proxies | map(select(.type == "ss"))',
    "proxy-edit": '(.proxies[] | select(.type == "ss")) += {"udp": true, "tls": true}',
    "only-existing": '(.proxies[] | select(has("port")).port) += 1',
    "provider-edit": '.proxy-providers."test".type = "http" | .proxy-providers.test.url = "https://example.test/sub"',
    "rule-prepend": '.rules = ["DOMAIN,example.test,DIRECT"] + .rules',
    "remove-rule": '.rules -= ["MATCH,DIRECT"]',
    "remove-many": 'del(.proxies[], .rules[])',
    "rename": '.proxies[].name |= "test-" + .',
    "regex-list": '.proxies[] | select(.name | test("(?i)^A")) | .name',
    "regex-flag": '.proxies[] | select(.name | test("^A"; "i")) | .name',
    "regex-capture": '.rules[] | capture("^(?P<kind>[^,]+),(?P<policy>.+)$")',
    "regex-match": '.rules[] | match("[A-Z]+")',
    "regex-replace": '.rules[] | sub("^(.+),(.+)$"; "$2:$1")',
    "envsubst": '"abc-${OXIDE_YQ_KEY}" | envsubst',
    "starts": '.rules[] | startswith("MATCH,")',
    "ends": '.rules[] | endswith(",DIRECT")',
    "prefix": '.rules[] | ltrimstr("MATCH,")',
    "suffix": '.rules[] | rtrimstr(",DIRECT")',
    "array-contains": '.proxy-groups[0].proxies | contains(["alpha"])',
    "node-names": '.proxy-groups[].proxies += ["DIRECT"]',
    "array-append": '.proxies += [{"name":"new","type":"direct"}]',
    "merge-array": '.proxies *d [{"udp": true}]',
    "comments": '.mode | line_comment',
    "style": '.proxies[1] | style',
    "quoted-style": '.mode style="double"',
    "keys-delete": 'del(.["dns","proxies"])',
    "delete-predicate": 'del(.proxies[] | select(.type != "ss"))',
    "json-object": '.proxies | map({.name: .type}) | .[]',
    "structured": '.proxies[] | {"name":.name, "port":(.port // 443)}',
    "string-null": '.proxies[1].port | tostring',
    "type-select": '.proxies[] | select(.port | type == "!!int").name',
    "json-rules": '.rules | @csv',
    "json-names": '[.proxies[].name] | @tsv',
    "urlencode": '"hello 世界/a" | @uri',
    "flatten-groups": '[.proxy-groups[].proxies] | flatten | unique',

    # Index bounds, parent paths, deletion order, styles and comments.
    "array-oob": '.proxies[-3].type',
    "string-key": '.proxies["1"].name',
    "strings": '.proxies["0","1"].name',
    "bracket-key-scope": '.proxies | .[length - 1].name',
    "index-kin": '.proxies[. | length - 1].name',
    "range-key": '.proxies[0,1] | path',
    "key-range2": '.dns.nameserver[0,1]',
    "union-repeat": '.proxies[0,0].type',
    "union-missing": '.proxies[0,5].name',
    "multi-fold": '.proxies[] | .["name","type"]',
    "key-multi-env": '.proxies[] | .[strenv(OXIDE_YQ_KEY)]',
    "array-string": '.proxies["name"]',
    "union-seq": '.proxies[[0,1]].name',
    "array-map": '.[["mode","rules"]]',
    "slice-both": '.proxies[:]',
    "slice-early": '.proxies[:-1]',
    "slice-null": '.proxies[1:1]',
    "slice-oob": '.proxies[0:10]',
    "slice-neg": '.proxies[-5:1]',
    "slice-backward": '.proxies[1:0]',
    "slice-style": '.dns.nameserver[:1]',
    "slice-string": '.mode[0:2]',
    "slice-obj": '.dns[0:2]',
    "slice-var": '1 as $i | .proxies[0:$i]',
    "slice-pipe": '.proxies | .[0:1] | .[].name',
    "slice-expr": '.proxies[0:1 + 1] | length',
    "slice-edit": '.proxies[0:1] = []',
    "slice-closed": '.proxies[-2:-1]',
    "pick-order": 'pick(["mode","mixed-port"])',
    "pick-empty": 'pick([])',
    "omit-empty": 'omit([])',
    "pick-missing": 'pick(["nothing","mode"])',
    "omit-missing": 'omit(["nothing"]) | keys',
    "pick-one": '.dns | pick(["enable"])',
    "pick-dup": '.dns | pick(["enable","enable"])',
    "pick-map-mixed": '.dns | pick(["nameserver", "enable"])',
    "pick-scalar": '.mode | pick(["mode"])',
    "slice-pick-out": '.proxies | pick([7])',
    "pick-duplicate-index": '.proxies | pick([1,0,1])',
    "pick-negative": '.proxies | pick([-1])',
    "omit-range": '.proxies | omit([0,1])',
    "omit-negative": '.proxies | omit([-1])',
    "filter-map": '.dns | filter(. == true)',
    "filter-array": '.dns.nameserver | filter(. == "1.1.1.1")',
    "all-value": '[1, 0, null] | all',
    "any-value": '[1, 0, null] | any',
    "all-empty": '[] | all',
    "any-empty": '[] | any',
    "all-scalar": '.mode | all',
    "any-map": '.dns | any',
    "all-map": '.dns | all_c(. != null)',
    "all-missing": '.proxies | all_c(.port)',
    "any-number": '.proxies | any_c(.port)',
    "flatten-scalar": '.mode | flatten',
    "flatten-v": '["outer", ["one", ["inner"]]] | flatten(0)',
    "flatten-n": '["outer", ["one", ["inner"]]] | flatten(-1)',
    "flatten-map": '.dns | flatten',
    "flatten-null": '[1,null,2] | flatten',
    "group-order": '[{"n":2,"v":3},{"n":1,"v":2},{"n":2,"v":1}] | group_by(.n)',
    "group-missing": '.proxies | group_by(.port)',
    "parent-root": 'parent',
    "parent-none": 'parent(2)',
    "parent-2": '.proxies[1].name | parent(2) | length',
    "parent-0": '.proxies[1].name | parent(0)',
    "paren-update": '.proxies | (.[0].type | parent.port) = 999',
    "parent-path": '.proxies[].name | parent | path',
    "key-edit": '(.proxies[].type | parent.name) |= . + "-A"',
    "parent-top": '.mode | parent | keys',
    "merge-deep": '.dns *d {"nameserver": ["127.0.0.2"]}',
    "merge-seq": '[1] *d [2,3]',
    "merge-more": '[{"a":1},{"b":2}] *d [{"c":3},{"b":4},{"d":5}]',
    "group-quoted": '.dns.nameserver | group_by(.)',
    "array-omit-flow": '.dns.nameserver | omit([1])',
    "array-pick-flow": '.dns.nameserver | pick([0])',
    "parent-window": '.proxies[].type | parent(2) | length',
    "key-entry": '.proxies[] | .type as $k | .[$k]',
    "flag-inherit": '.allow-lan | tostring | type',
    "flag-number": '.mixed-port | tostring | type',
    "prefix-null": '.missing | startswith("foo")',
    "prefix-array": '.proxies | startswith("foo")',
    "regex-test-flag": '.mode | test("ul"; "g")',
    "regex-capture-none": '.mode | capture("abc")',
    "match-capture": '.mode | match("(?P<a>r)(u)")',
    "match-many": '.mode | match("[a-z]"; "g")',
    "match-none": '.mode | match("none")',
    "regex-capture-unnamed": '.mode | capture("(u)")',
    "regex-optional": '.mode | match("(?P<a>b)?u")',
    "regex-optional-capture": '.mode | capture("(?P<a>b)?u")',
    "match-unicode": '.proxy-groups[0].name | match("试")',
    "uri": '"a+b?#-._~@" | @uri',
    "uri-decode": '"a+b%26c" | @urid',
    "string-empty": '"" | @uri',
    "json-string": '.dns | tostring',
    "style-block": '.proxies | style',
    "style-string": '.proxies[1].name | style',
    "style-flow": '.dns.nameserver | style',
    "style-head": '. | head_comment',
    "style-line": '.mode | lineComment',
    "style-quoted": '.mode style="single"',
    "style-false": '.allow-lan style="double"',
    "style-flow-edit": '.proxies style="flow"',
    "style-block-edit": '.proxy-groups[0].proxies style=""',
    "comment-edit": '.mode line_comment="global allowed"',
    "comment-remove": '.mode line_comment=""',
    "comment-head-edit": '.mode head_comment="current"',
    "comment-foot-edit": '.rules foot_comment="end"',
    "comment-head-root": 'head_comment',
    "comment-head-key": '.["mixed-port"] | head_comment',
    "style-comment": '.mode | (style, line_comment, head_comment, foot_comment)',
    "first-ok": '.proxies | first(.[] | select(.type == "ss")) | .name',
    "first-no": '.proxies | first(.[] | select(.type == "none"))',
    "env-default": '"fallback-${OXIDE_YQ_EMPTY:-proxy}" | envsubst',
    "env-empty": '"${OXIDE_YQ_EMPTY}-${OXIDE_YQ_KEY}" | envsubst',
    "env-bare": '"x-$OXIDE_YQ_KEY" | envsubst',
    "env-num": '123 | envsubst',

    # Updates, typed values, regex captures and environment expansion.
    "env-dollar": '"a$$b" | envsubst',
    "env-escape": '"a$$OXIDE_YQ_KEY" | envsubst',
    "env-unset": '"${OXIDE_YQ_NOT_SET_TEST}" | envsubst',
    "env-empty-default": '"${OXIDE_YQ_EMPTY-default}" | envsubst',
    "env-unset-default": '"${OXIDE_YQ_NOT_SET_TEST-default}" | envsubst',
    "env-nested-default": '"${OXIDE_YQ_NOT_SET_TEST:-${OXIDE_YQ_KEY}}" | envsubst',
    "env-plus": '"${OXIDE_YQ_KEY:+set}" | envsubst',
    "env-key": '"${OXIDE_YQ_KEY:-default}" | envsubst',
    "env-nu": '"$OXIDE_YQ_NOT_SET_TEST" | envsubst(nu)',
    "env-ne": '"${OXIDE_YQ_EMPTY}" | envsubst(ne)',
    "env-both": '"${OXIDE_YQ_EMPTY}" | envsubst(nu,ne)',
    "match-flag": '.mode | match("u"; "i")',
    "match-count": '.mode | match("u").captures | length',
    "match-array": '.proxies | match("x")',
    "match-flags": '.mode | match("[ur]"; "g") | .offset',
    "capture-multi": '.mode | capture("(?P<a>.)"; "g")',
    "capture-empty": '.mode | capture("u")',
    "join-values": '[.proxies[].name | match("a";"g") | .offset]',
    "array-limits": '.proxies | .[-3]?',
    "variable-slice": '.proxies[0:(.proxies|length)] | length',
    "numeric-slice": '.mixed-port[0:2]',
    "unicode-slice": '.proxy-groups[0].name[0:1]',
    "string-index": '.mode[0]',
    "null-slice": '.missing[0:1]',
    "join-slice": '.dns.nameserver[0:1] | join(",")',
    "index-string-create": '.new["1"].key = "foo"',
    "key-negative-string": '.proxies["-1"].type',
    "filter-select": '.proxies | filter(.port)',
    "flatten-missing": '.missing | flatten',
    "variable-parent": '.proxies[].type | parent(3) | keys',
    "key-updated": '.proxies[0].name="b" | .proxies[0].type | parent.name',
    "pick-key": '.dns | pick("enable")',
    "omit-key": '.dns | omit("enable")',
    "style-select": '.proxies[1].name style="single"',
    "style-invalid": '.mode style="unsupported"',
    "style-eval": '.mode | . style="double"',
    "style-object": '.mode style="double" | .mode | style',
    "style-expr": '(.proxies[].name) style="double"',
    "style-type": '.mixed-port style="double" | .mixed-port | type',
    "comment-map": '.dns line_comment="dns data"',
    "comment-array": '.proxies[0].name line_comment="first"',
    "comment-map-head": '.dns head_comment="dns data"',
    "comment-map-foot": '.dns foot_comment="dns data"',
    "comment-delete": '.mode lineComment=""',
    "comment-set": '.mode lineComment="enabled" | .mode | lineComment',
    "any-optional": '.proxies | any_c(.port > 1000)',
    "all-null": '[{"port": 18}, {"port":null}] | all_c(.port)',
    "more-all-missing": '[{"port": 18}, {}] | all_c(.port)',
    "more-all-empty": '[{}] | all_c(.missing)',
    "all-labelled": '.proxies | all_c(.name)',
    "first-arg": '.proxies | first(.[]).name',
    "first-nested": '.proxies | first(.[] | .type)',
    "first-index": '.proxies | first(.[0]) | length',
    "first-list": '.proxies | first(.[] | select(.type == "direct"))',
    "first-arr": 'first([1,2,3][])',
    "first-proxy": 'first(.proxies[] | .name)',
    "limit": '.proxies | limit(1; .[])',
    "style-enum": '.proxies[].name | style',
    "comment-only": '.mode | (head_comment, line_comment)',
    "array-groups": '.proxies | group_by(.name) | length',
    "to-url": '.mode | @uri | @urid',
    "json-map-string": '.dns | to_string',
    "str-to-number": '"7890" | tonumber',
    "flow-join": '["a","b"] | join("-")',

    # Selecting and editing grouped proxy entries and YAML metadata.
    "first-proper": '.proxies | first(.type == "direct").name',
    "first-optional": '.proxies | first(.port != null).name',
    "first-absent": '.proxies | first(.name == "missing").name',
    "first-update": '(.proxies | first(.name=="alpha")).port = 2080',
    "filter-replace": '.proxies |= filter(.type != "direct")',
    "filter-select-key": '.proxies | filter(.port>2000) | length',
    "filter-ne": '.proxies | filter(.port != null) | .[].name',
    "range-empty": '.rules[1:]',
    "range-drop": '.proxies = .proxies[:-1] | .proxies[].name',
    "array-reference": '.proxy-groups[0].proxies = [.proxies[].name] | .proxy-groups',
    "array-dedup": '.proxy-groups[0].proxies |= (. + ["DIRECT", "alpha"]) | unique',
    "key-query": '.["proxy-groups"][0].proxies | .[0:length]',
    "var-lookup": '.proxies[0].name as $n | .proxy-groups[0].proxies[] | select(. == $n)',
    "key-create": '.proxy-providers[strenv(OXIDE_YQ_KEY)] = {"type":"http","url":"https://example.test/p"}',
    "match-ip": '.dns.nameserver[] | select(test("^[0-9]"))',
    "path-reference": '.proxies[].name | select(.=="alpha") | parent.port',
    "filter-regex": '.proxies | filter(.name | test("^a")) | .[].name',
    "filter-group": '.proxy-groups[] | .proxies | any_c(. == "beta")',
    "select-explicit": '.proxies | filter(.type != "ss") | first(.type=="direct") | .name',
    "select-overlap": '.proxies | any_c(.type == "ss" and .port == 1080)',
    "group-join": '.proxies | group_by(.type) | .[] | map(.name) | join(",")',
    "parameter": '.dns[strenv(OXIDE_YQ_NS)][env(OXIDE_YQ_ID)] = "8.8.8.8" | .dns',
    "ensure-first": '["DOMAIN,example.test,DIRECT"] + .rules[:1]',
    "remove-hosts": 'del(.dns[strenv(OXIDE_YQ_NS)][0])',
    "delete-several": 'del(.proxies[0,1])',
    "delete-descending": 'del(.proxies[1,0])',
    "delete-dup": 'del(.proxies[0,0])',
    "delete-important": 'del(.proxies[1,0],.dns.nameserver[1])',
    "update-pos": '(.proxies[].name | select(.=="beta") | parent) += {"udp":true}',
    "dns-mode": '.dns["enhanced-mode"] = "fake-ip"',
    "yaml-key": '.mode head_comment="new mode"',
    "yaml-key-top": '. head_comment="title"',
    "yaml-key-tail": '.mode foot_comment="footer"',
    "yaml-list": '.proxies[0].port head_comment="use numeric ports"',
    "yaml-list-end": '.proxies[0].port foot_comment="done"',
    "yaml-last": '.rules line_comment="last!"',
    "yaml-block-head": '.proxies head_comment="nodes"',
    "yaml-block-foot": '.proxies foot_comment="end nodes"',
    "yaml-map": '.dns.nameserver line_comment="list"',
    "yaml-comment": '.mode line_comment="# new"',
    "yaml-empty": '.mode line_comment="" | .mode | line_comment',
    "style-multiline": '.mode style="literal"',
    "style-folded": '.mode style="folded"',
    "array1": '.dns[0:1] | type',
    "array2": '.dns[0:2] | kind',
    "typical-null-array": '.none[1:2] | length',
    "array-notice": '.mixed-port[1:2] | type',
    "typical-env-default": '"${OXIDE_YQ_NOT_SET_TEST:-abc}"|envsubst(nu)',
    "env-escaped": '"$OXIDE_YQ_KEY-${OXIDE_YQ_KEY}"|envsubst',
    "env-both-empty": '"$OXIDE_YQ_EMPTY/$OXIDE_YQ_NOT_SET_TEST"|envsubst(nu,ne)',
}


MERGE = """base: &base
  type: ss
  udp: true
  port: 1234
alt: &alt
  port: 4321
  flag: 7
proxies:
  - name: alpha
    <<: *base
    port: 1080
  - name: beta
    port: 7890
    <<: *base
  - name: gamma
    <<: [*base, *alt]
copy: *base
"""

MERGE_EXPRESSIONS = {
    "base-anchor": '.base | anchor',
    "alias-name": '.copy | alias',
    "base-alias": '.base | alias',
    "copy-anchor": '.copy | anchor',
    "copy": '.copy',
    "copy-field": '.copy.type',
    "copy-tag": '.copy | tag',
    "copy-kind": '.copy | kind',
    "copy-keys": '.copy | keys',
    "copy-length": '.copy | length',
    "all": '.',
    "alias-type": '.proxies[].type',
    "merge": '.proxies[].port',
    "unique": '.proxies[2].flag',
    "select": '.proxies[] | select(.udp == true) | .name',
    "has": '.proxies[] | has("type")',
    "raw-keys": '.proxies[0] | keys',
    "expanded": '.proxies[0] | explode(.)',
    "expanded-all": 'explode(.)',
    "expanded-copy": 'explode(.copy)',
    "fields": '.proxies[0][]',
    "json": '.',
    "json-copy": '.copy',
    "json-proxies": '.proxies',
    "set-copy": '.copy.type = "direct"',
    "set-base": '.base.port = 2020 | .copy.port',
    "set-merged": '.proxies[0].type = "direct"',
    "set-explicit": '.proxies[0].port = 2020',
    "add-missing": '.proxies[0].flag = 3',
    "path-merged": '.proxies[].type | path',
    "lookup-key": '.proxies[].type | key',
    "alias-dot": '.proxies[0].<<',
    "merge-field": '.proxies[0]["<<"].type',
    "copy-path": '.copy.port | path',
    "anchor-select": '.. | select(anchor != "") | anchor',
    "alias-select": '.. | select(alias != "") | alias',
}

ALIAS = """str: &string hello
ref: *string
list: &seq [a, b]
copy: *seq
x: &first {k: 1, x: 3}
y: &second {k: 2, y: 4}
both:
  k: 0
  <<: [*first, *second]
  z: 5
next:
  <<: *first
  k: 0
last:
  <<: *second
literal:
  "<<": test
"""

ALIAS_EXPRESSIONS = {
    "scalar-ref": '.ref',
    "scalar-tag": '.ref | tag',
    "scalar-length": '.ref | length',
    "scalar-alias": '.ref | alias',
    "scalar-anchor": '.str | anchor',
    "str-alias": '.str | alias',
    "copy": '.copy',
    "copy-index": '.copy[1]',
    "copy-index-path": '.copy[0] | path',
    "copy-all": '.copy[]',
    "recursive": '.. | kind',
    "all-fields": '.both[]',
    "all-paths": '.both[] | path',
    "both-k": '.both.k',
    "next-k": '.next.k',
    "literal": '.literal["<<"]',
    "expanded": '.both | explode(.)',
    "expand-next": '.next | explode(.)',
    "expanded-scalar": 'explode(.ref) | .ref',
    "literal-explode": '.literal | explode(.)',
    "anchor-assign": '.x anchor="fresh" | .x',
    "alias-assign": '.both alias="first" | .both',
    "key-tag": '.next | keys | .[] | tag',
    "style-alias": '.copy | style',
    "parent": '.both.y | parent | anchor',
    "nested-merge": '.both.<<[].k',
    "select-alias": '.. | select(kind == "alias") | alias',
    "copy-keys": '.copy | keys',
    "copy-has": '.copy | has(1)',
    "ref-bool": '.ref == "hello"',
    "ref-value": '.str = "world" | .ref',
    "ref-value-full": '.str = "world" | explode(.ref) | .ref',
    "ref-update": '.ref = "world" | .ref',
    "deleting": 'del(.last.k) | .y',
    "set-merge": '.last.k = 7 | .y.k',
    "propagate": '.x.k = 9 | .last.k',
    "changing": '.copy[1] = "c" | .list',
    "json": '@json',
    "key-literal": '.last["<<"] | alias',
    "label": '.x | alias',
    "first-merge": '.last.k',
    "array-explode": '.copy | explode(.)',
}


TEMPLATES = """templates:
  - &basic
    type: ss
    udp: true
    port: 1234
  - &layer
    <<: *basic
    tag: layer
nodes:
  - name: a
    <<: *layer
  - name: b
    <<: *basic
  - name: c
    <<: *layer
"""

TEMPLATES_EXPRESSIONS = {
    "path": '.nodes[].port | path',
    "get": '.nodes[].port',
    "update": '.nodes[0].port = 88 | .nodes[].port',
    "explode": 'explode(.) | .nodes[0]',
    "json": '.nodes | @json',
    "iterate": '.nodes[0][]',
    "delete": 'del(.nodes[0].port) | .nodes[].port',
    "meta": '.templates[1] | anchor',
    "var": '.nodes[] | select(.udp) | .name',
}

DUPLICATE_NAMES = """one: &id {x: 1}
a: *id
two: &id {x: 2}
b: *id
"""

DUPLICATE_NAMES_EXPRESSIONS = {
    "dup-ids": '[.a.x, .b.x]',
    "dup-update": '.a.x = 42 | [.one.x, .a.x, .two.x, .b.x]',
    "dup-path": '.b.x | path',
    "dup-shift": 'del(.a) | .b.x = 33 | .two.x',
}

SIMPLE_LINK = """base: &current {name: 1}
copy: *current
"""

SIMPLE_LINK_EXPRESSIONS = {
    "replace": '.base.name = 9 | .copy.name',
    "json-after": '.base.name = 9 | @json',
    "explode-after": '.base.name = 9 | explode(.)',
    "replace-copy": '.copy = {"name": 2} | [.base.name, .copy.name]',
    "copy-delete": 'del(.copy.name) | .base',
    "delete-base": 'del(.base) | .copy.name',
    "rename-anchor": '.base anchor="new" | .copy.name',
    "nested-op": '.copy | .name',
    "deep-copy": '.copy | explode(.)',
    "var-ref": '.copy as $c | $c.name',
}

DETACHED = """base: &a {type: ss, port: 8}
layer: &b
  <<: *a
  sub: *a
item:
  <<: *b
  tag: item
copy: *b
"""


def check_anchors(check):
    for name, expr in MERGE_EXPRESSIONS.items():
        flags = ("-o=json", "-I=0") if name.startswith("json") else ()
        check("merge-" + name, *flags, expr, data=MERGE)
        if name in {
            "merge", "alias-type", "expanded", "expanded-all", "json-proxies", "set-merged",
            "alias-dot", "path-merged", "raw-keys",
        }:
            for mode in ("true", "false"):
                check(f"merge-{mode}-{name}", "--yaml-fix-merge-anchor-to-spec=" + mode, *flags, expr, data=MERGE)
    for name, expr in ALIAS_EXPRESSIONS.items():
        check("links-" + name, expr, data=ALIAS)
        if name in {
            "all-fields", "all-paths", "both-k", "next-k", "literal-explode", "expanded",
            "expand-next", "json", "deleting", "set-merge", "key-tag", "nested-merge",
        }:
            check("links-spec-" + name, "--yaml-fix-merge-anchor-to-spec", expr, data=ALIAS)
    for name, expr in TEMPLATES_EXPRESSIONS.items():
        check("links-nested-" + name, expr, data=TEMPLATES)
        check("links-nested-spec-" + name, "--yaml-fix-merge-anchor-to-spec", expr, data=TEMPLATES)
    for name, expr in DUPLICATE_NAMES_EXPRESSIONS.items():
        check("links-reused-" + name, expr, data=DUPLICATE_NAMES)
    for name, expr in SIMPLE_LINK_EXPRESSIONS.items():
        check("links-edit-" + name, expr, data=SIMPLE_LINK)
    for name, select in (
        ("layer", ".layer"), ("item", ".item"), ("copy", ".copy"), ("all", "."),
        ("siblings", "[.item,.copy]"), ("copy-layer", "[.copy,.layer]"), ("layer-item", "[.layer,.item]"),
    ):
        for operation, expression in (("json", "@json"), ("explode", "explode(.)")):
            expr = f"{select} | {expression}"
            check(f"links-detached-{operation}-{name}", expr, data=DETACHED)
            check(f"links-detached-spec-{operation}-{name}", "--yaml-fix-merge-anchor-to-spec", expr, data=DETACHED)


def exercise_yq(binary):
    results = {}
    program = Path(binary).resolve()
    env = os.environ | {
        "OXIDE_YQ_TEST": "123", "OXIDE_YQ_TEST_EMPTY": "", "OXIDE_YQ_KEY": "mode",
        "OXIDE_YQ_NS": "nameserver", "OXIDE_YQ_ID": "1", "OXIDE_YQ_MINUS": "-1",
        "OXIDE_YQ_BIG": "4000", "OXIDE_YQ_EMPTY": "",
    }
    env.pop("OXIDE_YQ_NOT_SET_TEST", None)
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
                env=env,
            )
            stderr = process.stderr
            if name.startswith(("merge-", "links-")):
                stderr = re.sub(r'^time=\S+ (?=level=WARN msg="--yaml-fix-merge-anchor-to-spec )', 'time=<time> ', stderr)
            if name == "env-num":
                stderr = re.sub(r'^time=\S+ (?=level=WARN msg="EnvSubstOperator, )', 'time=<time> ', stderr)
            observed = [process.returncode, process.stdout, stderr]
            if "-i" in args or "--inplace" in args:
                observed.extend([source.read_text(), oct(stat.S_IMODE(source.stat().st_mode))])
            assert "yq-" + name not in results
            results["yq-" + name] = observed

        check_anchors(check)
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
        check("inplace-style", "-i", '.mode style="single"', "in.yaml")
        check("inplace-comment", "-i", '.mode line_comment="new mode"', "in.yaml")
        check("inplace-key", "-i", '.[strenv(OXIDE_YQ_KEY)] = "direct"', "in.yaml")
        check("inplace-remove", "-i", 'del(.proxies[1,0])', "in.yaml")
        check("inplace-remove-many", "-i", 'del(.proxies[1,0], .dns.nameserver[1,0])', "in.yaml")
        check("no-envsubst", "--security-disable-env-ops", '"$OXIDE_YQ_KEY" | envsubst')
        check("inplace-stdin", "-i", ".mode = \"direct\"", "-")
    return results
