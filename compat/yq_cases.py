"""Use the pinned command line processor on local, disposable configuration files."""

import os
import re
from pathlib import Path
import stat
import subprocess
import tempfile

from yq_collections import check_collections
from yq_dates import check_dates
from yq_numbers import check_numbers
from yq_references import (
    check_all_comments, check_document_indices, check_encoded_files, check_list_mapping,
    check_raised_errors, check_references, check_roots,
)
from yq_streams import check_codecs, check_conditions, check_dynamic_paths, check_interpolations, check_partitions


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
TAG_COMMENT = "name: !node playground # tag\ndns: !custom # interface\n  fallback: []\n"
YQ_DEVIATIONS = {
    "yq-tag-false": [0, '{"name":false}\n', ""],
    "yq-tag-quoted-false": [0, '{"name":false}\n', ""],
    "yq-tag-comment-read": [0, TAG_COMMENT, ""],
    "yq-tag-comment-pretty": [0, TAG_COMMENT, ""],
    "yq-tag-comment-edit": [0, TAG_COMMENT.replace("playground", "new"), ""],
    **{f"yq-product-index-key-{suffix}": [0, "{x: [{name: first, type: http}, {name: after}]}\n", ""]
       for suffix in ("n", "dn", "+n")},
    # A copy of an ancestor must not recursively include the field being assigned.
    "yq-path-copy-parent": [
        0, "nodes: [{name: a, copy: [{name: a}, {name: b}]}, {name: b, copy: [{name: a}, {name: b}]}]\n", "",
    ],
    "yq-comment-map": [0, _OUTPUT.replace("\ndns:", "\ndns: # dns data"), ""],
    "yq-comment-map-foot": [0, _OUTPUT.replace("\nproxies:", "\n\n# dns data\nproxies:"), ""],
    "yq-yaml-last": [0, _OUTPUT.replace("\nrules:", "\nrules: # last!"), ""],
    "yq-yaml-block-foot": [0, _OUTPUT.replace("\nproxy-groups:", "\n\n# end nodes\nproxy-groups:"), ""],
    "yq-env-num": [1, "", "Error: cannot substitute with !!int, can only substitute strings. "
                          "Hint: Most often you'll want to use '|=' over '=' for this operation\n"],
    "yq-env-nested-default": [0, "${OXIDE_YQ_KEY}\n", ""],
    # Do not include a potentially private configuration value in stderr.
    **dict.fromkeys((
        "yq-math-value-text-cast",
        "yq-numparse-binary-value", "yq-numparse-binary-next", "yq-numparse-binary-kind",
        "yq-fallback-bin-cast", "yq-fallback-plus-bin-cast", "yq-fallback-neg-bin-cast",
        "yq-fallback-max-cast", "yq-fallback-max-typed",
    ), [1, "", "Error: cannot convert value to number\n"]),
    # Probing an array sort key must not change unrelated null fields into empty lists.
    "yq-distinct-missing-seq": [
        0, '[{}, {n: null}, {n: "null"}, {n: ""}, {n: ~}, {n: a}, {n: 1}, {n: "1"}, {n: [a]}]\n', "",
    ],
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


PATH_CONFIG = """alias: edge
dns: {enable: true, port: 53}
proxies:
  - name: edge
    type: ss
    port: 22
  - name: next
    type: socks5
    port: 1080
rules: [a,b,c]
"""
PATH_QUERIES = {
    "with-increment": 'with(.proxies[]; .port += 1)',
    "with-change": 'with(.proxies[]; .udp = true | .name += "_new")',
    "with-select": 'with(.proxies[] | select(.type == "ss"); .port = 443 | .udp = true)',
    "with-missing-filter": 'with(.proxies[] | select(.type == "none"); .udp = true)',
    "with-copy": 'with(.proxies[0]; .port = 80 | .extra = .name)',
    "with-delete": 'with(.dns; del(.enable))',
    "with-project": 'with(.dns; .port)',
    "with-object": 'with(.dns; {"new": 1})',
    "with-replace": 'with(.dns; . = 1)',
    "with-add": 'with(.dns.port; . += 1)',
    "with-update": 'with(.rules[]; . |= upcase)',
    "with-ignore-value": 'with(.rules[]; upcase)',
    "with-append": 'with(.rules; . += ["d"])',
    "with-new": 'with(.new; .name="app")',
    "with-nested": 'with(.new.nest; .x=1)',
    "with-index": 'with(.proxies[]; .n=key | .loc=path)',
    "with-renamed": 'with(.proxies[]; .name = .name + "!" | .copy = .name)',
    "with-variable": '.alias as $a | with(.proxies[]; .alt = $a)',
    "with-reorder": 'with(.proxies[1,0]; .n=1)',
    "with-inner": 'with(.proxies; with(.[]; .udp=true))',
    "with-continue": 'with(.dns; .port=54 | .enable=false) | .dns',
    "with-replace-index": 'with(.rules[0]; . = "Z")',
    "with-multiply": 'with(.proxies[]; .port *= 2)',
    "with-style": 'with(.proxies[]; .type style="double")',
    "with-del-add": 'with(.proxies[]; del(.port) | .udp=true)',
    "with-union": 'with(.proxies[0], .proxies[1]; .udp=true)',
    "with-keep-value": 'with(.dns; .port=1 | .port)',
    "with-final-filter": 'with(.proxies[]; .tag = .name | select(false))',
    "with-repeat": 'with(.proxies[]; .x = 1 | .x = 2 | .x += 1)',
    "with-key": 'with(.proxies[]; .n = key)',
    "with-position": 'with(.rules[]; . = key)',
    "with-path": 'with(.proxies[]; .loc = path)',
    "with-sequence": 'with(.dns; .port = 10) | with(.dns; .port += 20)',
    "setpath-map": 'setpath(["dns","port"]; 853)',
    "setpath-append": 'setpath(["dns","nameserver"]; ["a","b"])',
    "setpath-nested": 'setpath(["proxies",1,"port"]; .dns.port)',
    "setpath-dynamic": 'setpath(["proxies",1,"server"]; .alias)',
    "setpath-new-element": 'setpath(["proxies",2,"port"]; 80)',
    "setpath-negative": 'setpath(["proxies",-1,"port"]; 81)',
    "setpath-bool": 'setpath(["dns","flag"]; true)',
    "setpath-create": 'setpath(["a",0,"b"]; {"x":1})',
    "setpath-holes": 'setpath(["new",2]; "z")',
    "setpath-numeric-string": 'setpath(["new","0"]; "z")',
    "setpath-number-key": 'setpath([0]; "z")',
    "setpath-int-key": 'setpath(["dns",1]; "z")',
    "setpath-str-index": 'setpath(["rules","1"]; "z")',
    "setpath-scalar": 'setpath(["alias","x"]; 3)',
    "setpath-null": 'setpath(["rules",0]; null)',
    "setpath-root": 'setpath([]; "all")',
    "setpath-rhs-many": 'setpath(["new"]; .proxies[].name)',
    "setpath-rhs-error": 'setpath(["dns","port"]; . + 1)',
    "setpath-expression": 'setpath(.rules; .alias)',
    "setpath-variable": '["dns","port"] as $p | setpath($p; 5353)',
    "setpath-many-paths": 'setpath((.proxies[].port | path); 443)',
    "setpath-from-path": 'setpath((.proxies[0].port | path); 443)',
    "setpath-bad-string": 'setpath("alias"; "z")',
    "setpath-bad-int": 'setpath(1; 3)',
    "setpath-bad-null": 'setpath(null; 3)',
    "setpath-null-key": 'setpath([null]; 3)',
    "setpath-bool-key": 'setpath([true]; 3)',
    "setpath-negative-short": 'setpath(["rules",-8]; "a")',
    "setpath-chain": 'setpath(["a","x"]; 1) | setpath(["a","y"]; 2)',
    "setpath-name": 'setpath(["proxies",0,"name"]; .alias + "-test") | .proxies[0]',
    "setpath-relative": '.proxies | setpath([0,"name"]; "new")',
    "setpath-dotted": 'setpath(["a.b"]; "literal")',
    "setpath-hyphen": 'setpath(["dns", "x-y"]; .rules[1])',
    "key-recursive": '... | key',
    "key-paths": '... | path',
    "key-flags": '... | is_key',
    "key-values": '.. | is_key',
    "key-root": 'is_key',
    "key-select": '.dns | ... | select(is_key)',
    "key-paths-filter": '... | select(is_key) | path',
    "key-tag": '... | select(is_key) | tag',
    "key-kind": '... | select(is_key) | kind',
    "key-style": '... | select(is_key) | style',
    "key-parent": '.dns | ... | select(is_key) | parent | keys',
    "key-keys": '.proxies | ... | select(is_key) | key',
    "key-none": '.proxies | .. | select(is_key) | key',
    "key-where": '... | select(is_key and . == "port") | path',
    "key-filter": '... | select(is_key | not) | key',
    "key-twice": '... | select(is_key) | key | is_key',
    "key-array": '.rules[] | is_key',
    "key-array-index": '.rules[] | key | is_key',
    "key-key-query": '.dns[] | key | is_key',
    "key-map": '.dns | key | is_key',
    "key-absolute": '.dns | key | path',
    "key-owner": '.dns | key | parent | length',
    "key-rename": '(.dns.port | key) = "server-port"',
    "key-upper": '(.dns[] | key) |= upcase',
    "key-nested": '(.proxies[].name | key) = "label"',
    "key-recursive-upper": '(... | select(is_key)) |= upcase',
    "key-recursive-rename": '(... | select(is_key and . == "port")) = "server-port"',
    "key-quote": '(... | select(is_key)) style="double"',
    "key-parents": '.dns | ... | select(is_key) | parent',
    "key-scalars": '.. | select(tag == "!!str") | is_key',
    "limits-min": '.rules | min',
    "limits-max": '.rules | max',
    "limits-int-max": '.proxies | map(.port) | max',
    "limits-int-min": '.proxies | map(.port) | min',
    "limits-map": '.dns | min',
    "limits-empty-max": '[] | max',
    "limits-empty-min": '[] | min',
    "limits-numbers": '[1,20,3] | max',
    "limits-mixed-max": '[3,"2",null] | max',
    "limits-mixed-min": '[3,"2",null] | min',
    "limits-null": '[3, null, -1] | min',
    "limits-bool-max": '[true,false] | max',
    "limits-bool-min": '[true,false] | min',
    "limits-maps": '[{},{}] | max',
    "limits-arrays": '[["a"],["b"]] | min',
    "limits-mixed": '[1,"10",-1,6] | max',
    "limits-scalar": '.dns.port | max',
    "limits-null-input": 'null | min',
    "limits-tie-min": '[3,3.0] | min',
    "limits-tie-max": '[3,3.0] | max',
    "limits-path": '[.proxies[].port] | max | path',
    "limits-key": '.proxies | map(.name) | max | key',
    "limits-parent": '.proxies | map(.port) | min | parent | length',
    "limits-float": '[-2,3,7,4.25] | max',
    "limits-all-null": '[null,null] | max',
    "with-create": 'with(.none; .)',
    "with-lookup": 'with(.none; .nested)',
    "with-create-project": 'with(.none; "foo")',
    "with-nested-path": 'with(.proxies; with(.[]; .loc=path)) | .proxies[0].loc',
    "with-nested-key": 'with(.proxies; .[] | .n=key) | .proxies[].n',
    "with-relative": '.dns | with(.port; . = path)',
    "with-projection": '.proxies | .[] | .loc=path | .loc',
    "with-description": 'with(.proxies[]; .label =(.name + "-" + (key|to_string))) | .proxies[].label',
    "with-count": 'with(.proxies[]; .count=(parent|length)) | .proxies[].count',
    "with-each": 'with(.proxies; .[] | .udp=true) | .proxies',
    "with-key-only": 'with(.dns; .enable | key) | .dns',
    "with-chain": 'with(.dns; .port | . += 1) | .dns',
    "with-block": 'with(.dns; .port | . *= 2 | . += 1) | .dns',
    "with-condition": 'with(.dns; .enable | select(. == true) | . = false)',
    "with-update-filter": 'with(.dns; .port = 1 | .enable = (.port == 1)) | .dns',
    "with-label": 'with(.proxies[]; .id = key | .addr = .name + ":" + (.port | tostring))',
    "with-copy-length": 'with(.proxies[]; .num = .name | length)',
    "with-ignore-case": 'with(.proxies[]; .type = .type | upcase)',
    "with-assign": 'with(.dns; .port=1 | . = {"a": .port}) | .dns',
    "with-parent": 'with(.dns; .port | parent | .enable=false) | .dns',
    "with-nested-new": 'with(.proxies[0]; .a.b.c = "found")|.proxies',
    "with-setpath": 'with(.proxies[0]; setpath(["dns"]; 1)) | .proxies[0]',
    "with-index-add": 'with(.proxies[]; .port += key) | .proxies[].port',
    "key-top": 'key',
    "key-twice-map": '.dns | key | key',
    "key-delete": 'del(.dns.port|key)',
    "key-index-write": '(.rules[]|key) = 9 | .rules',
    "key-index-delete": 'del(.rules[1]|key) | .rules',
    "key-duplicate": '(.dns[]|key)="same" | .dns',
    "key-upper-all": '.dns | (... | select(is_key)) |= upcase',
    "key-quoted": '.dns | (.[] | key) style="single"',
    "key-parent-path": '.dns | ... | select(is_key) | parent | path',
    "key-top-style": '(.dns | key) style="double"',
    "key-collected-index": '[.rules[] | key]',
    "key-collected-name": '[.dns[] | key]',
    "key-entries": '.dns | to_entries | .[] | key',
    "key-computed-index": '["a", "b"] | .[] | key',
    "key-computed-path": '["a", "b"] | .[] | path',
    "key-suffix": '(.proxies[0].name | key) |= . + "_"',
    "key-add-key": '(... | select(is_key)) |= . + "_key"',
    "key-length": '(.dns | key) |= . + (. | length | tostring)',
    "key-then-query": '(.dns | key) = "custom" | .custom | keys',
    "key-delete-nested": 'del(... | select(is_key and . == "port"))',
    "key-type": '(.dns.port | key) | tag',
    "limit-first-null": '[null,1] | max | key',
    "limit-middle-null": '[1,null,2] | max | key',
    "limit-map-child": '[1,{}] | min',
    "limit-array-child": '[1,[]] | min',
    "limit-tie-index": '[2,2.0] | min | key',
    "limit-reverse-tie": '[3.0,3] | max | key',
    "limit-absolute": '.rules | min | path',
    "limit-bool-one": '[true] | min',
    "limit-parent-count": '.rules | max | parent | length',
    "limit-string-index": '.rules | min | key',
    "limit-large": '[2, 10,1,1000000000000] | max',
    "limit-negative": '[1,-1,4,-3] | min',
    "limit-first-equal": '["a","b", "a"] | min | key',
    "limit-zero": '[0] | min',
    "limit-no-tag": '[] | min | tag',
    "limit-no-key": '[] | max | key',
    "set-collect": 'setpath(["x"]; [.proxies[].name])',
    "set-multi-index": 'setpath(["a",1,0]; null)',
    "set-after-end": 'setpath(["rules",3]; "d")|.rules',
    "set-skip-index": 'setpath(["rules",5]; "y") | .rules',
    "set-max-port": 'setpath(["proxies",1,"port"]; 65535)|.proxies[].port',
    "set-dotted-child": 'setpath(["dns","a.b"]; 1) | .dns',
    "set-empty-name": 'setpath(["dns",""]; 1)|.dns',
    "set-float-key": 'setpath(["dns",1.5]; 1)',
    "set-seq-key": 'setpath(["dns",[]]; 1)',
    "set-map-key": 'setpath(["dns",{}]; 1)',
    "set-str-error": 'setpath(["rules","str"]; "append")',
    "set-str-negative": 'setpath(["rules","-1"]; "last")',
    "set-first": 'setpath(["rules",-3]; "first")',
    "set-bad-new": 'setpath(["new",-1]; "last")',
    "set-join": 'setpath(["flat"]; (.rules|join("/")))',
    "set-nested-array": 'setpath(["proxies",0,"aliases"]; [.alias])',
    "set-zero-path": 'setpath((select(false)|path); .alias)',
    "set-zero-value": 'setpath(["alias"]; select(false))',
    "set-copy": 'setpath(["proxies",0,"name"]; .proxies[1].name) | .proxies[0].name',
    "set-computed": 'setpath(["dns", "port"]; (.dns.port + 1))|.dns',
    "set-concat": 'setpath(["alias"]; .alias + "-new") | .alias',
    "temporary-array": '(["x","y"] | .[0]) = 3',
    "temporary-map": '(.rules | map(.)) |= reverse',
    "temporary-delete": 'del(["x","y"] | .[0])',
}


def check_products(check):
    """合并代理列表与 DNS 配置。检查字段筛选、数组下标和追加操作的组合顺序。"""
    base = """mode: rule
proxies:
  - {name: a, port: 80}
  - {name: b, port: 8080}
dns:
  enable: true
  nameserver: [1.1.1.1, localhost]
  fallback: []
hosts: {}
rules: [MATCH]
"""
    patch = """mode: direct
allow-lan: true
proxies:
  - {port: 443, type: http}
  - {name: c}
  - {name: d}
dns:
  nameserver: [9.9.9.9]
  ipv6: false
  fallback: [9.9.9.9]
hosts: {new: localhost}
"""
    lists = "[{name: base, port: 9}, end]\n---\n[{port: 10, extra: a}, new, three]\n"
    flags = {
        "replace": "", "append": "+", "index": "d", "new": "n", "existing": "?",
        "append-existing": "+?", "index-existing": "d?", "index-new": "dn",
        "append-new": "+n", "existing-new": "?n", "index-append": "d+",
    }
    for label, suffix in flags.items():
        name = "product-" + label
        expr = f"select(di == 0) *{suffix} select(di == 1)"
        check(name + "-profiles", "ea", expr, data=base + "---\n" + patch)
        check(name + "-lists", "ea", expr, data=lists)
        if len(suffix) == 2:
            check(name + "-reversed", "ea", expr.replace(suffix, suffix[::-1]), data=base + "---\n" + patch)
            check(name + "-compact", "-o=json", "-I=0", f".a *{suffix} .b",
                  data="a: {cfg: [1, 2], top: {k: a}}\nb: {cfg: [3], top: {k: c, u: d}, e: true}\n")
        if suffix:
            check(name + "-invalid-update", f".a *{suffix}= .b", data="a: [a, b]\nb: [x]\n")
        check(name + "-edit", "-i", f".dns = (.dns *{suffix} .patch)", "in.yaml",
              original="dns:\n  enable: true\n  nameserver: [localhost]\npatch: {nameserver: [a, b], fallback: []}\n")

    for label, data in {
        "empty": "{}\n---\n{dns: {enable: true}, list: [a]}\n",
        "null": "{dns: {enable: true}, proxies: [old], key: null}\n---\n{dns: null, proxies: null, key: new}\n",
        "seq": "[a, b]\n---\n[]\n",
        "scalar": "20\n---\n5\n",
    }.items():
        for mode in ("replace", "index-new", "existing-new", "append-existing"):
            expr = f"select(di == 0) *{flags[mode]} select(di == 1)"
            check(f"product-{label}-{mode}", "ea", expr, data=data)
    for mode in ("replace", "index", "append", "new", "existing", "index-new"):
        expr = f". as $cfg ireduce ({{}}; . *{flags[mode]} $cfg)"
        check("product-reduce-" + mode, "ea", expr, data=base + "---\n" + patch)

    # 已有注释和引号、空集合与别名在合并后可能留在不同的节点上。
    for label, data in {
        "empty-map": "a: {}\nb: {x: new, ext: y}\n",
        "empty-list": "a: []\nb: [a, b]\n",
        "flow-block": "a: {tag: old, x: old}\nb:\n  x: new\n  ext: y\n",
        "flow-list": "a:\n  - first\n  - second\nb: [new]\n",
        "names": "a: {'key': plain, port: 80}\nb: {key: after, port: '443'}\n",
        "comment-old": "a:\n  # old comment\n  k: old # old line\nb:\n  k: new\n",
        "comment-new": "a:\n  # left\n  k: 'old' # first\nb:\n  # right\n  k: \"new\" # second\n",
        "missing": "a: {x: null, y: null, z: ~}\nb: {x: [1, 2], y: {a: x}, z: hello}\n",
        "numeric-keys": "a: {base: a}\nb: {'abc': x, false: b, 123: c, '9': 9, 'true': x}\n",
        "duplicate": "a: {port: 1, port: 2}\nb: {port: 42}\n",
        "alias": "base: &base {name: base}\na: {z: *base}\nb: {z: {port: 22}}\n",
        "incoming-alias": "base: &base {name: base}\na: {z: {port: 22}}\nb: {z: *base}\n",
        "merge-key": "base: &base {name: base}\na: {<<: *base, port: 22}\nb: {name: changed}\n",
        "mixed-list": "a: [a, {x: old}, [3, 2], end]\nb: [{key: v}, new, [4], null]\n",
        "heterogeneous": "a: {z: {name: base}}\nb: {z: [a, b]}\n",
        "bad-index": "a: {z: [a]}\nb: {z: {port: 22}}\n",
    }.items():
        for mode in ("replace", "index-existing", "index-new", "append"):
            check(f"product-{label}-{mode}", f".a *{flags[mode]} .b", data=data)
    for label, data in {
        "bool": "a: false\nb: true\n",
        "string": "a: yes\nb: no\n",
        "seq-map": "a: [a]\nb: {port: 22}\n",
        "map-seq": "a: {port: 22}\nb: [a]\n",
        "seq-number": "a: [a]\nb: 3\n",
        "null-int": "a: null\nb: 2\n",
        "int-null": "a: 0\nb: null\n",
    }.items():
        check("product-kinds-" + label, ".a * .b", data=data)
    for key, label in (("-1", "last"), ("-2", "first"), ("-3", "outside"), ("+1", "plus"),
                       ("01", "zero"), ("name", "invalid")):
        check("product-index-" + label, ".a *n .b",
              data="a: {x: [{a: 0}, {a: 1}]}\nb: {x: {'" + key + "': {added: 7}}}\n")


def check_tags(check):
    """显式标签、常规样式、锚点和合并。空值、布尔值、数字和字符串分别核验。"""
    documents = {
        "local": "name: !node edge\ndns: !profile\n  enable: !flag true\ntargets: !group\n  - !node edge\n  - !node local\n",
        "root": "!cfg\nname: !node edge\nhosts: !record {example.org: !host localhost}\n",
        "numbers": "name: !!str 3\nint: !!int '42'\ntext: !!str 3\nbool: !!bool 'true'\nfloat: !!float 2\nnull: !!null null\n",
        "collections": "seq: !!seq [1, 2]\nmap: !!map {one: 1}\nname: !!str edge\n",
        "anchors": "name: &n !node base\nref: *n\nvalues: &v !list [a, b]\nitems: *v\ndns: &d !server\n  enable: true\ncopy: *d\n",
        "order": "name: !node &n base\nagain: *n\n",
        "uri": "name: !<tag:example.org,2026:cfg> custom\n",
        "core": "name: !<tag:yaml.org,2002:str> 23\n",
        "blank": "name: !node\nmissing: !!str\nblank: !blank ''\n",
        "key": "!key name: !node demo\nlist: [!str 1, !val x]\n",
        "literal": "name: !text |-\n  hello\n",
        "quoted": "name: !label \"true\"\nquota: !count 42\nnone: !custom null\n",
        "plain": "name: upstream\nvalues: [a, b]\n",
    }
    for label, source in documents.items():
        for mode, args in (
            ("read", ["."]), ("raw", [".name"]), ("quoted", ["-r=false", ".name"]),
            ("info", [".name | tag, type, kind, style"]), ("all", [".. | tag"]),
            ("pretty", ["-P", "."]), ("json", ["-o=json", "-I=0", "."]),
            ("update", ['.name = "new"']),
        ):
            check(f"tag-{label}-{mode}", *args, data=source)
        check(f"tag-{label}-edit", "-i", ".port = 7890", "in.yaml", original=source)
    for label, data in {
        "left": "a: !old {key: !one value}\nb: {key: fresh}\n",
        "right": "a: {key: value}\nb: !new {key: !two fresh}\n",
        "both": "a: !old {key: !one value}\nb: !new {key: !two fresh}\n",
        "list": "a: !old [!one x, y]\nb: !new [!two z]\n",
        "empty": "a: {}\nb: !new {key: !two fresh}\n",
        "nested": "a: {inner: !left {port: 8}}\nb: {inner: !right {tls: true}}\n",
    }.items():
        for mode, suffix in (("default", ""), ("right", "c"), ("index", "d"), ("index-right", "dc"),
                             ("existing", "?c"), ("new", "nc"), ("append", "+")):
            check(f"tag-product-{label}-{mode}", f".a *{suffix} .b", data=data)
    for label, expr in {
        "local": '.name tag = "!alias"', "string": '.name tag = "!!str"', "int": '.name tag="!!int"',
        "remove": '.name tag=""', "uri": '.name tag="abc"', "explicit": '.name tag="!!bool"',
        "seq": '.labels tag="!array"', "profile": '. tag="!profile"', "relative": '.name tag |= . + "rule"',
        "lookup": '.name tag="!custom" | .name | tag',
    }.items():
        check("tag-set-" + label, expr, data="name: 12\nlabels: [a, b]\n")
    check("tag-edit-string", "-i", ".b = 2", "in.yaml", original="a: !!str 1\n")
    # 固定版会把带自定义标签的 false 转成 true。转换 JSON 时保留输入的布尔值。
    check("tag-false", "-o=json", "-I=0", ".", data="name: !str false\n")
    check("tag-quoted-false", "-o=json", "-I=0", ".", data="name: !flag \"false\"\n")
    for mode, args in (("read", ["."]), ("pretty", ["-P", "."]), ("edit", ['.name = "new"'])):
        check("tag-comment-" + mode, *args, data=TAG_COMMENT)
    # 新增下标 1 时检查是否保留该节点的内容。
    for suffix in ("n", "dn", "+n"):
        check("product-index-key-" + suffix, f".a *{suffix} .b",
              data="a: {x: [{name: first}]}\nb: {x: {'0': {type: http}, '1': {name: after}}}\n")


def check_paths(check):
    check("path-copy-parent", "with(.nodes[]; .copy = parent)", data="nodes: [{name: a}, {name: b}]\n")
    for name, expression in PATH_QUERIES.items():
        check("path-" + name, expression, data=PATH_CONFIG)
    for name, expr in {
        "setpath": 'setpath(["dns","listen"]; "127.0.0.1:5353")',
        "with": 'with(.proxies[] | select(.type=="ss"); .port = 1234 | .udp = true)',
        "key": '(.dns.enable | key) = "enabled"',
    }.items():
        check("path-inplace-" + name, "-i", expr, "in.yaml")
    math = "x: {y: true}\nv: [1, 2]\nz: null\n"
    for label, expr in {
        "append-scalar": ".v + 7", "append-map": ".v + .x", "append-null": ".v + null",
        "append-array": ".v + [3, 4]", "append-to-field": ".v += 3",
        "empty-plus-int": "null + 7", "missing": "1 + .missing", "zero-matches": "1 + (select(false))",
        "missing-map": ".x + .missing", "string-int": '"a" + 1', "int-string": '1 + "s"',
        "bool-string": 'true + "s"', "string-bool": '"a" + false', "string-null": '"a" + null',
        "int-null": "1 + null", "bool-null": "true + null", "int-bool": "1 + true",
        "bool-bool": "true + false", "bool-int": "false + 1", "float-bool": "1.0 + true",
        "map-int": ".x + 1", "map-array": ".x + .v", "map-field": ".x + .x.y",
        "map-null": ".x + .z", "int-field": ".v[0] + .x", "str-array": '"a" + [1]',
        "map-update": ".x += 1", "bool-update": ".x.y += 1",
        "array-index": "(.v[] | select(. == 1)) += .x",
        "upper-int": "1 | upcase", "upper-null": "null | upcase", "upper-map": ".x | upcase",
        "lower-array": ".v | downcase", "lower-flag": "true | downcase",
        "field-key": ".v | length | key", "nested-path": ".x.y | tag | path",
        "keys-path": ".x | keys | path", "sorted-path": ".v | sort | path",
        "union": "with(.x; .y=2, .z=3)", "union-read": "with(.x; .y=2, .z=.y)",
    }.items():
        check("path-add-" + label, expr, data=math)
    for label, expr in {
        "index": "di", "index-twice": "di | di", "length": "length", "style": "style",
        "head": "head_comment", "type": "type", "literal": '"x"', "keys": "keys",
        "child-length": ".a | length", "child-index": ".a | di", "nested-index": ".a.b | di",
        "child-keys": ".a | keys | di", "object": '{"b": .a.b}', "array": "[.a]",
        "field-add": ".a.b + 2", "parent": ".a.b | length | parent",
    }.items():
        check("path-doc-" + label, expr, data="a: {b: 1}\n---\na: {b: 2}\n")



HEADER = "name: test\nextra: 1\n"
ARTICLE = "---\n" + HEADER + "---\n# Title\n\nUse [a:b](url)\n\n---\nFooter"


def check_headers(check):
    for name, text in {
        "marker": "---\n" + HEADER,
        "before": "# first\n# second\n---\n" + HEADER,
        "after": "---\n# title\n" + HEADER,
        "both": "# begin\n---\n# item\n" + HEADER,
        "blank": "# first\n\n# second\n---\n\n" + HEADER,
        "more": "---\n" + HEADER + "---\n" + HEADER,
    }.items():
        for flag, cmd in {
            "root": ["."], "assign": ['.name="main"'], "field": [".name"], "no-doc": ["-N", "."],
            "disabled": ["--header-preprocess=false", "."], "enabled": ["--header-preprocess", '.name="main"'],
            "head": ["head_comment"], "replace": ['. head_comment="new"'],
            "select": [". | select(.extra == 1)"], "pick": ['. | pick(["name"])'],
        }.items():
            check(f"header-{name}-{flag}", *cmd, data=text)
    for name, text in {
        "dots": ARTICLE.replace("---\n# Title", "...\n# Title"),
        "std": ARTICLE, "eof": ARTICLE + "\n", "no-open": ARTICLE[4:],
        "open": "---\n" + HEADER, "before": "# top\n" + ARTICLE, "blank": "\n" + ARTICLE,
        "missing": HEADER, "crlf": ARTICLE.replace("\n", "\r\n"),
        "both": "---\n# profile\n" + HEADER + "---\nbody",
        "empty": "---\n---\nbody", "eof-marker": "---\n" + HEADER + "---",
        "inline": "---\n" + HEADER + "--- # close\nbody",
    }.items():
        for mode, cmd in {
            "extract": ["-f", "extract", "."], "field": ["--front-matter=extract", ".name"],
            "process": ["-f", "process", '.name="main"'], "scalar": ["-f", "process", ".name"],
            "no-doc": ["-f", "process", "-N", "."],
            "json": ["-f", "process", "-o=json", "-I0", "."],
        }.items():
            check(f"header-front-{name}-{mode}", *cmd, data=text)
    for name in ("e", "p", "other"):
        check("header-mode-" + name, "-f", name, ".name", data=ARTICLE)
    check("header-no-start", ".", data="a: 1\n...\n# marker\n\nb: 2\n")
    check("header-new-start", ".", data="a: 1\n...\n---\nb: 2\n")
    check("header-none", "-f", "process", "select(false)", data=ARTICLE)
    for mode in ("process", "extract"):
        check("header-inplace-" + mode, "-i", "-f", mode, '.name="main"', "in.yaml", original=ARTICLE)
    check("header-inplace-marker", "-i", '.name="main"', "in.yaml", original="# top\n---\n" + HEADER)


def check_anchor_updates(check):
    named = """# defaults
base: &base
  port: 8080  # local
  servers: [a, b]
copy: *base
second: *base # alias
mode: rule
"""
    scalar = """main: &port 8080
a: *port
b: *port
label: &name "primary"
other: *name
"""
    nested = """base: &base
  options: &opts
    udp: true
    port: 8080
  list: &items [a, b]
copy: *base
config: *opts
names: *items
"""
    groups = (
        ("simple", SIMPLE_LINK, (
            ("copy", ".copy.name = 3"), ("base", ".base.name = 4"),
            ("replace", '.copy = {"name": 9}'), ("remove", "del(.copy)"),
            ("add", ".copy.ttl = 60"), ("insert", '.mode = "rule"'),
            ("explode", "explode(.)"), ("pretty", '.base style=""'),
            ("detach", '.copy alias=""'), ("duplicate", '.other alias="current"'),
        )),
        ("scalar", scalar, (
            ("main", ".main = 9000"), ("link", ".a = 8000"), ("other", '.other = "next"'),
            ("label", '.label = "secondary"'), ("delete", "del(.a)"),
            ("new", '.new alias="port"'), ("rename", '.main anchor="id" | .a alias="id" | .b alias="id"'),
            ("delete-all", "del(.main,.a,.b)"), ("explode", "explode(.)"),
        )),
        ("named", named, (
            ("mode", '.mode = "direct"'), ("port", ".base.port = 8888"),
            ("direct", ".copy.port = 9999"), ("label", '.second.extra = "hi"'),
            ("list", '.copy.servers += ["c"]'), ("remove", "del(.copy.servers[0])"),
            ("drop", "del(.second)"), ("comment", '.base.port line_comment="port"'),
            ("replace", '.copy = "next"'),
        )),
        ("reused", DUPLICATE_NAMES, (
            ("first", ".a.x = 11"), ("second", ".b.x = 22"),
            ("both", ".a.x = 11 | .b.x = 22"), ("drop", "del(.a) | .b.x = 23"),
            ("remove-first", "del(.a,.one) | .b.x = 24"),
        )),
        ("nested", nested, (
            ("direct", ".base.options.port = 2222"), ("copy", ".copy.options.port = 2222"),
            ("config", ".config.udp = false"), ("list", '.names[1] = "x"'),
            ("append", '.base.list += ["next"]'), ("delete", "del(.copy)"),
            ("explode", "explode(.)"),
        )),
        ("new", "base: {name: alpha}\ncopy: {}\n", (
            ("anchor", '.base anchor="defaults"'),
            ("both", '.base anchor="defaults" | .copy alias="defaults"'),
            ("name", '.base.name anchor="name" | .copy.name alias="name"'),
        )),
        ("multi", "base: &base {x: 1}\ncopy: *base\n---\nbase: &base {x: 2}\ncopy: *base\n", (
            ("edit", ".base.x = 3"), ("update", ".copy.x += 1"), ("add", ".port = 7"),
        )),
    )
    for label, original, cases in groups:
        for name, expr in cases:
            check(f"links-write-{label}-{name}", "-i", expr, "in.yaml", original=original)
    for name, expr in (
        ("proxy", '.proxies[0].name = "next"'), ("base", ".base.port = 8080"),
        ("copy", ".copy.udp = false"), ("override", ".proxies[1].port = 7891"),
        ("inherit", ".proxies[2].udp = false"), ("add", ".proxies[2].tls = true"),
        ("remove", "del(.proxies[0])"), ("delete", "del(.copy)"),
        ("expand", "explode(.)"), ("mode", '.mode = "rule"'),
        ("json", "."), ("json-update", ".base.port = 8888"),
    ):
        flags = ("-oj", "-I=0") if name.startswith("json") else ()
        for mode in ("true", "false"):
            check(f"links-write-merge-{mode}-{name}", "-i", "--yaml-fix-merge-anchor-to-spec=" + mode,
                  *flags, expr, "in.yaml", original=MERGE)


    for name, original in (
        ("flow-seq", "ports: [&port 80, *port]\ncopy: *port\n"),
        ("flow-map", "ports: {base: &port 80, main: *port}\ncopy: *port\n"),
        ("flow-both", "ports: &all {http: &port 80, socks: *port}\ncopy: *all\n"),
        ("flow-merge", "base: &b {udp: true}\ncopy: {<<: *b, port: 80}\n"),
        ("flow-nested", "nodes: [{name: &name first}, {name: *name}]\n"),
        ("key", "&key mode: rule\ncopy: *key\n"),
        ("flow-key", "dns: {&key enable: true}\ncopy: *key\n"),
        ("key-alias", "name: &key mode\n*key : rule\n"),
        ("seq-block", "nodes:\n  - &one\n    name: first\n  - *one\n"),
        ("seq-block-item", "nodes:\n  - &one {name: first}\n  - *one\n"),
        ("list", "ports: &p\n  - &first 8080\n  - 8888\ncopy: *p\nmain: *first\n"),
        ("named-list", "templates: &defaults [one, two]\nother: [*defaults, *defaults]\n"),
        ("root", "&config\nmode: rule\nport: 7890\n"),
        ("null", "base: &empty null\ncopy: *empty\n"),
        ("empty", "base: &empty\ncopy: *empty\n"),
        ("literal", "note: &name |\n  one\n  two\ncopy: *name\n"),
    ):
        check(f"links-style-{name}", ".", data=original)
        check(f"links-style-{name}-pretty", "-P", ".", data=original)
        check(f"links-write-style-{name}", "-i", ".tag = 1", "in.yaml", original=original)


    extra = """base: &tpl {name: alpha}
copy: *tpl
scalar: &key 'abc'
label: *key
items: []
blank: {}
none: null
"""
    for name, expr in (
        ("empty-anchor", '.base anchor=""'),
        ("empty-alias", '.copy alias=""'),
        ("empty-new", '.other alias=""'),
        ("empty-text", '.scalar alias=""'),
        ("add-alias", '.other alias="tpl"'),
        ("alias-meta", '.other alias="tpl" | .other | alias'),
        ("alias-json", '.other alias="tpl" | @json'),
        ("alias-missing", '.other alias="unknown"'),
        ("alias-seq", '.items[0] alias="tpl"'),
        ("alias-seq-gap", '.items[2] alias="tpl"'),
        ("alias-add-deep", '.new.group[0] alias="tpl"'),
        ("alias-add-blank", '.blank.copy alias="tpl"'),
        ("alias-copy-key", '.other alias="key"'),
        ("alias-null", '.none alias="key"'),
        ("set-new", '.new anchor="later"'),
        ("set-null", '.none anchor="later"'),
        ("set-alias", '.copy anchor="name"'),
        ("set-quote", '.label = "next"'),
        ("set-scalar", '.copy = "next"'),
        ("set-seq", '.copy = ["one", "two"]'),
        ("set-map", '.copy = {"a": 42}'),
        ("set-reset", '.label = "next" | .label | style'),
        ("new-prop", '.new style="double"'),
        ("new-comment", '.new line_comment="note"'),
        ("new-style", '.blank.copy style="double"'),
        ("plain", '.none | style'),
        ("create-reference", '.new = "edge" | .new anchor="primary" | .second alias="primary"'),
        ("new-quote", '.blank.name = "next"'),
        ("add-list", '.items[0] = "first"'),
        ("add-map", '.blank.port = 553'),
        ("set-anchor-query", '.copy anchor="name" | .copy | anchor'),
        ("no-op-read", '.copy alias="" | .copy | alias'),
    ):
        check(f"links-prop-{name}", expr, data=extra)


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


def check_locations(check):
    layouts = {
        "nested": "proxies:\n  - name: alpha\n    port: 8080\n  - name: beta\n    port: 8443\n",
        "flow": "{name: edge, flags: [true, null, 2], nodes: [{id: 0}, {id: 1}]}\n",
        "indentless": "proxies:\n- name: direct\n  udp: true\n- name: test\n  udp: false\n",
        "comments": "# leading\n\n# before\nnodes:\n  # note\n  - x # inline\n  - y\n",
        "blocks": "plain: first\nsingle: 'ok'\ndouble: \"two\"\ntext: |-\n  a\n  b\nfolded: >\n  hello\n",
        "unicode": "中文: '一个'\nemoji: [🐦, 文, abc]\n别名: {🌐: 值, 第二: 测试}\n",
        "nulls": "a:\nb: # empty\nc: \nd: null\ne: ~\nf: []\ng: {}\n",
        "empty-items": "-\n- 1\n- # comment\n- {}\n-\n",
        "crlf": "# leading\r\n---\r\na:\r\n  b: [1, 2]\r\n",
        "tags": "name: !!str 123\nother: !node {type: direct, a: !yes false}\nseq: !!seq [1, 2]\n",
        "anchors": "base: &p {name: a, port: 42}\ncopy: *p\n",
        "anchored-seq": "a: &a\n  - one\n  - two\nb: *a\n",
        "marked": "---\nfoo: 1\n---\nfoo: 2\n",
        "single": "plain\n",
        "array": "- [foo, bar]\n- a:\n    b: 123\n- str\n",
        "start": "--- {a: b}\n",
        "scalar-anchor": "a: &n 123\nb: *n\n",
        "anchored-tags": "a: &i !!int 3\nb: !!str &s 'ok'\nothers: [*i, *s]\n",
        "marked-empty": "a: 1\n---\n---\nz: last\n",
        "folded-comment": "s: >- # first\n  hello\n  world\nt: |2\n  ok\n",
        "leading": "\n\n# lead\n---\n# body\n\n- a: 3\n",
        "inline": "{first:, second: '', third: [~, 1]}\n",
        "complex": "a: &a\n  name: 'e'\nb: &b\n  <<: *a\n  active: true\nc: *b\n",
        "nested-flow": "{a: [a, 2, {x: 1}], b: \"x\"}\n",
        "scalars": "# before\n---\n'abc'\n---\nfalse\n",
        "head-empty": "---\n---\nname: next\n",
    }
    for key, src in layouts.items():
        check("location-layout-" + key, "-o=json", "-I0", "[... | [path,line,column,is_key]]", data=src)
    for flag in ("di", "documentIndex", "document_index", "fileIndex", "file_index", "fi",
                 "[document_index, file_index, line, column]"):
        key = "vector" if flag.startswith("[") else flag
        check("location-index-" + key, "ea", "-o=json", "-I0", flag, "in.yaml", "other.yaml",
              original="a: x\n---\nb: y\n")
    check_node_queries(check, layouts["nested"])
    check_row_collections(check, layouts["nested"])
    check_document_locations(check)
    check_repeated_selectors(check)


def check_node_queries(check, src):
    for key, expr in {
        "line": "line", "column": "column", "key": ".proxies[0].name | key | [line,column]",
        "keys": ".proxies[] | keys | map([line,column])",
        "array-key": ".proxies[] | key | [line,column]",
        "indexed": ".proxies[-1].name | [line,column]",
        "wildcard": ".proxies[].* | [path,line,column]",
        "filtered": '.proxies[] | select(.name == "beta") | [line,column]',
        "literal": "12 | [line,column]",
        "derived": ".proxies | length | [line,column]",
        "string-op": ".proxies[0].name | upcase | [line,column]",
        "math": ".proxies[1].port + 2 | [line,column]",
        "style": '.proxies[0].name style = "double" | .proxies[0].name | [line,column]',
        "map": ".proxies | map([line,column])",
        "variable": ".proxies[] as $node | $node.port | [line,column]",
        "create": '.missing = 7 | .missing | [line,column]',
        "missing": ".absent | [line,column]",
        "new-key": '.a.b = "new" | .a | [line,column]',
        "assign": '.proxies[1].name = "new" | .proxies[1].name | [line,column]',
        "update": '.proxies[].port += 1 | .proxies[].port | [line,column]',
        "copy": ".proxies[1].name = .proxies[0].name | .proxies[].name | [line,column]",
        "del": "del(.proxies[0]) | .proxies[0].name | [line,column]",
        "merge": '. * {"proxies":[42]} | .proxies | [line,column]',
        "sorted": ".proxies | sort_by(.port) | .[] | [line,column]",
        "pair-object": '.proxies[] | {"node":.name, "line":line,"column":column}',
        "array": "[.proxies[].name] | .[] | [line,column]",
        "to-entries": ".proxies[0] | to_entries | .[].value | [line,column]",
        "line-and-value": '.proxies[] | [line, .name]',
        "line-filter": '.proxies[] | select(line > 2) | .name',
        "parent-origin": ".proxies[].name | parent | [line,column]",
        "parents": ".proxies[0].name | parents", "parents-root": "parents",
        "parents-size": ".proxies[].name | parents | length",
        "parents-keys": ".proxies[].name | parents | .[0].name",
        "parents-coordinates": ".proxies[-1].port | parents | map([line,column])",
        "parent-alt": ".proxies[] | parents | .[-1].proxies | length",
        "parents-path": ".proxies[0].port | parents | map(path)",
        "parents-children": ".proxies[].port | parents | map(kind)",
        "parents-name": ".proxies[].name | parents | .[].name",
        "parents-calc": ".proxies[].name | length | parents | length",
        "op-cmp": ".proxies[0].port > 7999 | [line,column]",
        "op-add": ".proxies[0].name + .proxies[1].name | [line,column]",
        "op-mul": ".proxies[0].port * 2 | [line,column]",
        "op-div": ".proxies[0].port / 2 | [line,column]",
        "op-sub": ".proxies[0].port - 2 | [line,column]",
        "op-join": '.proxies | map(.name) | join(",") | [line,column]',
        "op-arr": '.proxies + [] | [line,column]',
        "op-merge-new": '. * {"test":.proxies[0]} | .test | [line,column]',
        "op-key": ".proxies[0].name | key | parents | length",
        "op-fill": '.missing = .proxies[0].name | .missing | [line,column]',
        "op-setpath": 'setpath(["test"]; .proxies[1].name) | .test | [line,column]',
        "op-inline": '.proxies[0] | .name | column | line',
        "op-parents-path": '.proxies[1].name | parents | path',
        "op-column-path": '.proxies[1].name | column | path',
        "op-line-path": '.proxies[1].name | line | path',
        "op-multi": '.proxies[].name | [line,column,document_index,file_index]',
        "op-nested-parents": '.proxies[1].missing.inner | parents | map(kind)',
        "op-indexed-parents": '.proxies[4].missing | parents | map(kind)',
        "parents-synth": ".absent | parents | length",
    }.items():
        check("location-" + key, "-o=json", "-I0", expr, data=src)
    for key, fmt, raw in (("json", "json", '{"a": [1, 2]}'), ("yaml", "yaml", '{"a": [1, 2]}'),
                          ("uri", "uri", "a+b"), ("base64", "base64", "dGVzdA==")):
        check("location-format-" + key, "-p=" + fmt, "-o=json", "-I0", "[... | [line,column]]", data=raw)
    check("location-null-input", "-n", "[line,column]")
    for action in ("extract", "process"):
        check("location-fm-" + action, "-f", action, ".a | line", data="---\na: x\n---\ntext\n")
    check_path_deletions(check, src)


def check_path_deletions(check, src):
    for key, expr in {
        "delpaths-root": "delpaths([[]])", "delpaths-empty": "delpaths([])",
        "delpaths-key": 'delpaths([["proxies"]])',
        "delpaths-fields": 'delpaths([["proxies",0,"port"],["proxies",1,"name"]])',
        "delpaths-item": 'delpaths([["proxies",0]])',
        "delpaths-order": 'delpaths([["proxies",0],["proxies",1]])',
        "delpaths-reverse": 'delpaths([["proxies",1],["proxies",0]])',
        "delpaths-duplicate": 'delpaths([["proxies",0],["proxies",0]])',
        "delpaths-negative": 'delpaths([["proxies",-1]])',
        "delpaths-missing": 'delpaths([["proxies",9],["missing","x"]])',
        "delpaths-sub": '.proxies | delpaths([[0,"name"]])',
        "delpaths-mixed": 'delpaths([["proxies",0],["proxies",0,"name"]])',
        "delpaths-filter": 'delpaths([.proxies[] | select(.port == 8080) | path])',
        "delpaths-numeric": 'delpaths([["proxies","0","name"]])',
        "delpaths-bad": 'delpaths(3)', "delpaths-path": 'delpaths(["proxies",1])',
        "delpaths-invalid-entry": 'delpaths([["proxies",0],5])',
        "delpaths-bool": 'delpaths([["proxies",false]])',
        "delpaths-null-key": 'delpaths([[null]])',
        "delpaths-map": 'delpaths([[{}]])',
        "delpaths-outside": 'delpaths([["proxies",-4]])',
        "delpaths-arr-hop": 'delpaths([["proxies",4,"name"]])',
        "delpaths-arr-in-map": 'delpaths([["a",2]])',
        "delpaths-absent": 'delpaths([["missing","x"]])',
        "delpaths-absent-first": 'delpaths([["absent"]])',
        "delpaths-bad-index": 'delpaths([["proxies","bad"]])',
        "delpaths-no-selector": 'delpaths(select(.no))',
        "delpaths-union": 'delpaths([["proxies",1]], [["proxies",0]])',
        "delpaths-scalar": '.proxies[0].name | delpaths([["ignored"]])',
        "delpaths-inside": '.proxies[] | delpaths([["name"]])',
        "delpaths-each": '.proxies[] | delpaths([["name"]]) | path',
        "delpaths-nested": 'delpaths([["proxies",0,"name","test"]])',
        "delpaths-arr-dot": 'delpaths([["proxies", "01"]])',
        "delpaths-sub-root": '.proxies[] | delpaths([[]])',
        "delpaths-none": "delpaths(null)", "delpaths-string": 'delpaths("test")',
    }.items():
        check("location-" + key, "-o=json", "-I0", expr, data=src)
    for key, expr in {"select": '(.proxies[] | select(line == 4) | .name) = "changed"',
                      "fields": 'delpaths([["proxies",0,"port"],["proxies",1,"name"]])',
                      "index": 'delpaths([["proxies",0]])'}.items():
        check("location-write-" + key, "-i", expr, "in.yaml", original=src)


def check_row_collections(check, src):
    for key, query in {
        "tuple": "[.name, .port]", "empty": "[]", "array": "[.]", "static": "[1,2]",
        "keys": "[key]", "paths": "[path]", "multi": "[.,.]", "optional": "[select(.name==\"beta\") | .name]",
        "literal": "[.name,1]", "stream": ".name,.port", "nested": "[[.name,.port]]",
        "root": ".name | [., line, column]", "null": "[.absent]",
        "mixed": "[.name, .port] | .[0]", "mapping": '{"name":.name,"port":.port}',
        "del-plain": 'delpaths([["name"]])', "del-empty": 'delpaths([])',
        "del-key": "delpaths([keys])", "del-stream": "delpaths([.name | path])",
        "del-value": "delpaths(.rules)", "del-multiple": 'delpaths([[0],[1]])',
    }.items():
        check("location-collect-" + key, "-o=json", "-I0", ".proxies[] | " + query, data=src)
    for key, query in {
        "root": "[.]", "key": "[.name, .port]", "parent": "[.name | [line,column]]",
        "path": "[path,line,column]", "index": "[di,fi]", "root-stream": ".name,.port",
        "static": "[1,2]", "nested": "[[di,fi]]", "array": ".name | [.,line]",
        "multiple": ".[] | [key,.,line]", "filtered": "select(fi == 0) | [.,di]",
        "del": 'delpaths([["name"]])', "del-empty": 'delpaths([])',
        "sub": "[select(fi == 0) | .name, .port]",
    }.items():
        check("location-eval-all-" + key, "ea", "-o=json", "-I0", query, "in.yaml", "other.yaml",
              original="name: a\nport: 80\n---\nname: b\nport: 443\n")


def check_document_locations(check):
    for key, value in {"head": "---\n---\na: first\n", "empty": "---\n", "tail": "a: 1\n---\n",
                       "between": "a: 1\n---\n---\nb: 2\n", "comment": "---\n# hello\n---\nz: 3\n"}.items():
        check("location-empty-" + key, "-o=json", "-I0", "[di,kind,line,column,.]", data=value)
    for key, src in {
        "no-space": "{abc:, def: 2, last:}\n",
        "space": "{abc: , def: 2, last: }\n",
        "quoted": "{\"abc\":, 'label': , \"x\": true}\n",
        "flow-only": "{a:}\n",
        "nested-flow-empty": "empty: {here:, there:}\n",
        "list-empty": "items:\n  -\n  - # note\n  - foo\n",
        "indent-comment": "items:\n- # note\n  name: node\n- name: two\n",
        "indent-indent": "items:\n- - foo\n  - bar\n",
        "indent-gap": "a:\n  nested:\n  - {x: 42}\n",
        "blocks-padded": "a: |+\n\n   first\n\nb: >2-\n  words\n\n",
        "blocks-mixed": "a: > # | marker\n  first\nb: | # > marker\n  second\n",
        "blocks-inline": "- |\n  a\n- >\n    b\n",
        "blocks-only": "|\n  abc\n",
        "blocks-empty": "a: |-\nb: >\nc: 7\n",
        "blocks-tagged": "a: !!str |\n  test\nb: &b >\n  block\nc: *b\n",
        "block-multiline": "a: 'multi\n    line'\nb: \"multi\n   line\"\n",
        "blank": "\n \n # hello\n",
        "header-plain": "---  dense\n",
        "header-indented": "---   [a, b]\n",
        "header-comment": "# hello\n--- {a: 1}\n",
        "header-markers": "---\n---\n---\nz: 3\n",
        "header-consecutive": "a: 1\n--- {b: 2}\n",
        "header-comment2": "--- # heading\n---\na: b\n",
        "header-dash": "---\n---\n",
        "header-end": "---\n...\n---\na: b\n",
    }.items():
        check("location-detail-" + key, "-o=json", "-I0", "[... | [path,line,column,is_key]]", data=src)
    for key, value in {
        "start": "--- {abc: 4}\n", "empty": "---\n", "two": "---\n---\nz: x\n", "body": "---\nfoo: x\n",
    }.items():
        check("location-raw-" + key, "--header-preprocess=false", "-o=json", "-I0", "[di,kind,line,column,.]", data=value)


def check_repeated_selectors(check):
    rows = "- {name: b, type: ss, port: 1080}\n- {name: a, type: direct}\n- {name: c, type: ss, port: 2080}\n"
    for key, expr in {
        "flattened": "[., .] | flatten(1) | length",
        "self": "[.,.] | length",
        "triplet": "[.,.,.] | length",
        "element": "[.[0],.[0]] | length",
        "field": ".[0] | [.name,.name] | length",
        "literal": "[1,1] | length",
        "all": "[.[],.[]] | length",
        "subset": ".[0] | [.,.] | length",
        "nested": ".[0].name | [.,.] | length",
        "del": "del(.[0],.[0]) | length",
    }.items():
        check("location-union-" + key, expr, data=rows)


def exercise_yq(binary):
    results = {}
    program = Path(binary).resolve()
    env = os.environ | {
        "TZ": "UTC",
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

        def check(name, *args, data=CONFIG, original=CONFIG):
            source.write_text(original)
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

        check_roots(check)
        check_references(check)
        check_document_indices(check)
        check_list_mapping(check)
        check_raised_errors(check)
        check_encoded_files(check, directory)
        check_all_comments(check)
        check_dates(check)
        check_numbers(check)
        check_collections(check)
        check_conditions(check)
        check_dynamic_paths(check)
        check_interpolations(check)
        check_partitions(check)
        check_codecs(check)
        check_locations(check)
        check_anchors(check)
        check_anchor_updates(check)
        check_tags(check)
        check_products(check)
        check_paths(check)
        check_headers(check)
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
