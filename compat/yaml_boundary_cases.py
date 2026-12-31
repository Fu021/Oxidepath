"""YAML 语法与标量边界，与固定版对比。

固定版用 go-yaml v3 读取配置。每个用例写入相同的 YAML 文本，比较 `-t` 的退出码；通过检查的用例
再启动进程，从 `/configs` 和 `/proxies` 读回解析结果。用例包括写给布尔字段的 `yes`/`on`/`y`、
节点内的布尔写法、整数进制与下划线、写给整数字段的浮点数、null 与空值、引号与转义、块标量、
显式标签、锚点、别名与合并键、重复键、多文档、字节序标记、CRLF 换行、制表符缩进、流式写法、
非字符串键，以及大写的枚举值。
"""

import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "yaml_boundary_expected.json"
FIELDS = (
    "allow-lan", "ipv6", "mode", "log-level", "global-ua", "keep-alive-interval", "keep-alive-idle",
    "unified-delay", "tcp-concurrent", "interface-name",
)
NODE = "proxies:\n  - {name: n, type: socks5, server: 127.0.0.1, port: 1080%s}\n"


def cases():
    scalar = {
        "bool-yes": "allow-lan: yes", "bool-on": "allow-lan: on", "bool-y": "allow-lan: y",
        "bool-title": "allow-lan: True", "bool-upper": "allow-lan: TRUE", "bool-no": "ipv6: no",
        "bool-off": "ipv6: off", "bool-one": "allow-lan: 1", "bool-quoted": "allow-lan: 'true'",
        "bool-tag": "allow-lan: !!bool true", "bool-str-tag": "allow-lan: !!str true",
        "int-hex": "keep-alive-interval: 0x1F", "int-octal-o": "keep-alive-interval: 0o17",
        "int-octal-zero": "keep-alive-interval: 017", "int-binary": "keep-alive-interval: 0b101",
        "int-underscore": "keep-alive-interval: 1_000", "int-plus": "keep-alive-interval: +30",
        "int-float": "keep-alive-interval: 30.0", "int-float-fraction": "keep-alive-interval: 30.5",
        "int-exponent": "keep-alive-interval: 3e1", "int-quoted": "keep-alive-interval: '30'",
        "int-negative": "keep-alive-interval: -5", "int-huge": "keep-alive-interval: 99999999999999999999",
        "int-tag": "keep-alive-interval: !!int '30'", "int-inf": "keep-alive-interval: .inf",
        "int-null": "keep-alive-interval: ~", "int-empty": "keep-alive-interval:",
        "str-int": "global-ua: 123", "str-float": "global-ua: 1.50", "str-bool": "global-ua: true",
        "str-null": "global-ua: null", "str-tilde": "global-ua: ~", "str-empty-quoted": "global-ua: ''",
        "str-escape": 'global-ua: "a\\x41\\u00e9\\tb"', "str-single-escape": "global-ua: 'it''s'",
        "str-folded": "global-ua: >-\n  a\n  b", "str-literal": "global-ua: |-\n  a\n  b",
        "str-literal-keep": "global-ua: |+\n  a\n\n", "str-hash": "global-ua: a #comment",
        "str-hash-glued": "global-ua: a#b", "str-colon": "global-ua: a:b", "str-colon-space": "global-ua: a: b",
        "str-multiline-plain": "global-ua: a\n  b", "str-binary-tag": "global-ua: !!binary aGk=",
        "str-timestamp": "global-ua: 2001-12-14", "str-version": "global-ua: 1.10",
        "mode-upper": "mode: RULE", "mode-title": "mode: Global", "mode-int": "mode: 1",
        "log-upper": "log-level: INFO", "log-silent": "log-level: SILENT",
        "unknown-tag": "global-ua: !custom x",
    }
    texts = {label: line + "\n" for label, line in scalar.items()}
    texts.update({
        "key-alias": "field: &mode mode\n*mode: global\n",
        "key-alias-space": "field: &mode mode\n*mode : global\n",
        "key-alias-invalid": "field: &mode mode\n*mode: invalid-mode\n",
        "key-alias-flow": "{field: &mode mode, *mode: global}\n",
        "key-alias-both": "key1: &mode mode\nkey2: &level log-level\n*mode: direct\n*level: debug\n",
        "key-alias-nested": "field: &key enable\ndns:\n  *key: false\n",
        "key-alias-nested-flow": "field: &key enable\ndns: {*key: false}\n",
        "key-alias-text": "key: &mode mode\nglobal-ua: |-\n  *mode: rule\n*mode: global\n",
        "key-alias-missing": "*unknown: now\n",
        "key-alias-doc": "field: &key mode\n---\n*key: global\n",
        "key-alias-literal": 'key: &m mode\nglobal-ua: "*m: direct"\n# *m: global\n*m: rule\n',
        "key-alias-utf8": "global-ua: 视图\nkey: &m mode\n*m: direct\n",
        "key-alias-duplicate": "field: &key mode\nmode: rule\n*key: global\n",
        "key-alias-proxy": (
            "field: &server server\n"
            "proxies:\n  - {name: n, type: socks5, *server: 127.0.0.1, port: 1080}\n"
        ),
        "anchor-alias": "global-ua: &ua shared\ninterface-name: *ua\n",
        "merge-key": (
            "base: &base {type: socks5, server: 127.0.0.1, port: 1080}\n"
            "proxies:\n  - <<: *base\n    name: m\n"
        ),
        "merge-override": (
            "base: &base {type: socks5, server: 127.0.0.1, port: 1080, udp: true}\n"
            "proxies:\n  - <<: *base\n    name: m\n    udp: false\n"
        ),
        "merge-list": (
            "a: &a {type: socks5}\nb: &b {server: 127.0.0.1, port: 1080}\n"
            "proxies:\n  - <<: [*a, *b]\n    name: m\n"
        ),
        "undefined-alias": "global-ua: *missing\n",
        "duplicate-top": "global-ua: a\nglobal-ua: b\n",
        "duplicate-node": "proxies:\n  - {name: n, name: o, type: socks5, server: 127.0.0.1, port: 1080}\n",
        "documents": "global-ua: first\n---\nglobal-ua: second\n",
        "document-end": "global-ua: first\n...\n",
        "document-start": "---\nglobal-ua: started\n",
        "bom": "\ufeffglobal-ua: bom\n",
        "crlf": "global-ua: crlf\r\nallow-lan: true\r\n",
        "cr-only": "global-ua: cr\rallow-lan: true\r",
        "tab-indent": "dns:\n\tenable: false\n",
        "tab-value": "global-ua:\tx\n",
        "flow-top": "{global-ua: flow, allow-lan: true}\n",
        "top-list": "- a\n- b\n",
        "top-scalar": "hello\n",
        "comment-only": "# nothing\n",
        "int-key": "1: x\nglobal-ua: keyed\n",
        "null-key": "~: x\nglobal-ua: keyed\n",
        "complex-key": "? [a, b]\n: x\nglobal-ua: keyed\n",
        "quoted-key": "\"global-ua\": quoted\n",
        "directive": "%YAML 1.2\n---\nglobal-ua: directive\n",
        "directive-11": "%YAML 1.1\n---\nglobal-ua: directive\n",
        "indent-mismatch": "dns:\n  enable: false\n   ipv6: false\n",
        "node-udp-yes": NODE % ", udp: yes",
        "node-udp-on": NODE % ", udp: on",
        "node-udp-quoted": NODE % ", udp: 'true'",
        "node-port-octal": "proxies:\n  - {name: n, type: socks5, server: 127.0.0.1, port: 0o2070}\n",
        "node-port-zero": "proxies:\n  - {name: n, type: socks5, server: 127.0.0.1, port: 02070}\n",
        "node-port-float": "proxies:\n  - {name: n, type: socks5, server: 127.0.0.1, port: 1080.0}\n",
        "node-port-tag": "proxies:\n  - {name: n, type: socks5, server: 127.0.0.1, port: !!str 1080}\n",
        "node-password-float": NODE % ", username: u, password: 1.50",
        "node-password-exp": NODE % ", username: u, password: 1e3",
        "node-password-hex": NODE % ", username: u, password: 0x10",
        "node-password-bool": NODE % ", username: u, password: yes",
        "node-password-timestamp": NODE % ", username: u, password: 2001-12-14",
        "node-name-int": "proxies:\n  - {name: 1, type: socks5, server: 127.0.0.1, port: 1080}\n",
    })
    return texts


def readback(binary, text):
    from run import running_process

    if text.lstrip("\ufeff").startswith(("{", "-", "hello")) and not text.startswith(("---", "-\n")):
        return None
    controller, = available_ports(1)
    config = f"external-controller: {LOOPBACK}:{controller}\nsecret: {SECRET}\n"
    # Prefixes that only mean something at the start of the file stay in front of the controller
    # keys.
    prefix = re.match(r"\ufeff?(?:%YAML[^\n]*\n)?(?:---\n)?", text).group(0)
    contents = prefix + config + text[len(prefix):]
    with running_process(binary, contents, controller):
        wait_for_controller(controller)
        time.sleep(0.2)
        settings = request(controller, "/configs").get("body") or {}
        proxies = (request(controller, "/proxies").get("body") or {}).get("proxies") or {}
        nodes = sorted(
            [name, entry.get("type"), entry.get("udp")]
            for name, entry in proxies.items() if entry.get("type") not in ("Direct", "Reject", "RejectDrop",
                                                                             "Pass", "Compatible", "Selector")
        )
        return [{field: settings.get(field) for field in FIELDS}, nodes]


def exercise(binary):
    from run import check_config

    results = {}
    for label, text in cases().items():
        exit_code = check_config(binary, text)["exit"]
        results[f"check-{label}"] = exit_code
        if exit_code == 0:
            observed = readback(binary, text)
            if observed is not None:
                results[f"run-{label}"] = observed
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite yaml_boundary_expected.json.")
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
            print(f"yaml-boundary: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
