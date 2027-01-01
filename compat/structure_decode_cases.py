"""按 mihomo 结构解码器的键名与弱类型规则读取配置，与固定版对比。

固定版用 `common/structure` 把 YAML 映射解码到节点、监听器、代理组和订阅的选项结构。键名
没有精确匹配时忽略大小写再匹配，节点和监听器还把 `_` 视为 `-`。取值按字段类型弱转换：整数
转布尔，含 `0x`/`0o`/`0b`/前导零/下划线的数字字符串转整数，数字转字符串（浮点数写成
`1.5E+00`），null 视为未设置，列表中的 null 取元素零值。节点和监听器的 `type` 只认精确键，
代理组和订阅的 `type` 也走结构解码。用例先比较各种写法下 `-t` 的退出码，再启动一份配置，
从控制器读取节点、代理组和订阅的状态，并用 SOCKS5 认证确认数字写法的监听器用户。
"""

import argparse
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "structure_decode_expected.json"
SOCKS = {"name": "s", "type": "socks5", "server": "127.0.0.1"}


def proxy(**fields):
    return {"proxies": [{**SOCKS, **fields}]}


def node(kind, **fields):
    return {"proxies": [{"name": "n", "type": kind, "server": "127.0.0.1", "port": 1, **fields}]}


def group(**fields):
    return {"proxy-groups": [{"name": "G", **fields}]}


def listener(kind, **fields):
    return {"listeners": [{"name": "L", "type": kind, "listen": "127.0.0.1", "port": 30001, **fields}]}


def check_cases():
    ports = {
        "int": 1080, "string": "1080", "hex": "0x438", "octal-prefix": "0o2070", "octal-zero": "02070",
        "binary": "0b10000111000", "underscore": "1_080", "leading-underscore": "_1080", "bad-octal": "08",
        "string-float": "1080.0", "float": 1080.9, "word": "abc", "bool": True, "negative-hex": "-0x1",
        "plus": "+1080", "empty": "",
    }
    cases = {f"port-{label}": proxy(port=value) for label, value in ports.items()}
    for label, key in (("upper", "PORT"), ("title", "Port")):
        cases[f"port-key-{label}"] = {"proxies": [{**SOCKS, key: 1080}]}
    cases["port-missing"] = {"proxies": [SOCKS]}
    cases["port-null"] = proxy(port=None)
    cases["server-null"] = {"proxies": [{**SOCKS, "server": None, "port": 1}]}
    cases["name-missing"] = {"proxies": [{"type": "socks5", "server": "127.0.0.1", "port": 1}]}
    for label, value in (("int", 1), ("zero", 0), ("string", "true"), ("float", 1.0), ("null", None), ("list", [1])):
        cases[f"udp-{label}"] = proxy(port=1, udp=value)
    for label, key in (("underscore", "Skip_Cert_Verify"), ("upper", "SKIP-CERT-VERIFY"), ("exact", "skip-cert-verify")):
        cases[f"skip-{label}"] = node("http", **{key: 1})
    for label, value in (("float", 1.5), ("int", 12), ("bool", True), ("list", ["a"]), ("map", {"a": 1})):
        cases[f"password-{label}"] = proxy(port=1, username="u", password=value)
    cases["type-upper"] = {"proxies": [{"name": "s", "TYPE": "socks5", "server": "127.0.0.1", "port": 1}]}
    for label, key in (("exact", "alterId"), ("lower", "alterid"), ("dash", "alter-id"), ("upper", "ALTERID")):
        cases[f"alterid-{label}"] = node("vmess", uuid=UUID, cipher="auto", **{key: "0"})
    for label, opts in (
        ("path-upper", {"Path": "/a"}),
        ("early-hex", {"max_early_data": "0x800"}),
        ("early-word", {"max-early-data": "abc"}),
        ("header-int", {"headers": {"Host": 1}}),
        ("header-list", {"headers": {"Host": ["a"]}}),
        ("header-null", {"headers": {"Host": None}}),
        ("upgrade-int", {"V2RAY_HTTP_UPGRADE": 1}),
    ):
        cases[f"ws-{label}"] = node("vmess", uuid=UUID, cipher="auto", alterId=0, network="ws", **{"ws-opts": opts})
    for label, alpn in (("int", ["h2", 1]), ("null", ["h2", None]), ("scalar", "h2")):
        cases[f"alpn-{label}"] = node("trojan", password="p", alpn=alpn)
    cases["plugin-opts-key"] = node(
        "ss", cipher="aes-128-gcm", password="p", plugin="obfs", **{"Plugin_Opts": {"mode": "http"}}
    )
    cases["provider-node-key"] = {
        "proxy-providers": {"p": {"type": "inline", "payload": [{**SOCKS, "PORT": "0x438", "Udp": 1}]}}
    }
    cases["provider-node-bad"] = {"proxy-providers": {"p": {"type": "inline", "payload": [{**SOCKS, "port": "08"}]}}}

    for label, fields in (
        ("plain", {"type": "select", "proxies": ["DIRECT"]}),
        ("proxies-upper", {"type": "select", "Proxies": ["DIRECT"]}),
        ("type-upper", {"Type": "select", "proxies": ["DIRECT"]}),
        ("interval-hex", {"type": "url-test", "proxies": ["DIRECT"], "Interval": "0x12c"}),
        ("interval-float", {"type": "url-test", "proxies": ["DIRECT"], "interval": 1.5}),
        ("interval-word", {"type": "url-test", "proxies": ["DIRECT"], "interval": "abc"}),
        ("tolerance-string", {"type": "url-test", "proxies": ["DIRECT"], "tolerance": "50"}),
        ("lazy-int", {"type": "url-test", "proxies": ["DIRECT"], "lazy": 1}),
        ("hidden-int", {"type": "select", "proxies": ["DIRECT"], "hidden": 1}),
        ("hidden-string", {"type": "select", "proxies": ["DIRECT"], "hidden": "true"}),
        ("disable-udp-underscore", {"type": "select", "proxies": ["DIRECT"], "disable_udp": "x"}),
        ("icon-int", {"type": "select", "proxies": ["DIRECT"], "icon": 12}),
        ("proxies-int", {"type": "select", "proxies": ["DIRECT", 1]}),
        ("strategy-upper", {"type": "load-balance", "proxies": ["DIRECT"], "Strategy": "round-robin"}),
    ):
        cases[f"group-{label}"] = group(**fields)

    payload = [SOCKS | {"port": 1}]
    for label, fields in (
        ("plain", {"type": "inline", "payload": payload}),
        ("type-upper", {"Type": "inline", "payload": payload}),
        ("payload-upper", {"type": "inline", "Payload": payload}),
        ("health-nested", {"type": "inline", "payload": payload, "health-check": {"Enable": 1, "Interval": "300"}}),
        ("health-bad", {"type": "inline", "payload": payload, "health-check": {"enable": "yes"}}),
        ("interval-hex", {"type": "file", "path": "p.yaml", "interval": "0x10"}),
        ("override-key", {"type": "inline", "payload": payload, "override": {"UDP": 1}}),
        ("health-no-enable", {"type": "inline", "payload": payload, "health-check": {"url": "http://127.0.0.1/"}}),
        ("health-null-enable", {"type": "inline", "payload": payload, "health-check": {"enable": None}}),
    ):
        cases[f"provider-{label}"] = {"proxy-providers": {"p": fields}}
    for label, fields in (
        ("plain", {"type": "inline", "behavior": "domain", "payload": ["a.test"]}),
        ("behavior-upper", {"type": "inline", "Behavior": "domain", "payload": ["a.test"]}),
        ("type-upper", {"TYPE": "inline", "behavior": "domain", "payload": ["a.test"]}),
        ("payload-int", {"type": "inline", "behavior": "classical", "payload": ["DOMAIN,a.test", 1]}),
        ("interval-string", {"type": "inline", "behavior": "domain", "payload": ["a.test"], "interval": "60"}),
        ("behavior-missing", {"type": "inline", "payload": ["a.test"]}),
    ):
        cases[f"rule-provider-{label}"] = {"rule-providers": {"r": fields}}

    for label, fields in (
        ("users-int", {"users": [{"Username": 1, "Password": 2}]}),
        ("users-null", {"users": [None]}),
        ("udp-int", {"udp": 1}),
        ("udp-string", {"udp": "true"}),
        ("port-hex-string", {"port": "0x7531"}),
        ("routing-mark-hex", {"routing_mark": "0x10"}),
    ):
        cases[f"listener-{label}"] = listener("socks", **fields)
    cases["listener-name-missing"] = {"listeners": [{"type": "socks", "listen": "127.0.0.1", "port": 30001}]}
    cases["listener-name-null"] = listener("socks", name=None)
    for label, opts in (("empty", {}), ("both", {"mode": "http", "host": "a.test"}), ("upper", {"MODE": "http", "HOST": "a"})):
        cases[f"listener-snell-obfs-{label}"] = listener("snell", psk="k", **{"obfs-opts": opts})
    cases.update(mapping_cases())
    return cases


def mapping_cases():
    """比较有类型的映射、节点的任意选项和订阅内回退节点的解码边界。"""
    cases = {}
    base = SOCKS | {"port": 1080}
    for label, value in (
        ("null", None), ("empty", ""), ("true", True), ("zero", 0),
        ("list", [None]), ("object", {"nested": None}),
    ):
        for vehicle, extra in (
            ("inline", {}), ("file", {"path": "nodes.yaml"}),
            ("http", {"url": "http://127.0.0.1:1/nodes"}),
        ):
            fields = {"type": vehicle, **extra, "payload": [base | {"extra": value}]}
            cases[f"payload-{vehicle}-value-{label}"] = {"proxy-providers": {"p": fields}}
    for label, value in (
        ("node", None), ("scalar", "node"), ("list", []), ("empty", {}),
        ("udp", {"udp": None}), ("port", {"port": None}), ("name", {"name": None}),
        ("type", {"type": None}), ("nested", {"extra": {"nested": None}}),
    ):
        item = base | {"name": "extra"} | value if isinstance(value, dict) and value else value
        for filtered in (False, True):
            fields = {"type": "inline", "payload": [base, item]}
            if filtered:
                fields["filter"] = "^s$"
            cases[f"payload-{'filtered' if filtered else 'two'}-{label}"] = {"proxy-providers": {"p": fields}}
    for label, value in (
        ("null", None), ("string", "text"), ("bool", False), ("list", []), ("empty", {}),
        ("child-null", {"extra": None}), ("nested-null", {"extra": {"a": None}}),
        ("nested-list", {"extra": [None]}), ("value", {"extra": 1}),
    ):
        cases[f"map-plugin-{label}"] = node("ss", cipher="none", password="sample", **{"plugin-opts": value})
        cases[f"map-obfs-{label}"] = node("snell", psk="sample", **{"obfs-opts": value})
        cases[f"map-header-{label}"] = node("http", headers=value)
        cases[f"map-provider-{label}"] = {
            "proxy-providers": {"p": {"type": "inline", "payload": [base], "header": value}},
        }
    return cases


def socks_auth(port, username, password):
    """Returns the SOCKS5 username/password status, or None when the method is refused."""
    try:
        with socket.create_connection((LOOPBACK, port), timeout=3) as connection:
            connection.sendall(b"\x05\x01\x02")
            method = connection.recv(2)
            if method != b"\x05\x02":
                return None
            user, secret = username.encode(), password.encode()
            connection.sendall(bytes([1, len(user)]) + user + bytes([len(secret)]) + secret)
            reply = connection.recv(2)
            return reply[1] if len(reply) == 2 else None
    except OSError:
        return None


def view(port, path, fields):
    outcome = request(port, path)
    body = outcome.get("body") or {}
    return [outcome["status"], {field: body.get(field) for field in fields}]


def exercise(binary):
    from run import check_config, running_process

    results = {}
    for label, config in check_cases().items():
        results[f"check-{label}"] = check_config(binary, json.dumps(config))["exit"]
    controller, socks = available_ports(2)
    config = {
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "proxies": [
            {"name": "A", "type": "socks5", "server": "127.0.0.1", "PORT": "0x438", "UDP": 1, "TFO": 1, "Mptcp": 0},
            {"name": "B", "type": "trojan", "server": "127.0.0.1", "port": 1, "password": 1.5, "Udp": 1},
        ],
        "proxy-groups": [
            {"name": "G", "Type": "select", "Proxies": ["A", "B"], "Hidden": 1, "icon": 12},
            {"name": "U", "type": "url-test", "proxies": ["A"], "Interval": "0x12c", "lazy": 0, "url": "http://127.0.0.1:1/"},
        ],
        "proxy-providers": {
            "P": {
                "Type": "inline", "Payload": [{"name": "C", "type": "socks5", "server": "127.0.0.1", "PORT": "1", "Udp": 1}],
                "health-check": {"Enable": 0, "URL": "http://127.0.0.1:1/x"},
            },
        },
        "rule-providers": {"R": {"TYPE": "inline", "Behavior": "classical", "payload": ["DOMAIN,a.test", "DOMAIN,b.test"]}},
        "listeners": [{
            "name": "L", "type": "socks", "listen": LOOPBACK, "Port": socks,
            "users": [{"Username": 1, "Password": 2.5}],
        }],
        "rules": ["RULE-SET,R,G", "MATCH,DIRECT"],
    }
    with running_process(binary, json.dumps(config), controller):
        wait_for_controller(controller)
        time.sleep(0.5)
        results["run-node-socks"] = view(controller, "/proxies/A", ("type", "udp", "tfo", "mptcp"))
        results["run-node-trojan"] = view(controller, "/proxies/B", ("type", "udp"))
        results["run-group-select"] = view(controller, "/proxies/G", ("type", "all", "hidden", "icon"))
        results["run-group-url-test"] = view(controller, "/proxies/U", ("type", "all", "testUrl"))
        provider = request(controller, "/providers/proxies/P")
        body = provider.get("body") or {}
        results["run-provider"] = [
            provider["status"], body.get("vehicleType"), body.get("testUrl"),
            [[entry.get("name"), entry.get("type"), entry.get("udp")] for entry in body.get("proxies") or []],
        ]
        rules = request(controller, "/providers/rules").get("body") or {}
        entry = (rules.get("providers") or {}).get("R") or {}
        results["run-rule-provider"] = [entry.get("behavior"), entry.get("vehicleType"), entry.get("ruleCount")]
        results["run-listener-auth"] = [
            socks_auth(socks, "1", "2.5E+00"), socks_auth(socks, "1", "2.5"), socks_auth(socks, "1", "x"),
        ]
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite structure_decode_expected.json.")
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
            print(f"structure-decode: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
