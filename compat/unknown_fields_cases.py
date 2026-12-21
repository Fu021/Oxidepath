"""配置中的未知字段，与固定版对比。

固定版按字段名读取配置，忽略自己不认识的键。用例在顶层、`experimental`、控制器 CORS、
`profile`、`dns` 与 `fallback-filter`、`geox-url`、`tun`、代理组、代理订阅及其
`health-check`/`override`/`proxy-name`、规则集、代理节点的 `reality-opts`/`ech-opts`/`ss-opts`、
命名监听器及其用户、`simple-obfs` 和 `httpmask` 中各加一个未知键，比较 `-t` 的退出码。
同一位置不带未知键的写法作为对照。
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

EXPECTED = Path(__file__).resolve().parent / "unknown_fields_expected.json"
PUBLIC_KEY = "eEkJ3UP28ThdNsb_bGSjjTYl7idrVf_Gm8vKHOqxkW4"
UUID = "20c69ac0-c42a-405d-b78e-4733c4341950"
SOCKS = {"name": "s", "type": "socks5", "server": "127.0.0.1", "port": 1}


def proxy(**fields):
    return {"proxies": [fields]}


def provider(**fields):
    return {"proxy-providers": {"p": {"type": "inline", "payload": [SOCKS], **fields}}}


def listener(kind, **fields):
    return {"listeners": [{"name": "L", "type": kind, "listen": "127.0.0.1", "port": 30001, **fields}]}


def cases(extra):
    """Builds each case with `extra` merged into the innermost mapping under test."""
    return {
        "top": {**extra},
        "experimental": {"experimental": {**extra}},
        "cors": {"external-controller": "127.0.0.1:9", "external-controller-cors": {"allow-origins": ["*"], **extra}},
        "profile": {"profile": {"store-selected": True, **extra}},
        "dns": {"dns": {"enable": True, "nameserver": ["1.1.1.1"], **extra}},
        "fallback-filter": {"dns": {"enable": True, "nameserver": ["1.1.1.1"], "fallback-filter": {"geoip": False, **extra}}},
        "geox-url": {"geox-url": {"geoip": "http://127.0.0.1/geoip.dat", **extra}},
        "tun": {"tun": {"enable": False, **extra}},
        "group": {"proxy-groups": [{"name": "G", "type": "select", "proxies": ["DIRECT"], **extra}]},
        "provider": provider(**extra),
        "provider-health-check": provider(**{"health-check": {"enable": False, **extra}}),
        "provider-override": provider(override={"udp": True, **extra}),
        "provider-proxy-name": provider(override={"proxy-name": [{"pattern": "a", "target": "b", **extra}]}),
        "rule-provider": {"rule-providers": {"r": {"type": "inline", "behavior": "domain", "payload": ["a.test"], **extra}}},
        "reality-opts": proxy(
            name="V", type="vless", server="127.0.0.1", port=1, uuid=UUID, tls=True, servername="a.test",
            **{"reality-opts": {"public-key": PUBLIC_KEY, **extra}},
        ),
        "ech-opts": proxy(
            name="T", type="trojan", server="127.0.0.1", port=1, password="x", **{"ech-opts": {"enable": True, **extra}},
        ),
        "ss-opts": proxy(
            name="T", type="trojan", server="127.0.0.1", port=1, password="x",
            **{"ss-opts": {"enabled": True, "method": "aes-128-gcm", "password": "p", **extra}},
        ),
        "http-listener": listener("http", **extra),
        "mixed-listener": listener("mixed", **extra),
        "tunnel-listener": listener("tunnel", network=["tcp"], target="127.0.0.1:1", **extra),
        "anytls-listener": listener("anytls", users={"u": "p"}, **extra),
        "password-user": listener("http", users=[{"username": "u", "password": "p", **extra}]),
        "vless-user": listener("vless", users=[{"username": "u", "uuid": UUID, "flow": "", **extra}]),
        "vmess-user": listener("vmess", users=[{"username": "u", "uuid": UUID, "alterId": 0, **extra}]),
        "simple-obfs": listener(
            "shadowsocks", cipher="aes-128-gcm", password="p", **{"simple-obfs": {"enable": True, "mode": "http", **extra}},
        ),
        "httpmask": listener("sudoku", key="k", httpmask={"disable": True, **extra}),
    }


def exercise(binary):
    from run import check_config

    results = {}
    for label, extra in (("plain", {}), ("unknown", {"oxidepath-unknown-field": 1})):
        for name, config in cases(extra).items():
            results[f"{name}-{label}"] = check_config(binary, json.dumps(config))["exit"]
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite unknown_fields_expected.json.")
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
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"unknown-fields: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
