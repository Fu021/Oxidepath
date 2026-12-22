"""`-t` 检查配置时标准输出的结论行与错误日志，与固定版对比。

每个用例写一份配置后运行 `-t`，比较退出码、`level=error` 日志的正文（时间戳去掉）和最后的结论行。
覆盖通过与失败的文件、相对路径、标准输入和 `-config`，以及规则、代理组、重名节点与监听器、模式与
日志级别、整数字段、DNS 上游、结构解码器类型错误、未闭合的 YAML 流式集合和 Snell 入站等常见错误。启动阶段的 `level=info`
提示行未对齐，不作比较。
"""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run import binary_env, install_reference  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "check_output_expected.json"
LINE = re.compile(r'^time="[^"]*" level=(?P<level>\w+) msg=(?P<msg>.*)$')

CASES = {
    "valid": "rules: ['MATCH,DIRECT']\n",
    "rule-missing-proxy": "rules: ['MATCH,x']\n",
    "rule-missing-target": "rules: ['DOMAIN,example.com']\n",
    "rule-bad-type": "rules: ['BOGUS,x,DIRECT']\n",
    "rule-missing-sub-rule": "rules: ['SUB-RULE,(NETWORK,tcp),nope']\n",
    "sub-rule-missing-proxy": json.dumps({"sub-rules": {"s": ["MATCH,nope"]}, "rules": ["MATCH,DIRECT"]}),
    # A SUB-RULE inside sub-rules must name another sub-rule, even when a proxy has that name.
    "sub-rule-nested-proxy": json.dumps({"sub-rules": {"s": ["SUB-RULE,(NETWORK,tcp),DIRECT"]}}),
    "rule-set-missing": "rules: ['RULE-SET,nope,DIRECT']\n",
    "mode": "mode: bogus\n",
    "log-level": "log-level: loud\n",
    "dns-enhanced-mode": json.dumps({"dns": {"enable": True, "enhanced-mode": "bogus"}}),
    "port-sequence": "mixed-port: [1]\n",
    "routing-mark-string": "routing-mark: abc\n",
    "tun-mtu-string": "tun: {mtu: abc}\n",
    "duplicate-proxy": json.dumps({"proxies": [{"name": "a", "type": "socks5", "server": "1.1.1.1", "port": 1}] * 2}),
    "proxy-no-server": json.dumps({"proxies": [{"name": "a", "type": "socks5", "port": 1}]}),
    "proxy-port-string": json.dumps({"proxies": [{"name": "a", "type": "socks5", "server": "s", "port": "abc"}]}),
    "proxy-udp-string": json.dumps({"proxies": [{"name": "a", "type": "socks5", "server": "s", "port": 1,
                                                 "udp": "true"}]}),
    "proxy-headers-list": json.dumps({"proxies": [{"name": "a", "type": "http", "server": "s", "port": 1,
                                                   "headers": ["x"]}]}),
    "proxy-alpn-string": json.dumps({"proxies": [{"name": "a", "type": "trojan", "server": "s", "port": 1,
                                                  "password": "p", "alpn": "h2"}]}),
    "proxy-name-map": json.dumps({"proxies": [{"name": {"a": 1}, "type": "socks5", "server": "s", "port": 1}]}),
    "group-missing-member": json.dumps({"proxy-groups": [{"name": "g", "type": "select", "proxies": ["nope"]}]}),
    "group-missing-provider": json.dumps({"proxy-groups": [{"name": "g", "type": "select", "use": ["nope"]}]}),
    "group-empty": json.dumps({"proxy-groups": [{"name": "g", "type": "select"}]}),
    "dns-scheme": json.dumps({"dns": {"enable": True, "nameserver": ["bogus://x"]}}),
    "dns-second-scheme": json.dumps({"dns": {"enable": True, "nameserver": ["1.1.1.1", "bogus://x"]}}),
    "dns-policy-invalid-domain": json.dumps({"dns": {"enable": True, "nameserver": ["1.1.1.1"],
                                                     "nameserver-policy": {"ok.test": "1.1.1.1",
                                                                           "x.test,a..b": "1.1.1.1"}}}),
    # 固定版先解析全部条目的上游，再校验域名。
    "dns-policy-server-first": json.dumps({"dns": {"enable": True, "nameserver": ["1.1.1.1"],
                                                   "nameserver-policy": {"a..b": "1.1.1.1",
                                                                         "x.test": "bogus://x"}}}),
    "dns-default-named": json.dumps({"dns": {"enable": True, "nameserver": ["1.1.1.1"],
                                             "default-nameserver": ["udp://dial.test"]}}),
    "dns-default-empty": json.dumps({"dns": {"enable": True, "nameserver": ["1.1.1.1"], "default-nameserver": []}}),
    "dns-nameserver-empty": json.dumps({"dns": {"enable": True}}),
    **{f"fake-ip-rule-{label}": json.dumps({
        "rule-providers": {"ip": {"type": "inline", "behavior": "ipcidr", "payload": ["192.0.2.0/24"]}},
        "dns": {"enable": True, "enhanced-mode": "fake-ip", "fake-ip-filter-mode": "rule", **filter},
    }) for label, filter in {
        "default": {},
        "bad-action": {"fake-ip-filter": ["DOMAIN,a.test,bogus"]},
        "missing-set": {"fake-ip-filter": ["RULE-SET,nope,fake-ip"]},
        "ipcidr-set": {"fake-ip-filter": ["RULE-SET,ip,real-ip"]},
        "ip-type": {"fake-ip-filter": ["IP-CIDR,192.0.2.0/24,fake-ip"]},
        "unknown-type": {"fake-ip-filter": ["BOGUS,x,fake-ip"]},
        "logic": {"fake-ip-filter": ["AND,((DOMAIN,a.test)),fake-ip"]},
        "empty-payload": {"fake-ip-filter": ["DOMAIN,,fake-ip"]},
    }.items()},
    **{f"fake-ip-list-{label}": json.dumps({
        "rule-providers": {"ip": {"type": "inline", "behavior": "ipcidr", "payload": ["192.0.2.0/24"]}},
        "dns": {"enable": True, "enhanced-mode": "fake-ip", "fake-ip-filter": values},
    }) for label, values in {
        "bad-domain": ["ok.test", "a..b"],
        "missing-set": ["ok.test", "rule-set:nope"],
        "ipcidr-set": ["rule-set:ip"],
    }.items()},
    **{f"sniffer-list-{label}": json.dumps({
        "rule-providers": {"d": {"type": "inline", "behavior": "domain", "payload": ["a.test"]}},
        "sniffer": {"enable": True, "sniff": {"TLS": {"ports": [443]}}, **lists},
    }) for label, lists in {
        "force-domain": {"force-domain": ["+.ok.test", "a..b"]},
        "skip-domain-set": {"skip-domain": ["rule-set:nope"]},
        "skip-src-address": {"skip-src-address": ["192.0.2.0/24", "x"]},
        "skip-dst-address": {"skip-dst-address": ["192.0.2.1/33"]},
        "skip-dst-domain-set": {"skip-dst-address": ["rule-set:d"]},
        "order": {"skip-domain": ["a..b"], "skip-dst-address": ["x"]},
    }.items()},
    **{f"fallback-filter-{label}": json.dumps({
        "dns": {"enable": True, "nameserver": ["1.1.1.1"], "fallback": ["8.8.8.8"],
                "fallback-filter": {"geoip": False, **options}},
    }) for label, options in {
        "ipcidr": {"ipcidr": ["192.0.2.0/24", "1.2.3/8"]},
        "domain": {"domain": ["+.ok.test", "a..b"]},
    }.items()},
    "sniffer-unknown": json.dumps({"sniffer": {"enable": True, "sniff": {"BOGUS": {"ports": [1]}}}}),
    "sniffer-unknown-sniffing": json.dumps({"sniffer": {"enable": True, "sniffing": ["tls", "bogus"]}}),
    "dns-respect-rules": json.dumps({"dns": {"enable": True, "nameserver": ["1.1.1.1"], "respect-rules": True}}),
    "listener-users-list": json.dumps({"listeners": [{"name": "a", "type": "anytls", "port": 17001,
                                                      "users": ["x"]}]}),
    "listener-duplicate": json.dumps({"listeners": [{"name": "a", "type": "socks", "port": 17001},
                                                    {"name": "a", "type": "socks", "port": 17002}]}),
    "snell-no-psk": json.dumps({"listeners": [{"name": "s", "type": "snell", "port": 17002}]}),
    "snell-version": json.dumps({"listeners": [{"name": "s", "type": "snell", "port": 17002, "psk": "x",
                                                "version": 9}]}),
    "snell-version-string": json.dumps({"listeners": [{"name": "s", "type": "snell", "port": 17002, "psk": "x",
                                                       "version": "abc"}]}),
    "snell-mode-v4": json.dumps({"listeners": [{"name": "s", "type": "snell", "port": 17002, "psk": "x",
                                                "version": 4, "mode": "x"}]}),
    # Added in v1.19.35.
    "snell-userkey-long": json.dumps({"proxies": [{"name": "a", "type": "snell", "server": "s", "port": 1,
                                                   "psk": "fixture-psk-123", "version": 6, "userkey": "u" * 256}]}),
    "snell-userkey-v4": json.dumps({"proxies": [{"name": "a", "type": "snell", "server": "::1", "port": 1,
                                                 "psk": "fixture-psk-123", "version": 5, "userkey": "u"}]}),
    "xhttp-window-negative": json.dumps({"proxies": [{
        "name": "a", "type": "vless", "server": "s", "port": 1, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "network": "xhttp", "xhttp-opts": {"max-receive-buffer-per-stream": -1}}]}),
    "xhttp-download-window": json.dumps({"proxies": [{
        "name": "a", "type": "vless", "server": "s", "port": 1, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "network": "xhttp", "xhttp-opts": {"mode": "stream-up", "download-settings": {
            "max-receive-buffer-per-stream": 2147483648}}}]}),
    "xhttp-window-valid": json.dumps({"proxies": [{
        "name": "a", "type": "vless", "server": "s", "port": 1, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "network": "xhttp", "xhttp-opts": {"max-receive-buffer-per-stream": 2147483647}}]}),
    "tun-bad-dns-mode": "tun: {dns-mode: bogus}\n",
    # libyaml reports an unclosed flow collection at its 0-based start line, or at the line
    # after the last one when it starts on the first line.
    "yaml-unclosed-sequence": "a: [x",
    "yaml-unclosed-sequence-later": "a: 1\n\nb:\n  - [x, y\n",
    "yaml-unclosed-sequence-continued": "a: [x,\n y\n",
    "yaml-unclosed-mapping": "a: 1\nb: {x: 1\n",
}


def summarize(result, directory):
    lines = result.stdout.replace(str(directory), "<dir>").splitlines()
    errors = []
    for line in lines:
        match = LINE.match(line)
        if match and match["level"] in {"error", "fatal"}:
            message = match["msg"]
            errors.append(json.loads(message) if message.startswith('"') else message)
    tail = [line for line in lines if not LINE.match(line)]
    return {"exit": result.returncode, "errors": errors, "tail": tail}


def run_check(binary, directory, arguments, stdin=""):
    return subprocess.run(
        [binary, "-d", directory, "-t", *arguments], input=stdin, capture_output=True, text=True,
        timeout=30, env=binary_env(directory) | {"CLICOLOR": "0"}, cwd=directory.parent,
    )


def exercise(binary):
    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary) / "home"
        directory.mkdir()
        for name, contents in CASES.items():
            path = directory / f"{name}.yaml"
            path.write_text(contents, encoding="utf-8")
            results[name] = summarize(run_check(binary, directory, ["-f", path]), directory)
        relative = Path("home") / "sub" / ".." / "valid.yaml"
        results["relative-path"] = summarize(run_check(binary, directory, ["-f", relative]), directory)
        results["stdin-valid"] = summarize(run_check(binary, directory, ["-f", "-"], CASES["valid"]), directory)
        results["stdin-invalid"] = summarize(
            run_check(binary, directory, ["-f", "-"], CASES["rule-missing-proxy"]), directory,
        )
        encoded = base64.b64encode(CASES["mode"].encode()).decode()
        results["config-string-invalid"] = summarize(run_check(binary, directory, ["-config", encoded]), directory)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite check_output_expected.json.")
    args = parser.parse_args()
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
                print(f"{key}: expected {json.dumps(expected.get(key))}")
                print(f"{' ' * len(key)}  got {json.dumps(actual.get(key))}")
            if failures:
                raise SystemExit(1)
            print(f"check-output: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
