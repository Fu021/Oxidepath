"""代理订阅分享链接的 URL 解析边界，与固定版对比。

固定版用 Go 的 `net/url` 解析分享链接，解析失败的行被跳过。用例覆盖主机名中的非 ASCII 字符与
百分号转义、端口的前导零、超出范围与非数字、IPv6 与区域标识、用户信息中的非法字符、片段的转义、
控制字符、路径与查询、前后空白及多个冒号，以及 SSR 链接查询串中的 `;` 与无效转义。
XHTTP 链接的 `extra` 另测多层嵌套的 JSON，订阅内容不能让进程退出。整段 Base64 的旧式
Shadowsocks 链接另测填充与 URL 安全字母表。每条链接放在单独的文件订阅中，记录控制器列出的节点名；
SOCKS 链接没有片段时节点名取自 `主机:端口`，可以直接看出解析结果。
"""

import argparse
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "share_link_url_expected.json"
# 固定版的整段 Base64 旧式 Shadowsocks 链接只认不带填充的标准字母表，其余被跳过（#3649）。Oxidepath 都接受，
# 原因见兼容性矩阵。
KEPT = {name: [[name, "Shadowsocks"]] for name in ("ss-legacy-padded", "ss-legacy-url-safe")}


def ssr(query):
    def encode(text):
        return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")

    return "ssr://" + encode(f"h.test:1080:origin:aes-128-cfb:plain:{encode('pw')}/?{query}")


def nested_extra(layers):
    # serde_json 把这个键的字符串值当作 JSON 再解析一遍，1.0.157 之前每层都重新计算嵌套深度。
    value = "1"
    for _ in range(layers):
        text = f"{'[' * 120}{value}{']' * 120}".replace("\\", "\\u005c").replace('"', "\\u0022")
        value = f'{{"$serde_json::private::RawValue":"{text}"}}'
    return ("vless://11111111-1111-1111-1111-111111111111@h.test:443?type=xhttp&security=tls&extra="
            + quote(f'{{"a":{value}}}', safe="") + "#X")


LINKS = {
    "plain": "socks5://h.test:1080",
    "unicode-host": "socks5://例子.test:1080",
    "ascii-escape-host": "socks5://ex%61mple.test:1080",
    "unicode-escape-host": "socks5://ex%E4%BE%8Bmple.test:1080",
    "upper-host": "socks5://EXAMPLE.test:1080",
    "underscore-host": "socks5://h_x.test:1080",
    "leading-zero-port": "socks5://h.test:0443",
    "large-port": "socks5://h.test:70000",
    "empty-port": "socks5://h.test:",
    "letter-port": "socks5://h.test:12a",
    "extra-colon": "socks5://h:1080:99",
    "ipv6": "socks5://[::1]:1080",
    "ipv6-zone": "socks5://[fe80::1%25eth0]:1080",
    "ipv6-unbracketed": "socks5://::1:1080",
    "userinfo-caret": "socks5://u^p@h.test:1080",
    "userinfo-space": "socks5://u%20p@h.test:1080",
    "userinfo-at": "socks5://u@p@h.test:1080",
    "fragment-bad-escape": "socks5://h.test:1080#a%zz",
    "fragment-decoded": "socks5://h.test:1080#a%20b+c",
    "fragment-raw-space": "socks5://h.test:1080#a b",
    "fragment-empty": "socks5://h.test:1080#",
    "fragment-hash": "socks5://h.test:1080#a#b",
    "tab": "socks5://h\tx.test:1080",
    "path-query": "socks5://h.test:1080/p?x=1#n",
    "trailing-space": "socks5://h.test:1080 ",
    "leading-space": " socks5://h.test:1080",
    "upper-scheme": "SOCKS5://h.test:1080",
    "bad-path-escape": "socks5://h.test:1080/%zz",
    "bad-query-escape": "socks5://h.test:1080/?x=%zz",
    "trojan-unicode": "trojan://pw@例子.test:443#T",
    "trojan-escape-name": "trojan://pw@h.test:443#%E4%BE%8B",
    "anytls-default-name": "anytls://pw@Example.test:0443",
    "ssr-plain": ssr("remarks=UjE"),
    "ssr-semicolon": ssr("remarks=UjE&x=a;b"),
    "ssr-bad-escape": ssr("remarks=UjE&x=%zz"),
    "ssr-large-port": "ssr://" + base64.urlsafe_b64encode(b"h.test:70000:origin:aes-128-cfb:plain:cHc/?remarks=UjI").decode().rstrip("="),
    "ss-legacy-plain": "ss://YWVzLTEyOC1nY206cHdAaC50ZXN0OjgzODg#ss-legacy-plain",
    "ss-legacy-padded": "ss://YWVzLTEyOC1nY206cHdAaC50ZXN0OjgzODg=#ss-legacy-padded",
    "ss-legacy-url-safe": "ss://YWVzLTEyOC1nY206fnB-QGgudGVzdDo4Mzg4#ss-legacy-url-safe",
    "xhttp-extra-nested": nested_extra(2),
    "xhttp-extra-deep": nested_extra(200),
}


def exercise(binary):
    from run import running_process

    providers = {name: {"type": "file", "path": f"{name}.txt"} for name in LINKS}
    files = {f"{name}.txt": (link + "\n").encode() for name, link in LINKS.items()}
    mixed, controller = available_ports(2)
    config = json.dumps({
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent", "proxy-providers": providers, "rules": ["MATCH,DIRECT"],
    })
    results = {}
    with running_process(binary, config, mixed, files):
        wait_for_controller(controller)
        for name in LINKS:
            response = request(controller, f"/providers/proxies/{name}")
            results[name] = (
                [[entry["name"], entry["type"]] for entry in response["body"]["proxies"]]
                if response["status"] == 200 else response["status"]
            )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite share_link_url_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory))
        if args.observe or args.update:
            observed = exercise(reference)
            print(json.dumps(observed, indent=2, sort_keys=True, ensure_ascii=False))
            if args.update:
                EXPECTED.write_text(
                    json.dumps(observed, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8",
                )
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8")) | KEPT
            actual = json.loads(json.dumps(exercise(args.candidate.resolve())))
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")
            if failures:
                raise SystemExit(1)
            print(f"share-link-url: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
