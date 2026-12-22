"""启动、重载与退出阶段写到标准输出的提示日志，与固定版对比。

被测进程在配置目录中启动，等待片刻后发送 `SIGTERM`（重载用例先发 `SIGHUP`），比较输出中的级别与正文。
覆盖配置解析的开始、地理数据实现与完成耗时（耗时归一化），认证、嗅探、TCP 并发与路由标记，DNS、控制器、
顶层 HTTP/SOCKS/混合/透明代理端口、旧式入站、端口转发与各类命名监听器的监听地址（多端口与 TCP+UDP 的排列），
订阅初始化与退出提示；端口被占用、无权绑定透明代理、监听器设置有误（缺少证书、证书文件不存在、REALITY
密钥与 short-id、Snell v6 模式与密钥、client-auth、ECH 密钥、未知加密方法）与 `bind-address` 不是 IP 时的启动错误，classical 规则集的逐条解析告警、在只取域名或 IP 的位置引用 classical
规则集、GeoSite 属性选择器为空或筛不出条目、SSR `protocol-param` 的用户 ID 不是数字、无效 hosts 条目与已弃用的 `sniffing` 告警，缺少配置文件时创建初始配置的提示，启动时解析失败的
`fatal` 日志与退出码，以及 `warning` 级别和重载解析失败。端口、配置目录按名称归一化，行按排序后比较，
因为固定版在多个 goroutine 中启动监听器，相对顺序不固定。用例假定以非 root 用户运行。
"""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402
from geosite_cases import geosite_data  # noqa: E402
from reload_cases import available_ports  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "startup_log_expected.json"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
REALITY_KEY = "SMGcv-4-U2mJMVL7xmTmaUi2WSOmDMdIOgN9R-xMeVc"
# classical 规则集逐条解析，错误的条目记 warning 后跳过。
CLASSICAL_INVALID = [
    "BOGUS,x", "IP-CIDR,notacidr", "IP-CIDR,192.0.2.1/33", "MATCH", "MATCH,x", "RULE-SET,x",
    "SUB-RULE,(DOMAIN,a),s", "DST-PORT,abc", "DST-PORT,70000", "SRC-PORT,1-", "DOMAIN", "NETWORK,foo",
    "IN-PORT,99999", "DSCP,64", "DSCP,abc", "UID,abc", "AND,((DOMAIN,a))", "AND,(DOMAIN,a)",
    "OR,((BOGUS,a),(DOMAIN,b))", "NOT,((DOMAIN,a),(DOMAIN,b))", "DOMAIN-REGEX,(", "IP-SUFFIX,192.0.2.4/99",
    "PROCESS-PATH-REGEX,(", "DOMAIN-WILDCARD,a..b", "IN-TYPE,bogus", "IP-CIDR6,192.0.2.1/8", "SRC-IP-CIDR,x",
    "DOMAIN,a.test", "",
]
LINE = re.compile(r'^time="[^"]*" level=(?P<level>\w+) msg=(?P<msg>"(?:[^"\\]|\\.)*"|\S*)$')
SETTLE = 3.0


class Ports:
    """Named loopback ports whose numbers are replaced by their names in the output."""

    def __init__(self, *names):
        self.ports = dict(zip(names, available_ports(len(names), udp=True)))

    def __getitem__(self, name):
        return self.ports[name]

    def normalize(self, text):
        for name, port in sorted(self.ports.items(), key=lambda item: -len(str(item[1]))):
            text = re.sub(rf":{port}(?!\d)", f":<{name}>", text)
        return text


def certificate(directory):
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-days", "2", "-keyout", directory / "key.pem", "-out", directory / "cert.pem",
         "-subj", "/CN=example.test"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
    )


def named(name, kind, port, **options):
    return {"name": name, "type": kind, "listen": LOOPBACK, "port": port, **options}


TLS = {"certificate": "cert.pem", "private-key": "key.pem"}
MISSING = {"certificate": "missing.pem", "private-key": "missing.pem"}


def general_case():
    ports = Ports("http", "socks", "mixed", "redir", "tproxy", "controller", "dns", "tunnel",
                  "named-http", "named-socks", "named-mixed", "named-tunnel", "named-ss")
    config = {
        "port": ports["http"], "socks-port": ports["socks"], "mixed-port": ports["mixed"],
        "redir-port": ports["redir"], "tproxy-port": ports["tproxy"],
        "log-level": "info", "tcp-concurrent": True, "routing-mark": 255,
        "authentication": ["user:pass"],
        "external-controller": f"{LOOPBACK}:{ports['controller']}",
        "dns": {"enable": True, "listen": f"{LOOPBACK}:{ports['dns']}", "nameserver": [f"{LOOPBACK}:1"]},
        "sniffer": {"enable": True, "sniff": {"HTTP": {"ports": [80]}}},
        "tunnels": [f"tcp/udp,{LOOPBACK}:{ports['tunnel']},{LOOPBACK}:80"],
        "listeners": [
            named("h", "http", ports["named-http"]),
            named("s", "socks", ports["named-socks"]),
            named("m", "mixed", ports["named-mixed"]),
            named("t", "tunnel", ports["named-tunnel"], network=["tcp", "udp"], target=f"{LOOPBACK}:80"),
            named("ss", "shadowsocks", ports["named-ss"], cipher="aes-128-gcm", password="secret"),
        ],
        "proxy-providers": {"pp": {"type": "inline", "payload": [
            {"name": "x", "type": "socks5", "server": LOOPBACK, "port": 1}]}},
        "rule-providers": {"rp": {"type": "inline", "behavior": "domain", "payload": ["example.test"]}},
        "rules": ["RULE-SET,rp,DIRECT", "MATCH,DIRECT"],
    }
    return ports, config


def named_case():
    names = ["mixed", "redir", "tproxy", "vmess", "vless", "trojan", "anytls", "tuic", "hy2", "snell",
             "mieru", "sudoku", "shadowquic", "trusttunnel", "ss-tcp", "vmess-ws", "socks-tcp"]
    multi = [f"{name}-{index}" for name in ("http", "ss", "snell", "tt", "mieru", "vless", "hy2", "mixed",
                                            "socks", "tunnel", "anytls", "vmess", "tuic", "sudoku")
             for index in (1, 2)]
    ports = Ports(*names, *multi)

    def pair(name):
        return f"{ports[name + '-1']},{ports[name + '-2']}"

    listeners = [
        named("redir", "redir", ports["redir"]),
        named("tproxy", "tproxy", ports["tproxy"]),
        named("vmess", "vmess", ports["vmess"], users=[{"username": "u", "uuid": UUID, "alterId": 0}]),
        named("vless", "vless", ports["vless"], users=[{"username": "u", "uuid": UUID}], **TLS),
        named("trojan", "trojan", ports["trojan"], users=[{"username": "u", "password": "p"}], **TLS),
        named("anytls", "anytls", ports["anytls"], users={"u": "p"}, **TLS),
        named("tuic", "tuic", ports["tuic"], users={UUID: "p"}, **TLS),
        named("hy2", "hysteria2", ports["hy2"], users={"u": "p"}, **TLS),
        named("snell", "snell", ports["snell"], psk="0123456789abcdef", version=4),
        named("mieru", "mieru", ports["mieru"], transport="TCP", users={"u": "p"}),
        named("sudoku", "sudoku", ports["sudoku"], key="0123456789abcdef"),
        named("sq", "shadowquic", ports["shadowquic"], users=[{"username": "u", "password": "p"}],
              **{"jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "example.test"}}),
        named("tt", "trusttunnel", ports["trusttunnel"], users=[{"username": "u", "password": "p"}],
              network=["tcp", "udp"], **TLS),
        named("ss-tcp", "shadowsocks", ports["ss-tcp"], cipher="aes-128-gcm", password="p", udp=False),
        named("vmess-ws", "vmess", ports["vmess-ws"], users=[{"username": "u", "uuid": UUID, "alterId": 0}],
              **{"ws-path": "/ws"}),
        named("socks-tcp", "socks", ports["socks-tcp"], udp=False),
        named("http-multi", "http", pair("http")),
        named("ss-multi", "shadowsocks", pair("ss"), cipher="aes-128-gcm", password="p"),
        named("snell-udp", "snell", pair("snell"), psk="0123456789abcdef", version=4, udp=True),
        named("tt-multi", "trusttunnel", pair("tt"), users=[{"username": "u", "password": "p"}],
              network=["tcp", "udp"], **TLS),
        named("mieru-udp", "mieru", pair("mieru"), transport="UDP", users={"u": "p"}),
        named("vless-multi", "vless", pair("vless"), users=[{"username": "u", "uuid": UUID}], **TLS),
        named("hy2-multi", "hysteria2", pair("hy2"), users={"u": "p"}, **TLS),
        named("mixed-multi", "mixed", pair("mixed")),
        named("socks-multi", "socks", pair("socks")),
        named("tunnel-multi", "tunnel", pair("tunnel"), network=["tcp", "udp"], target=f"{LOOPBACK}:80"),
        named("anytls-multi", "anytls", pair("anytls"), users={"u": "p"}, **TLS),
        named("vmess-multi", "vmess", pair("vmess"), users=[{"username": "u", "uuid": UUID, "alterId": 0}]),
        named("tuic-multi", "tuic", pair("tuic"), users={UUID: "p"}, **TLS),
        named("sudoku-multi", "sudoku", pair("sudoku"), key="0123456789abcdef"),
    ]
    return ports, {"mixed-port": ports["mixed"], "log-level": "info", "listeners": listeners}


def start_error_case():
    cases = {
        "vless-nocert": ("vless", {"users": [{"username": "u", "uuid": UUID}]}),
        "trojan-nocert": ("trojan", {"users": [{"username": "u", "password": "p"}]}),
        "anytls-nocert": ("anytls", {"users": {"u": "p"}}),
        "vmess-badcert": ("vmess", {"users": [{"username": "u", "uuid": UUID, "alterId": 0}], **MISSING}),
        "http-badcert": ("http", MISSING),
        "hy2-badcert": ("hysteria2", {"users": {"u": "p"}, **MISSING}),
        "tuic-badcert": ("tuic", {"users": {UUID: "p"}, **MISSING}),
        "tt-badcert": ("trusttunnel", {"users": [{"username": "u", "password": "p"}], **MISSING}),
        "ss-badcipher": ("shadowsocks", {"cipher": "bogus", "password": "p"}),
        "vmess-clientauth": ("vmess", {"users": [{"username": "u", "uuid": UUID, "alterId": 0}],
                                       "client-auth-type": "require-any"}),
        "vmess-ech": ("vmess", {"users": [{"username": "u", "uuid": UUID, "alterId": 0}], **TLS,
                                "ech-key": "missing-ech.pem"}),
        "snell-mode": ("snell", {"psk": "0123456789abcdef", "version": 6, "mode": "bogus"}),
        "snell-psk": ("snell", {"psk": "short", "version": 6}),
        "snell-obfs": ("snell", {"psk": "k", "version": 4, "obfs-opts": {"mode": "bogus", "host": "x"}}),
    }
    reality = {
        "reality-short": ("bad", [""]),
        "reality-base64": ("ab@d", [""]),
        "reality-one": ("b", [""]),
        "sid-long": (REALITY_KEY, ["0123456789abcdef01"]),
        "sid-odd": (REALITY_KEY, ["", "abc"]),
        "sid-byte": (REALITY_KEY, ["zz"]),
    }
    for label, (key, short_ids) in reality.items():
        cases[f"vless-{label}"] = ("vless", {"users": [{"username": "u", "uuid": UUID}], "reality-config": {
            "dest": f"{LOOPBACK}:1", "private-key": key, "short-id": short_ids, "server-names": ["a"]}})
    # Shadowsocks: AEAD-2022 keys and multi-user settings that pass -t but fail at startup, in
    # sing-shadowsocks' checking order. One user each, because Go iterates the user map randomly.
    k16 = base64.b64encode(bytes(range(16))).decode()
    k32 = base64.b64encode(bytes(range(32))).decode()
    shadowsocks = {
        "2022-short": ("2022-blake3-aes-128-gcm", "abcd", None),
        "2022-base64": ("2022-blake3-aes-128-gcm", "ab=x", None),
        "2022-long": ("2022-blake3-aes-128-gcm", k32, None),
        "2022-chacha-short": ("2022-blake3-chacha20-poly1305", k16, None),
        "users-aead-password": ("aes-128-gcm", "x", {"a": "p"}),
        "users-stream": ("aes-128-cfb", "", {"a": "p"}),
        "users-none": ("none", "", {"a": "p"}),
        "users-bogus": ("bogus", "", {"a": "p"}),
        "users-2022-no-server": ("2022-blake3-aes-128-gcm", "", {"a": k16}),
        "users-2022-server-base64": ("2022-blake3-chacha20-poly1305", "abcd!", {"a": k32}),
        "users-chacha2022": ("2022-blake3-chacha20-poly1305", k32, {"a": k32}),
        "users-2022-short-server": ("2022-blake3-aes-128-gcm", "abcd", {"a": k16}),
        "users-2022-user-base64": ("2022-blake3-aes-128-gcm", k16, {"a": "zz"}),
        "users-2022-short-user": ("2022-blake3-aes-128-gcm", k16, {"a": "abcd"}),
        "users-2022-empty-user": ("2022-blake3-aes-128-gcm", k16, {"a": ""}),
        "users-2022-long-user": ("2022-blake3-aes-128-gcm", k16, {"a": k32}),
    }
    for label, (cipher, password, users) in shadowsocks.items():
        options = {"cipher": cipher, "password": password}
        if users is not None:
            options["users"] = users
        cases[f"ss-{label}"] = ("shadowsocks", options)
    cases["trojan-reality-short"] = ("trojan", {"users": [{"username": "u", "password": "p"}], "reality-config": {
        "dest": f"{LOOPBACK}:1", "private-key": "bad", "short-id": [""], "server-names": ["a"]}})
    ports = Ports("mixed", *cases)
    listeners = [named(label, kind, ports[label], **options) for label, (kind, options) in cases.items()]
    return ports, {"mixed-port": ports["mixed"], "log-level": "info", "listeners": listeners}


def busy_case():
    ports = Ports("http", "socks", "mixed", "controller", "dns", "tunnel", "named", "named-tunnel",
                  "named-snell")
    config = {
        "port": ports["http"], "socks-port": ports["socks"], "mixed-port": ports["mixed"],
        "log-level": "info", "external-controller": f"{LOOPBACK}:{ports['controller']}",
        "dns": {"enable": True, "listen": f"{LOOPBACK}:{ports['dns']}", "nameserver": [f"{LOOPBACK}:1"]},
        "tunnels": [{"network": ["tcp"], "address": f"{LOOPBACK}:{ports['tunnel']}", "target": f"{LOOPBACK}:80"}],
        "listeners": [
            named("busy", "socks", ports["named"]),
            named("busy-tunnel", "tunnel", ports["named-tunnel"], network=["tcp"], target=f"{LOOPBACK}:80"),
            named("busy-snell", "snell", ports["named-snell"], psk="0123456789abcdef", version=4),
        ],
    }
    # The TCP side of every port, and the UDP side of the DNS port, stay occupied.
    busy = [(name, socket.SOCK_STREAM) for name in ports.ports] + [("dns", socket.SOCK_DGRAM)]
    return ports, config, busy


def legacy_case():
    ports = Ports("mixed", "ss", "vmess", "tuic")
    config = {
        "mixed-port": ports["mixed"], "log-level": "info",
        "ss-config": f"ss://aes-128-gcm:secret@{LOOPBACK}:{ports['ss']}",
        "vmess-config": f"vmess://{LOOPBACK}:{ports['vmess']}?uuid={UUID}",
        "tuic-server": {"enable": True, "listen": f"{LOOPBACK}:{ports['tuic']}", "users": {UUID: "p"}, **TLS},
    }
    return ports, config


def warning_case():
    ports = Ports("mixed", "named", "busy")
    config = {
        "mixed-port": ports["mixed"], "log-level": "warning",
        "listeners": [named("h", "http", ports["named"]), named("b", "http", ports["busy"])],
    }
    return ports, config, [("busy", socket.SOCK_STREAM)]


ANCHORS = (
    # 固定版在协程中启动 DNS 监听，其提示与订阅初始化的先后不固定，不参与排序。
    "info Initial configuration complete",
    "info Start initial compatible provider default", "warning <core> shutting down",
)


def order(lines):
    """固定版按顺序完成解析与订阅初始化，这几条提示的先后次序可以比较。"""
    seen = []
    for line in lines:
        anchor = next((anchor for anchor in ANCHORS if line.startswith(anchor)), None)
        if anchor and anchor not in seen:
            seen.append(anchor)
    return seen


def clean(output, ports, directory, *, ordered=False):
    lines = []
    for raw in output.splitlines():
        match = LINE.match(raw)
        if not match:
            continue
        message = match["msg"]
        if message.startswith('"'):
            message = json.loads(message)
        message = re.sub(r"total time: \d+ms", "total time: <ms>ms", message)
        message = message.replace(str(directory), "<dir>")
        # 退出提示带各自的程序名。
        message = re.sub(r"^(?:Mihomo|Oxidepath) shutting down$", "<core> shutting down", message)
        lines.append(f"{match['level']} {ports.normalize(message)}")
    return lines if ordered else sorted(lines)


def run_case(binary, config, ports, *, busy=(), check=False, reload=None, files=None):
    with tempfile.TemporaryDirectory() as raw_directory:
        directory = Path(raw_directory).resolve()
        certificate(directory)
        for name, contents in (files or {}).items():
            (directory / name).write_bytes(contents)
        if config is not None:
            (directory / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
        holders = []
        try:
            for name, kind in busy:
                holder = socket.socket(socket.AF_INET, kind)
                holder.bind((LOOPBACK, ports[name]))
                if kind == socket.SOCK_STREAM:
                    holder.listen()
                holders.append(holder)
            environment = {key: value for key, value in os.environ.items() if not key.startswith("CLASH")}
            environment.update(HOME=str(directory), TZ="UTC")
            environment.pop("CLICOLOR_FORCE", None)
            result = {}
            if check:
                checked = subprocess.run([binary, "-d", directory, "-t"], capture_output=True, text=True,
                                         env=environment, timeout=30)
                result["check-exit"] = checked.returncode
            process = subprocess.Popen([binary, "-d", directory], stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True, env=environment)
            try:
                time.sleep(SETTLE)
                if reload is not None and process.poll() is None:
                    (directory / "config.yaml").write_text(reload, encoding="utf-8")
                    process.send_signal(signal.SIGHUP)
                    time.sleep(1.5)
                if process.poll() is None:
                    process.send_signal(signal.SIGTERM)
                output, _ = process.communicate(timeout=20)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
            result["exit"] = process.returncode
            result["lines"] = clean(output, ports, directory)
            result["order"] = order(clean(output, ports, directory, ordered=True))
            return result
        finally:
            for holder in holders:
                holder.close()


def exercise(binary):
    results = {}
    ports, config = general_case()
    results["general"] = run_case(binary, config, ports, check=True)
    ports, config = named_case()
    results["named"] = run_case(binary, config, ports)
    ports, config = start_error_case()
    results["start-errors"] = run_case(binary, config, ports, check=True)
    ports, config, busy = busy_case()
    results["busy"] = run_case(binary, config, ports, busy=busy)
    ports, config = legacy_case()
    results["legacy"] = run_case(binary, config, ports)
    ports, config, busy = warning_case()
    results["warning"] = run_case(binary, config, ports, busy=busy)
    ports = Ports("mixed", "snell")
    results["parse-fatal"] = run_case(binary, {"mixed-port": ports["mixed"], "listeners": [
        named("s", "snell", ports["snell"], psk="k", version=4, **{"obfs-opts": {"mode": "bogus"}})]}, ports)
    ports = Ports("mixed")
    results["group-options"] = run_case(binary, {
        "mixed-port": ports["mixed"],
        "proxy-groups": [{"name": "G", "type": "select", "proxies": ["DIRECT"], "routing-mark": 5,
                          "interface-name": "lo", "dialer-proxy": "DIRECT"}],
        "rules": ["MATCH,G"],
    }, ports, check=True)
    ports = Ports("mixed")
    ssr = {"type": "ssr", "server": LOOPBACK, "port": 1, "cipher": "aes-128-cfb", "password": "p", "obfs": "plain"}
    # 用户 ID 不是十进制数字时告警，只有 auth_aes128 与 auth_chain 系列解析该参数。
    results["ssr-protocol-param"] = run_case(binary, {
        "mixed-port": ports["mixed"],
        "proxies": [ssr | {"name": f"s{index}", "protocol": protocol, "protocol-param": param}
                    for index, (protocol, param) in enumerate((
                        ("auth_aes128_md5", "abc:key"), ("auth_aes128_sha1", "+1:key"), ("auth_chain_a", ":key"),
                        ("auth_chain_b", "x:"), ("auth_sha1_v4", "abc:key"), ("auth_aes128_md5", "abc"),
                        ("auth_chain_a", "12:key:extra"),
                    ))],
    }, ports, check=True)
    ports = Ports("mixed")
    # 属性选择器为空或筛不出条目时告警；同一匹配器只建立一次，后面的同名选择器不再告警。
    results["geosite-attributes"] = run_case(binary, {
        "mixed-port": ports["mixed"],
        "rules": ["GEOSITE,Fixture@ ,REJECT", "GEOSITE,fixture,REJECT", "GEOSITE,!FIXTURE@Missing,REJECT",
                  "GEOSITE,fixture@missing,REJECT", "GEOSITE,fixture@local@extra,REJECT",
                  "GEOSITE,fixture@local,REJECT", "MATCH,DIRECT"],
    }, ports, check=True, files={"geosite.dat": geosite_data()})
    ports = Ports("mixed", "forward", "invalid")
    results["tunnel-listeners"] = run_case(binary, {"mixed-port": ports["mixed"], "listeners": [
        named("t1", "tunnel", ports["forward"], network=["tcp", "bogus", "udp"], target=f"{LOOPBACK}:80"),
        named("t2", "tunnel", ports["invalid"], network=["bogus", "tcp"], target="nope"),
    ]}, ports, check=True)
    ports = Ports("mixed", "http", "socks")
    results["invalid-bind-address"] = run_case(binary, {
        "mixed-port": ports["mixed"], "port": ports["http"], "socks-port": ports["socks"],
        "allow-lan": True, "bind-address": "bad.invalid",
    }, ports, check=True)
    ports = Ports("mixed", "dns")
    classical = {"c": {"type": "inline", "behavior": "classical", "payload": ["DOMAIN,a.test"]}}
    results["config-warnings"] = run_case(binary, {
        "mixed-port": ports["mixed"], "rule-providers": classical,
        "hosts": {"a..b": "192.0.2.1", "+.": "192.0.2.1", "ok.test": "192.0.2.1"},
        "dns": {"enable": True, "listen": f"{LOOPBACK}:{ports['dns']}", "enhanced-mode": "fake-ip",
                "nameserver": [f"{LOOPBACK}:1"], "nameserver-policy": {"rule-set:c": f"{LOOPBACK}:2"},
                "fake-ip-filter": ["rule-set:c"]},
        "sniffer": {"enable": True, "sniffing": ["tls"], "skip-domain": ["rule-set:c"],
                    "skip-dst-address": ["rule-set:c"]},
        "rules": ["RULE-SET,c,DIRECT", "MATCH,DIRECT"],
    }, ports, check=True)
    ports = Ports("mixed", "dns")
    results["fake-ip-filter-rule-classical"] = run_case(binary, {
        "mixed-port": ports["mixed"], "rule-providers": classical,
        "dns": {"enable": True, "listen": f"{LOOPBACK}:{ports['dns']}", "enhanced-mode": "fake-ip",
                "fake-ip-filter-mode": "rule", "nameserver": [f"{LOOPBACK}:1"],
                "fake-ip-filter": ["RULE-SET,c,real-ip", "MATCH,fake-ip"]},
    }, ports, check=True)
    ports = Ports("mixed")
    results["fallback-fake-ip-filter"] = run_case(binary, {
        "mixed-port": ports["mixed"],
        "dns": {"enable": True, "enhanced-mode": "fake-ip", "nameserver": [f"{LOOPBACK}:1"],
                "fallback-filter": {"geoip": False},
                "fallback": ["system", "dhcp://system", "https://a..b/dns-query", "rcode://success",
                             f"{LOOPBACK}:2", "tls://dns.test", "tcp://c..d", "udp://e..f:53",
                             "quic://g..h", "http://user@i..j", "tls://bad..name:853#DIRECT"]},
    }, ports, check=True)
    ports = Ports("mixed")
    dns_listen = {"mixed-port": ports["mixed"], "log-level": "info",
                  "dns": {"enable": True, "listen": LOOPBACK, "nameserver": [f"{LOOPBACK}:1"]}}
    reloaded = json.loads(json.dumps(dns_listen))
    reloaded["dns"]["listen"] = f"{LOOPBACK}:99999"
    results["dns-listen-errors"] = run_case(binary, dns_listen, ports, check=True, reload=json.dumps(reloaded))
    ports = Ports("mixed")
    ecs = {"mixed-port": ports["mixed"], "log-level": "debug",
           "dns": {"enable": True, "nameserver": [f"{LOOPBACK}:1#ecs=bogus", f"tcp://{LOOPBACK}:2#ecs=192.0.2.9/24"],
                   "default-nameserver": [f"{LOOPBACK}:3#ecs=2001:db8::1"],
                   "nameserver-policy": {"a.test": f"tls://{LOOPBACK}:4#ecs=x"}}}
    results["dns-ecs"] = run_case(binary, ecs, ports, check=True, reload=json.dumps(ecs))
    ports = Ports("mixed")
    results["classical-invalid-rules"] = run_case(binary, {
        "mixed-port": ports["mixed"],
        "rule-providers": {"c": {"type": "inline", "behavior": "classical", "payload": CLASSICAL_INVALID}},
        "rules": ["RULE-SET,c,DIRECT", "MATCH,DIRECT"],
    }, ports, check=True)
    results["initial-config"] = run_case(binary, None, Ports())
    ports = Ports("mixed")
    certificates = {"mixed-port": ports["mixed"], "tls": {"custom-certifactes": ["", "bogus certificate"]}}
    results["custom-certificates"] = run_case(
        binary, certificates, ports, check=True, reload=json.dumps(certificates),
    )
    ports = Ports("mixed", "added")
    results["reload"] = run_case(
        binary, {"mixed-port": ports["mixed"], "log-level": "info"}, ports,
        reload=json.dumps({"mixed-port": ports["mixed"], "log-level": "info",
                           "listeners": [named("added", "http", ports["added"])]}),
    )
    ports = Ports("mixed")
    results["reload-error"] = run_case(
        binary, {"mixed-port": ports["mixed"], "log-level": "info"}, ports,
        reload=json.dumps({"mixed-port": ports["mixed"], "proxies": [{"name": "x", "type": "bogus"}]}),
    )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite startup_log_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    with tempfile.TemporaryDirectory() as directory:
        if args.observe or args.update:
            reference = install_reference(args.reference_archive, Path(directory))
            observed = exercise(reference)
            print(json.dumps(observed, indent=2, sort_keys=True))
            if args.update:
                EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.candidate is not None:
            expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
            actual = exercise(args.candidate.resolve())
            failures = [key for key in expected.keys() | actual.keys() if actual.get(key) != expected.get(key)]
            for key in sorted(failures):
                print(f"{key}: expected {json.dumps(expected.get(key), indent=1)}")
                print(f"{' ' * len(key)}  got {json.dumps(actual.get(key), indent=1)}")
            if failures:
                raise SystemExit(1)
            print(f"startup-log: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
