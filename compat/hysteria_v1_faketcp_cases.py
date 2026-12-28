"""Hysteria v1 的 FakeTCP 封装：以固定版 Hysteria v1 服务端检查转发、外层连接和退出后的残留。

原始套接字需要 CAP_NET_RAW，因此脚本在 `unshare -rn` 中运行。
"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from controller_cases import LOOPBACK
from hysteria2_cases import rejects
from hysteria_v1_cases import OBFS, PASSWORD, serve_hysteria_v1
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp

SERVER4 = "10.77.0.1"
SERVER6 = "fd77::1"


def exercise_hysteria_v1_faketcp(binary, hysteria_v1):
    command = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve())]
    command.extend(str(Path(executable).resolve()) for executable in (binary, hysteria_v1))
    completed = subprocess.run(command, capture_output=True, text=True, timeout=150)
    if completed.returncode:
        raise RuntimeError(f"Hysteria v1 FakeTCP cases failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


def carriers(process, port):
    """被测程序到服务端端口的外层套接字。"""
    found = {}
    for kind, option in (("tcp", "-t"), ("udp", "-u")):
        listing = subprocess.run(
            ["ss", "-Hnp", option, "dport", "=", f":{port}"], capture_output=True, text=True, check=True,
        ).stdout.splitlines()
        found[kind] = sum(f"pid={process.pid}," in line for line in listing)
    return found


def firewall():
    return {
        tool: subprocess.run([tool, "-S", "OUTPUT"], capture_output=True, text=True).stdout.splitlines()
        for tool in ("iptables", "ip6tables")
    }


def observe(binary, hysteria_v1, running_process, socks_address):
    for args in (
        ("link", "set", "lo", "up"), ("addr", "add", f"{SERVER4}/32", "dev", "lo"),
        ("-6", "addr", "add", f"{SERVER6}/128", "dev", "lo", "nodad"),
    ):
        subprocess.run(["ip", *args], check=True)
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready,
        udp_socket(timeout=3) as echo,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "hysteria-v1",
            "subjectAltName=DNS:hysteria-v1.test\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        address = socks_address(*echo.getsockname())
        for label, server, secret, extra in (
            ("plain", SERVER4, "", {}), ("xplus", SERVER4, OBFS, {}), ("ipv6", SERVER6, "", {}),
            # 端口跳跃只用于普通 UDP，dialer-proxy 也不影响自行建立的 TCP 连接。
            ("ports", SERVER4, "", {"ports": "1-2"}), ("dialer", SERVER4, "", {"dialer-proxy": "REJECT"}),
        ):
            upstream, proxy = available_ports(2)
            config = {
                "mixed-port": proxy,
                "proxies": [{
                    "name": "Relay", "type": "hysteria", "server": server, "port": upstream,
                    "sni": "hysteria-v1.test", "up": 100, "down": 100, "auth-str": PASSWORD,
                    "protocol": "faketcp", "obfs": secret, "udp": True, **extra,
                }],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Relay"],
            }
            with (
                serve_hysteria_v1(
                    hysteria_v1, directory, upstream, certificate, key,
                    listen=f"{f'[{server}]' if ':' in server else server}:{upstream}", protocol="faketcp", obfs=secret,
                ),
                udp_socket(timeout=3) as sender,
            ):
                serving = firewall()
                with running_process(binary, json.dumps(config), proxy, environment=trust) as (_, process):
                    wait_for_stream(proxy, ready)
                    results[f"{label}-tcp"] = stream_probe(proxy, LOOPBACK, origin, b"faketcp")
                    results[f"{label}-tcp-large"] = stream_probe(proxy, LOOPBACK, origin, bytes(range(256)) * 8192)
                    peer = wait_for_udp(sender, proxy, echo, address)
                    results[f"{label}-udp"] = round_trip(sender, proxy, echo, address, address, b"") == peer
                    results[f"{label}-carriers"] = carriers(process, upstream)
                # mihomo 退出后会留下自己添加的 TTL 规则，Oxidepath 不使用防火墙。
                if not Path(binary).name.startswith("mihomo") and firewall() != serving:
                    raise AssertionError(f"{label} left firewall rules behind")
            # 服务端退出时也会留下自己的规则。
            for tool in ("iptables", "ip6tables"):
                subprocess.run([tool, "-F", "OUTPUT"], check=True)
        # 没有 CAP_NET_RAW 时节点不可用，也不会退回 UDP。
        with running_process(
            binary, json.dumps(config), proxy, environment=trust,
            command_prefix=("setpriv", "--bounding-set", "-net_raw", "--inh-caps", "-net_raw"),
        ):
            wait_for_stream(proxy, ready)
            results["unprivileged-rejected"] = rejects(proxy, LOOPBACK, origin)
    return {f"hysteria-v1-faketcp-{key}": value for key, value in results.items()}


if __name__ == "__main__":
    import run

    binary, hysteria_v1 = map(Path, sys.argv[1:])
    print(json.dumps(observe(binary, hysteria_v1, run.running_process, run.socks_address)))
