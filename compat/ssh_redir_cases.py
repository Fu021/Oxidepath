"""检查 redir-host 下 SSH direct-tcpip 的数字目标。参见上游 #3600。

只在私有网络中配置文档地址，OpenSSH 只允许向这两个数字地址转发。
用 --reference-archive 复现固定版的失败，用 --candidate 检查修复。
"""

import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from controller_cases import LOOPBACK
from dns_cases import dns_query, dns_upstream
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from ssh_cases import ssh_node, ssh_server

IPV4 = "203.0.113.7"
IPV6 = "2001:db8::7"


def inspect(binary):
    from run import running_service

    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ready = stack.enter_context(stream_origin())
        v4 = stack.enter_context(stream_origin(IPV4))
        v6 = stack.enter_context(stream_origin(IPV6))
        by_name = stack.enter_context(stream_origin(IPV4))
        dns = stack.enter_context(dns_upstream())
        sshd, proxy, listen = available_ports(3, udp=True)
        allowed = f"{IPV4}:{v4} [{IPV6}]:{v6} {IPV4}:{by_name}"
        server = stack.enter_context(ssh_server(directory, sshd, permit_open=allowed))
        node = ssh_node("Relay", sshd, **{
            "private-key": server["users"]["ed25519"].read_text(),
            "host-key": [server["host-ed25519"], server["host-rsa"]],
        })
        config = {
            "mixed-port": proxy, "proxies": [node],
            "proxy-groups": [{"name": "ByName", "type": "select", "proxies": ["Relay"]}],
            "rules": [f"DST-PORT,{ready},DIRECT", "DOMAIN,forward.test,ByName", f"DST-PORT,{v4}/{v6},Relay",
                      "MATCH,REJECT"],
            "dns": {"enable": True, "ipv6": True, "listen": f"{LOOPBACK}:{listen}", "enhanced-mode": "redir-host",
                    "use-system-hosts": False, "nameserver": [f"{LOOPBACK}:{dns.server_address[1]}"]},
        }

        def echo(host, port):
            try:
                return stream_probe(proxy, host, port, b"ssh-address", timeout=2)
            except (ConnectionError, TimeoutError):
                return False

        def resolve(kind):
            records = dns_query(listen, "forward.test.", kind)["answers"]
            return next(r[-1] for r in records if r[1] == (1 if kind == "A" else 28))

        with running_service(binary, json.dumps(config), proxy):
            wait_for_stream(proxy, ready)
            results = {
                "before": [echo(IPV4, v4), echo(IPV6, v6)],
                "addresses": [resolve("A"), resolve("AAAA")],
                "after": [echo(IPV4, v4), echo(IPV6, v6)],
                # 该端口没有按端口放行，只能靠还原的域名匹配 ByName 组。
                "rule": echo(IPV4, by_name),
                # 客户端主动指定域名时不能擅自改成 IP。
                "domain": echo("forward.test", v4),
            }
        config["dns"]["enhanced-mode"] = "fake-ip"
        with running_service(binary, json.dumps(config), proxy):
            wait_for_stream(proxy, ready)
            fake = resolve("A")
            if ipaddress.ip_address(fake) not in ipaddress.ip_network("198.18.0.0/16"):
                raise RuntimeError(f"expected a fake IP, got {fake}")
            results["fake"] = echo(fake, v4)
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    args = parser.parse_args()
    if not (args.candidate or args.reference_archive):
        parser.error("请提供 --candidate 或 --reference-archive")
    with tempfile.TemporaryDirectory() as directory:
        binaries = []
        if args.reference_archive:
            from run import install_reference
            binaries.append((True, install_reference(args.reference_archive, Path(directory))))
        if args.candidate:
            binaries.append((False, args.candidate.resolve(strict=True)))
        failed = False
        for reference, binary in binaries:
            # 在新网络命名空间内配置地址，再恢复运行用户的 UID，供非 root sshd 登录。
            setup = f"""
                ip link set lo up
                ip address add {IPV4}/32 dev lo
                ip -6 address add {IPV6}/128 dev lo nodad
                exec unshare --map-user={os.getuid()} --map-group={os.getgid()} "$@"
            """
            raw = subprocess.check_output([
                "unshare", "-rn", "--kill-child", "--fork", "sh", "-ec", setup, "sh",
                sys.executable, "-B", __file__, "--inside", str(binary),
            ], text=True, timeout=60)
            expected = {
                "before": [True, True], "addresses": [IPV4, IPV6], "after": [not reference] * 2,
                "rule": not reference, "domain": False, "fake": False,
            }
            print(binary.name, raw.strip())
            failed |= json.loads(raw) != expected
    return int(failed)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--inside":
        print(json.dumps(inspect(Path(sys.argv[2]))))
    else:
        raise SystemExit(main())
