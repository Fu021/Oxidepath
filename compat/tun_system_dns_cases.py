"""在独立网络中记录 TUN 对 systemd-resolved 的设置，不调用宿主机的 resolvectl。"""

import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT
from dns_cases import dns_query
from reload_cases import available_ports, update, wait_for_controller
from tun_cases import DEVICE, command, wait_for_device


def verify(reference, candidate=None):
    arguments = [str(reference.resolve())]
    if candidate is not None:
        arguments.append(str(candidate.resolve()))
    subprocess.run(
        ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), "--inside", *arguments],
        check=True, timeout=90,
    )


def check(binary, named, mode, reference):
    from run import running_service

    controller, = available_ports(1)
    config = {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "ipv6": False,
        "hosts": {"tun-origin.test": "203.0.113.31"}, "rules": ["MATCH,DIRECT"],
    }
    tun = {
        "device": DEVICE, "stack": "gvisor", "auto-route": True,
        "auto-detect-interface": False, "inet6-address": [],
    }
    if mode:
        tun["dns-mode"] = mode
    if named:
        config["listeners"] = [tun | {"type": "tun", "name": "dns", "inet4-address": ["198.18.0.1/30"]}]
    else:
        config["tun"] = tun | {"enable": True, "dns-hijack": []}
    dns = {"use-system-hosts": False, "nameserver": ["rcode://refused"]}
    setup = [f"domain {DEVICE} ~.", f"default-route {DEVICE} true", f"dns {DEVICE} 198.18.0.2"]
    revert = [f"revert {DEVICE}"]
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "calls"
        log.touch()
        ctl = Path(folder) / "resolvectl"
        ctl.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$DNS_CALLS"\n')
        ctl.chmod(0o700)
        env = {
            "PATH": folder, "DNS_CALLS": str(log), "SKIP_SYSTEM_IPV6_CHECK": "true",
            "DBUS_SYSTEM_BUS_ADDRESS": f"unix:path={folder}/no-bus",
        }
        expected = []
        managed = False
        with running_service(binary, json.dumps(config), controller, environment=env):
            wait_for_controller(controller)
            previous = None
            for enabled in (None, True, True, False, True):
                if enabled is not None:
                    payload = json.dumps(config | {"dns": dns | {"enable": enabled}})
                    assert update(controller, payload=payload)["status"] == 204
                wait_for_device()
                current = socket.if_nametoindex(DEVICE)
                # 固定版无解析器也接管系统 DNS，发给 TUN 的查询仍然返回 SERVFAIL（#3559）。
                should_manage = mode != "disabled" and (reference or bool(enabled))
                if managed != should_manage:
                    managed = should_manage
                    expected.extend(setup if managed else revert)
                elif previous is not None:
                    assert current == previous, "unchanged system DNS settings replaced the TUN"
                previous = current
                reply = dns_query(53, "tun-origin.test.", "A", address="198.18.0.2")
                if enabled:
                    assert reply["answers"] and reply["answers"][0][-1] == "203.0.113.31", reply
                else:
                    assert reply == {"flags": "8102", "answers": []}, reply
                deadline = time.monotonic() + TIMEOUT
                while len(log.read_text().splitlines()) < len(expected) and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert log.read_text().splitlines() == expected, (named, mode, enabled, expected, log.read_text())
        # 固定版退出时只显式关闭顶层 TUN；Oxidepath 对命名监听器也执行 revert。
        if managed and not (reference and named):
            expected.extend(revert)
        assert log.read_text().splitlines() == expected, (named, expected, log.read_text())


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or sys.argv[1] != "--inside":
        raise SystemExit("Run through tun_cases.py in an isolated network namespace")
    command("ip", "link", "set", "lo", "up")
    command("ip", "link", "add", "d0", "type", "dummy")
    command("ip", "link", "set", "d0", "up")
    command("ip", "route", "add", "default", "dev", "d0")
    for named, mode in ((False, None), (False, "disabled"), (True, "native")):
        check(Path(sys.argv[2]), named, mode, True)
        if len(sys.argv) == 4:
            check(Path(sys.argv[3]), named, mode, False)
