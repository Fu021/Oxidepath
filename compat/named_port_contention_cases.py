"""多个命名监听器争用同一端口时与固定版对比。

固定版逐个处理新配置中的监听器：名称已存在且配置未变时保留，配置变化时先关闭同名旧监听器再
绑定，绑定失败的监听器不登记；新配置中不再出现的名称最后才关闭。处理顺序来自 Go map 遍历，
因此用例只记录与顺序无关的结果：启动时只有一个监听器占到端口，以及同名保留、改名、换类型和
失败后保留登记的重载结果。每个重载序列分别用 `force=true` 和普通 `PUT /configs` 提交。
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

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from shadowsocks_cases import stream_origin  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "named_port_contention_expected.json"


def identify(port, echo):
    """Reports which protocol answers on `port`: `http`, `socks` or `closed`."""
    try:
        with socket.create_connection((LOOPBACK, port), timeout=1) as client:
            client.sendall(f"CONNECT {LOOPBACK}:{echo} HTTP/1.1\r\n\r\n".encode())
            if client.recv(12).startswith(b"HTTP/1.1 200"):
                return "http"
        with socket.create_connection((LOOPBACK, port), timeout=1) as client:
            client.sendall(b"\x05\x01\x00")
            if client.recv(2) == b"\x05\x00":
                return "socks"
        return "other"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "other"


def started(port, echo):
    """Waits for the listeners, which the reference starts after its controller."""
    deadline = time.monotonic() + TIMEOUT
    while (state := identify(port, echo)) == "closed" and time.monotonic() < deadline:
        time.sleep(0.05)
    return state


def named(name, kind, port):
    return {"name": name, "type": kind, "listen": LOOPBACK, "port": port}


def submit(controller, config, force):
    path = "/configs?force=true" if force else "/configs"
    return request(controller, path, "PUT", value={"payload": json.dumps(config)})["status"]


def exercise(binary):
    from run import running_process

    results = {}
    with stream_origin() as echo:
        controller, port = available_ports(2)
        base = {"external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "mode": "direct"}
        config = base | {"listeners": [named("A", "http", port), named("B", "socks", port)]}
        with running_process(binary, json.dumps(config), controller):
            wait_for_controller(controller)
            results["startup-one-listener"] = started(port, echo) in ("http", "socks")
            results["startup-controller"] = request(controller, "/version")["status"]

        sequences = {
            # B cannot bind while A keeps the port; B stays unregistered, so removing A frees the port.
            "add-then-drop-holder": [
                [named("A", "http", "{port}"), named("B", "socks", "{port}")],
                [named("B", "socks", "{port}")],
                [],
            ],
            # The new name binds before the removed name is closed.
            "rename": [[named("B", "http", "{port}")], [named("B", "http", "{port}")]],
            "change-type": [[named("A", "socks", "{port}")]],
            "change-port": [[named("A", "http", "{other}")], [named("B", "socks", "{port}")]],
        }
        for label, steps in sequences.items():
            for force in (True, False):
                controller, port_now, other = available_ports(3)
                base = {"external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET, "mode": "direct"}

                def resolve(listeners):
                    return [
                        listener | {"port": {"{port}": port_now, "{other}": other}[listener["port"]]}
                        for listener in listeners
                    ]

                with running_process(
                    binary, json.dumps(base | {"listeners": [named("A", "http", port_now)]}), controller,
                ):
                    wait_for_controller(controller)
                    observed = [started(port_now, echo)]
                    for listeners in steps:
                        status = submit(controller, base | {"listeners": resolve(listeners)}, force)
                        observed.append([status, identify(port_now, echo), identify(other, echo)])
                results[f"{label}-{'force' if force else 'put'}"] = observed
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite named_port_contention_expected.json.")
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
            print(f"named-port-contention: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
