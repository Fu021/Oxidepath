"""Observe PATCH /configs dynamic top-level TUN toggling and reconfiguration in an isolated netns."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream


PROXY = "10.0.0.1"
CLIENT = "10.0.0.2"
ORIGIN = "10.0.0.3"
VIEW_FIELDS = ("enable", "device", "stack", "mtu", "auto-route", "auto-detect-interface", "dns-hijack")


def command(*args):
    subprocess.run(args, check=True, capture_output=True, text=True)


def device_info(name):
    result = subprocess.run(["ip", "-j", "link", "show", "dev", name], capture_output=True, text=True)
    if result.returncode != 0 or not result.stdout.strip():
        return None
    item = json.loads(result.stdout)[0]
    return {"exists": True, "mtu": item.get("mtu")}


def wait_device(name, present=True, timeout=4.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = device_info(name)
        if bool(info) == present:
            return info
        time.sleep(0.05)
    return device_info(name)


def probe_tun_tcp(dev, origin_port):
    command("ip", "route", "replace", f"{ORIGIN}/32", "dev", dev)
    try:
        with socket.create_connection((ORIGIN, origin_port), timeout=3) as sock:
            sock.settimeout(3)
            sock.sendall(b"tun-patch-ping")
            return sock.recv(64) == b"tun-patch-ping"
    except OSError:
        return False
    finally:
        subprocess.run(["ip", "route", "del", f"{ORIGIN}/32", "dev", dev], capture_output=True)


def run_cases(binary):
    command("ip", "link", "set", "lo", "up")
    for addr in (PROXY, CLIENT, ORIGIN):
        command("ip", "addr", "add", f"{addr}/32", "dev", "lo")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((ORIGIN, 0))
    server.listen(16)
    origin_port = server.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                break

            def echo(sock):
                with sock:
                    while True:
                        data = sock.recv(4096)
                        if not data:
                            break
                        sock.sendall(data)

            threading.Thread(target=echo, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    results = {}
    env = dict(os.environ, DISABLE_LOOPBACK_DETECTOR="true")

    try:
        # 1. Start with tun.enable=false and preconfigured fields; toggle, switch, omit enable, reject invalid stack, disable.
        with tempfile.TemporaryDirectory() as directory, stream_origin() as ready:
            proxy, controller = available_ports(2)
            cfg = {
                "mixed-port": proxy,
                "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "ipv6": True,
                "tun": {
                    "enable": False,
                    "device": "utun-a",
                    "stack": "gvisor",
                    "auto-route": False,
                    "auto-detect-interface": False,
                    "mtu": 1400,
                    "dns-hijack": ["198.18.0.2:53"],
                },
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,DIRECT"],
            }
            cfg_path = Path(directory) / "config.yaml"
            cfg_path.write_text(json.dumps(cfg))
            proc = subprocess.Popen(
                [binary, "-d", directory, "-f", str(cfg_path)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
            )
            try:
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)

                def view():
                    body = request(controller, "/configs")["body"]["tun"]
                    return {k: body.get(k) for k in VIEW_FIELDS}

                results["tun-patch-init-view"] = view()
                results["tun-patch-init-dev"] = device_info("utun-a")

                results["tun-patch-enable-status"] = request(
                    controller, "/configs", "PATCH", value={"tun": {"enable": True}},
                )["status"]
                results["tun-patch-enable-dev"] = wait_device("utun-a", True)
                results["tun-patch-enable-view"] = view()
                results["tun-patch-enable-tcp"] = probe_tun_tcp("utun-a", origin_port)

                results["tun-patch-mode-status"] = request(
                    controller, "/configs", "PATCH", value={"mode": "direct"},
                )["status"]
                results["tun-patch-mode-dev"] = device_info("utun-a")
                results["tun-patch-mode-view"] = view()
                results["tun-patch-mode-tcp"] = probe_tun_tcp("utun-a", origin_port)

                results["tun-patch-switch-status"] = request(
                    controller, "/configs", "PATCH",
                    value={"tun": {"enable": True, "device": "utun-b", "stack": "system", "mtu": 1440}},
                )["status"]
                results["tun-patch-switch-old-dev"] = wait_device("utun-a", False)
                results["tun-patch-switch-new-dev"] = wait_device("utun-b", True)
                results["tun-patch-switch-view"] = view()
                results["tun-patch-switch-tcp"] = probe_tun_tcp("utun-b", origin_port)

                results["tun-patch-omit-enable-status"] = request(
                    controller, "/configs", "PATCH", value={"tun": {}},
                )["status"]
                results["tun-patch-omit-enable-dev"] = wait_device("utun-b", False)
                results["tun-patch-omit-enable-view"] = view()

                results["tun-patch-reenable-status"] = request(
                    controller, "/configs", "PATCH", value={"tun": {"enable": True}},
                )["status"]
                results["tun-patch-reenable-dev"] = wait_device("utun-b", True)
                results["tun-patch-reenable-view"] = view()
                results["tun-patch-reenable-tcp"] = probe_tun_tcp("utun-b", origin_port)

                results["tun-patch-bad-stack-status"] = request(
                    controller, "/configs", "PATCH", value={"tun": {"enable": True, "stack": "bogus"}},
                )["status"]
                results["tun-patch-bad-stack-dev"] = device_info("utun-b")
                results["tun-patch-bad-stack-view"] = view()

                results["tun-patch-disable-status"] = request(
                    controller, "/configs", "PATCH", value={"tun": {"enable": False}},
                )["status"]
                results["tun-patch-disable-dev"] = wait_device("utun-b", False)
                results["tun-patch-disable-view"] = view()
            finally:
                proc.terminate()
                proc.wait(timeout=5)

        # 2. Start without any tun section, then dynamically enable TUN via PATCH /configs.
        with tempfile.TemporaryDirectory() as directory, stream_origin() as ready:
            proxy, controller = available_ports(2)
            cfg = {
                "mixed-port": proxy,
                "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,DIRECT"],
            }
            cfg_path = Path(directory) / "config.yaml"
            cfg_path.write_text(json.dumps(cfg))
            proc = subprocess.Popen(
                [binary, "-d", directory, "-f", str(cfg_path)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
            )
            try:
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                body = request(controller, "/configs")["body"]["tun"]
                results["tun-patch-notun-init-view"] = {k: body.get(k) for k in VIEW_FIELDS}
                results["tun-patch-notun-enable-status"] = request(
                    controller, "/configs", "PATCH",
                    value={"tun": {"enable": True, "device": "utun-c", "auto-route": False, "auto-detect-interface": False}},
                )["status"]
                results["tun-patch-notun-enable-dev"] = wait_device("utun-c", True)
                body = request(controller, "/configs")["body"]["tun"]
                results["tun-patch-notun-enable-view"] = {k: body.get(k) for k in VIEW_FIELDS}
                results["tun-patch-notun-enable-tcp"] = probe_tun_tcp("utun-c", origin_port)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    finally:
        server.close()
    return results


if __name__ == "__main__":
    print(json.dumps(run_cases(sys.argv[1])))
