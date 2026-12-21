"""Top-level `iptables`: rules, routes and cleanup managed for the TPROXY port.

Each scenario runs in its own user and network namespace created with
`unshare -rn`, so the commands issued by the binary only touch that namespace.
A dummy interface `d0` carries the default route. The snapshot keeps the
mangle, nat and filter tables from `iptables-save` without counters, the IPv4
policy rules, routing table 0x2d0 and `net.ipv4.ip_forward`.
"""

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PROXY = "10.0.0.1"
UPSTREAM = "10.0.0.3"
INTERCEPTED = "198.19.0.10"
DIRECT = "198.19.0.20"
MIXED, CONTROLLER, TPROXY, DNS, HTTP_UPSTREAM = range(18180, 18185)
TIMEOUT = 5
SCENARIOS = (
    "lo-default", "interface-bypass", "routing-mark", "reload", "stale", "config-check",
    "error-tproxy-port", "error-dns-disabled", "error-dns-listen", "error-tun", "error-no-iptables",
)


def exercise_iptables(binary):
    script = Path(__file__).resolve()
    results = {}
    for scenario in SCENARIOS:
        result = subprocess.run(
            ["unshare", "-rn", sys.executable, "-B", str(script), "--inside", str(Path(binary).resolve()),
             "--scenario", scenario],
            capture_output=True, text=True, timeout=120, cwd=script.parent,
        )
        if result.returncode != 0:
            raise RuntimeError(f"iptables scenario {scenario} failed:\n{result.stdout}\n{result.stderr}")
        for key, value in json.loads(result.stdout.strip().splitlines()[-1]).items():
            results[f"iptables-{scenario}-{key}"] = value
    return results


def sh(command, check=True):
    return subprocess.run(command.split(), check=check, capture_output=True, text=True).stdout


def routes(table):
    # A table without routes does not exist and `ip` exits with status 2.
    return sh(f"ip -4 route show table {table}", check=False).splitlines()


def setup_network():
    for command in (
        "ip link set lo up",
        "ip link add d0 type dummy",
        "ip link set d0 up",
        f"ip addr add {PROXY}/24 dev d0",
        f"ip addr add {UPSTREAM}/24 dev d0",
        "ip route add default dev d0",
        # Counts packets sent with the default routing mark before mangle runs.
        "iptables -t raw -A OUTPUT -m mark --mark 0x86e",
        "iptables -t raw -A OUTPUT -m mark --mark 0x63",
    ):
        sh(command)


def core_chains(line):
    """mihomo 与 Oxidepath 的链各用自身名称作前缀，比较前统一为 `core_`。"""
    return re.sub(r"\b(?:mihomo|oxidepath)_", "core_", line)


def snapshot():
    tables = []
    for table in ("filter", "mangle", "nat"):
        lines = sh(f"iptables-save -t {table}").splitlines()
        tables.append([
            core_chains(line.split(" [")[0] if line.startswith(":") else line)
            for line in lines if not line.startswith("#")
        ])
    return {
        "filter": tables[0], "mangle": tables[1], "nat": tables[2],
        "rules": sh("ip -4 rule show").splitlines(),
        "table": routes(720),
        "forward": Path("/proc/sys/net/ipv4/ip_forward").read_text().strip(),
    }


def marked_packets(expected):
    """Reads the per-mark counters, waiting briefly for the proxy's asynchronous dial to send its SYN."""
    deadline = time.monotonic() + 2
    while True:
        counts = {}
        for line in sh("iptables -t raw -L OUTPUT -v -x -n").splitlines()[2:]:
            fields = line.split()
            counts[fields[-1]] = int(fields[0]) > 0
        if counts.get(expected) or time.monotonic() > deadline:
            return counts
        time.sleep(0.02)


def configuration(iptables, *, tproxy=True, dns=None, extra=""):
    dns = {"enable": True, "listen": f"127.0.0.1:{DNS}", "nameserver": ["127.0.0.1:9"]} if dns is None else dns
    text = (
        f"mixed-port: {MIXED}\nexternal-controller: '127.0.0.1:{CONTROLLER}'\nlog-level: debug\n"
        f"dns: {json.dumps(dns)}\n"
        "proxies: [{name: Up, type: http, server: " f"'{UPSTREAM}', port: {HTTP_UPSTREAM}" "}]\n"
        f"rules: ['IP-CIDR,{DIRECT}/32,DIRECT', 'MATCH,Up']\n{extra}"
    )
    if tproxy:
        text += f"tproxy-port: {TPROXY}\n"
    if iptables is not None:
        text += f"iptables: {json.dumps(iptables)}\n"
    return text


class Process:
    def __init__(self, binary, contents, directory, environment=None):
        import run

        self.directory = Path(directory)
        (self.directory / "config.yaml").write_text(contents, encoding="utf-8")
        self.log = (self.directory / "proxy.log").open("w+", encoding="utf-8")
        self.process = subprocess.Popen(
            [binary, "-d", self.directory, "-f", self.directory / "config.yaml"],
            stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log,
            env=run.binary_env(self.directory) | (environment or {}),
        )

    def settle(self, applied):
        """Waits for the rules (or the exit) and returns the exit code if any."""
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                return self.process.returncode
            if applied():
                time.sleep(0.5)
                return self.process.poll()
            time.sleep(0.05)
        return self.process.poll()

    def stop(self, sig=signal.SIGTERM):
        if self.process.poll() is None:
            self.process.send_signal(sig)
            try:
                self.process.wait(TIMEOUT)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                LOGS.extend(iptables_log(self.directory / "proxy.log"))
                return "hung"
        LOGS.extend(iptables_log(self.directory / "proxy.log"))
        return self.process.returncode


# iptables 相关日志：固定版在同一个 goroutine 中依次执行命令，行序可以比较。
LOGS = []
LOG_LINE = re.compile(r'level=(\w+) msg=(".*"|\S+)$')


def iptables_log(path):
    """Log lines about iptables; lines outside the logrus format are kept raw."""
    lines = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = LOG_LINE.search(raw)
        if not match:
            if "iptables" in raw.lower():
                lines.append(f"raw {core_chains(raw.strip())}")
            continue
        message = json.loads(match[2]) if match[2].startswith('"') else match[2]
        if "iptables" in message.lower():
            lines.append(f"{match[1]} {core_chains(message)}")
    return lines


def installed():
    mangle = core_chains(sh("iptables-save -t mangle"))
    return ":core_output" in mangle and "-j core_output" in mangle


def listening(port):
    with socket.socket() as probe:
        try:
            probe.connect(("127.0.0.1", port))
            return True
        except OSError:
            return False


def routing_mark():
    from controller_cases import request

    return request(CONTROLLER, "/configs")["body"]["routing-mark"]


def put_config(contents):
    from controller_cases import request

    return request(CONTROLLER, "/configs?force=true", method="PUT", value={"payload": contents})["status"]


class ConnectRecorder:
    """HTTP CONNECT upstream that records requested targets."""

    def __init__(self):
        self.targets = []
        self.socket = socket.create_server((UPSTREAM, HTTP_UPSTREAM))
        self.socket.settimeout(0.2)
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stopped.is_set():
            try:
                connection, _ = self.socket.accept()
            except OSError:
                continue
            with connection:
                connection.settimeout(TIMEOUT)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = connection.recv(1024)
                    if not chunk:
                        break
                    data += chunk
                line = data.split(b"\r\n", 1)[0].decode(errors="replace")
                self.targets.append(line.split(" ")[1] if line.startswith("CONNECT ") else line)
                connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                try:
                    payload = connection.recv(64)
                    connection.sendall(payload[::-1])
                except OSError:
                    pass

    def close(self):
        self.stopped.set()
        self.thread.join(2)
        self.socket.close()


def intercepted_echo():
    try:
        with socket.create_connection((INTERCEPTED, 7000), TIMEOUT) as client:
            client.sendall(b"abc")
            client.settimeout(TIMEOUT)
            return client.recv(16).decode()
    except OSError as error:
        return type(error).__name__


def direct_attempt():
    with socket.socket() as client:
        client.settimeout(1)
        try:
            client.connect((DIRECT, 7000))
            return "connected"
        except OSError as error:
            return type(error).__name__


def run_scenario(binary, scenario):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    setup_network()
    results = run_scenario_steps(binary, scenario)
    results["log"] = LOGS
    return results


def run_scenario_steps(binary, scenario):
    results = {}
    with tempfile.TemporaryDirectory() as directory:
        if scenario == "lo-default":
            process = Process(binary, configuration({"enable": True}), directory)
            results["exit"] = process.settle(installed)
            results["running"] = snapshot()
            results["routing-mark"] = routing_mark()
            results["stop"] = process.stop()
            results["stopped"] = snapshot()
        elif scenario == "interface-bypass":
            recorder = ConnectRecorder()
            try:
                config = configuration({
                    "enable": True, "inbound-interface": "d0", "dns-redirect": False,
                    "bypass": ["10.9.0.0/16", "bogus", "fd00::/8"],
                })
                process = Process(binary, config, directory)
                results["exit"] = process.settle(installed)
                results["running"] = snapshot()
                results["echo"] = intercepted_echo()
                results["targets"] = list(recorder.targets)
                results["direct"] = direct_attempt()
                results["marked"] = marked_packets("0x86e")
                results["stop"] = process.stop()
                results["stopped"] = snapshot()
            finally:
                recorder.close()
        elif scenario == "routing-mark":
            config = configuration({"enable": True, "inbound-interface": "d0", "dns-redirect": False},
                                   extra="routing-mark: 99\n")
            process = Process(binary, config, directory)
            results["exit"] = process.settle(installed)
            results["running"] = snapshot()
            results["routing-mark"] = routing_mark()
            results["direct"] = direct_attempt()
            results["marked"] = marked_packets("0x63")
            results["stop"] = process.stop()
            results["stopped"] = snapshot()
        elif scenario == "reload":
            first = configuration({"enable": True, "bypass": ["10.9.0.0/16"]})
            process = Process(binary, first, directory)
            results["exit"] = process.settle(installed)
            results["first"] = snapshot()
            results["changed-status"] = put_config(configuration({
                "enable": True, "inbound-interface": "d0", "dns-redirect": False, "bypass": ["10.8.0.0/16"],
            }))
            time.sleep(0.5)
            results["changed"] = snapshot()
            results["removed-status"] = put_config(configuration(None))
            time.sleep(0.5)
            results["removed"] = snapshot()
            results["removed-routing-mark"] = routing_mark()
            results["restored-status"] = put_config(first)
            time.sleep(0.5)
            results["restored"] = snapshot()
            results["stop"] = process.stop()
            results["stopped"] = snapshot()
        elif scenario == "stale":
            config = configuration({"enable": True})
            crashed = Process(binary, config, directory)
            results["first-exit"] = crashed.settle(installed)
            results["killed"] = crashed.stop(signal.SIGKILL)
            results["after-kill"] = snapshot()
            restarted = Process(binary, config, directory)
            results["exit"] = restarted.settle(lambda: listening(MIXED))
            time.sleep(0.5)
            results["running"] = snapshot()
            results["stop"] = restarted.stop()
            results["stopped"] = snapshot()
        elif scenario == "config-check":
            path = Path(directory) / "config.yaml"
            path.write_text(configuration({"enable": True}), encoding="utf-8")
            import run

            checked = subprocess.run([binary, "-d", directory, "-t", "-f", path], capture_output=True,
                                     timeout=TIMEOUT, env=run.binary_env(Path(directory)))
            results["exit"] = checked.returncode
            results["after"] = snapshot()
        else:
            environment = None
            if scenario == "error-tproxy-port":
                config = configuration({"enable": True}, tproxy=False)
            elif scenario == "error-dns-disabled":
                config = configuration({"enable": True}, dns={"enable": False})
            elif scenario == "error-dns-listen":
                config = configuration({"enable": True}, dns={"enable": True, "listen": f":{DNS}",
                                                              "nameserver": ["127.0.0.1:9"]})
            elif scenario == "error-tun":
                config = configuration({"enable": True}, extra="tun: {enable: true, stack: system, auto-route: false}\n")
            else:
                tools = Path(directory) / "bin"
                tools.mkdir()
                for tool in ("ip", "sysctl"):
                    (tools / tool).symlink_to(sh(f"which {tool}").strip())
                environment = {"PATH": str(tools)}
                config = configuration({"enable": True})
            process = Process(binary, config, directory, environment)
            deadline = time.monotonic() + TIMEOUT
            while process.process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            results["exit"] = process.stop()
            results["after"] = snapshot()
    return results


def main():
    parser = argparse.ArgumentParser(description="Compare the top-level iptables automation.")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--scenario", help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.environ.setdefault("SKIP_SYSTEM_IPV6_CHECK", "true")
    if args.inside:
        print(json.dumps(run_scenario(str(args.inside), args.scenario)))
        return
    import run
    with tempfile.TemporaryDirectory() as directory:
        reference = run.install_reference(args.reference_archive, Path(directory))
        observed = exercise_iptables(reference)
        run.compare(observed, exercise_iptables(reference), "reference repeat")
        if args.observe:
            print(json.dumps(observed, ensure_ascii=False, indent=2))
        else:
            expected = json.loads(Path(__file__).with_name("iptables_expected.json").read_text())
            run.compare(expected, observed, "reference")
        if args.candidate:
            run.compare(observed, exercise_iptables(args.candidate), "candidate")
            print(f"Candidate matches reference on {len(observed)} iptables scenarios.")
        else:
            print(f"Reference repeated consistently on {len(observed)} iptables scenarios.")


if __name__ == "__main__":
    main()
