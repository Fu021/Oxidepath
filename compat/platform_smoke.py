"""在任一受支持的系统上验证发布的程序，并可与同平台的固定版 mihomo 对照。

    python3 compat/platform_smoke.py PROGRAM [--reference REFERENCE] [--tun] [--json FILE]

只用标准库、回环服务和临时目录。`--tun` 需要管理员权限，会设置路由和 DNS，请在隔离环境运行。
TUN 路由只接管文档保留网段和 fake-IP 网段，`--windows-strict` 还会临时限制系统的 IPv6 和 DNS。
其他架构的程序用 `--launcher "qemu-mips-static"` 运行，Android 设备上的程序
用 `--adb` 运行。即使固定版也出错，基本转发和受支持系统上的 TUN 测试仍须通过。
TUN 的内存分别在空闲、8 个并发下载尚未结束时和结束 3 秒后采样。强杀当场的残留只作记录，
重新启用并正常退出后须清理干净。
"""

import argparse
import concurrent.futures
import contextlib
import errno
import http.client
import http.server
import json
import os
import random
import re
import shlex
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

WINDOWS = os.name == "nt"
MACOS = sys.platform == "darwin"
FREEBSD = sys.platform.startswith("freebsd")
LINUX = sys.platform.startswith("linux")

SECRET = "smoke"
PROBE = b"platform smoke\n"
BIG = bytes(range(256)) * 4096
# RFC 5737 保留给文档的网段，正常网络中不会用到。
TEST_NETWORK = "198.51.100"
# Android 模拟器访问宿主机 127.0.0.1 的专用地址。只在受控模拟器的包名测试中使用。
AVD_HOST = "10.0.2.2"
TUN_LOAD_HOST = f"{TEST_NETWORK}.14"
TUN_CHUNK = b"x" * 65536
FAKE_NETWORK = "198.18."
FAKE_NAME = "site.fake.smoke.test"
LAN_UDP_NAME = "udp.fake.smoke.test"
TUN_DEVICE = "utun225" if MACOS else "smoketun"


class Failure(Exception):
    pass


def windows_adapter_check(route_recovery, remote):
    return (WINDOWS and route_recovery and not remote and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")


def receive(stream, size):
    data = b""
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connection closed early")
        data += chunk
    return data


def read_head(stream):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = stream.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed before the end of the head")
        data += chunk
    return data


def parse_address(kind, stream):
    if kind == 1:
        host = socket.inet_ntop(socket.AF_INET, receive(stream, 4))
    elif kind == 4:
        host = socket.inet_ntop(socket.AF_INET6, receive(stream, 16))
    else:
        host = receive(stream, receive(stream, 1)[0]).decode()
    return host, struct.unpack("!H", receive(stream, 2))[0]


class Threaded(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = not WINDOWS
    request_queue_size = 256

    def handle_error(self, request, client_address):
        pass


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    release = threading.Event()

    def do_GET(self):
        body = BIG if self.path.endswith("/big") else PROBE
        if self.path.endswith("/hold"):
            self.release.wait(20)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.path == "/sampling/big":
            self.wfile.write(body[:65536])
            self.server.ready.wait()
            self.server.resume.wait(30)
            body = body[65536:]
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Node(socketserver.BaseRequestHandler):
    """一个 SOCKS5 出站节点，自己回答所有请求并写明收到的目标。"""

    def handle(self):
        stream = self.request
        stream.settimeout(20)
        _, methods = receive(stream, 2)
        receive(stream, methods)
        stream.sendall(b"\x05\x00")
        _, command, _, kind = receive(stream, 4)
        host, port = parse_address(kind, stream)
        if command != 1:
            stream.sendall(b"\x05\x07\x00\x01" + bytes(6))
            return
        stream.sendall(b"\x05\x00\x00\x01" + bytes(6))
        read_head(stream)
        body = f"via {host}:{port}\n".encode()
        head = b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n"
        if host != TUN_LOAD_HOST:
            stream.sendall(head % len(body) + body)
            return
        stream.sendall(head % (len(TUN_CHUNK) + len(body)) + TUN_CHUNK)
        # 每个下载都已开始，最后一段等采完内存再发送。
        self.server.ready.wait()
        self.server.resume.wait(30)
        stream.sendall(body)


class Nameserver(socketserver.BaseRequestHandler):
    """基于 TCP 的 DNS 上游，每个名称的 A 记录都是 127.0.0.1。"""

    def handle(self):
        self.request.settimeout(20)
        with contextlib.suppress(OSError):
            while True:
                size = struct.unpack("!H", receive(self.request, 2))[0]
                answer = answer_dns(receive(self.request, size))
                self.request.sendall(struct.pack("!H", len(answer)) + answer)


def question_end(message):
    position = 12
    while message[position]:
        position += message[position] + 1
    return position + 5


def answer_dns(query):
    end = question_end(query)
    is_a = struct.unpack("!H", query[end - 4:end - 2])[0] == 1
    head = query[:2] + struct.pack("!HHHHH", 0x8180, 1, int(is_a), 0, 0)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([127, 0, 0, 1])
    return head + query[12:end] + (record if is_a else b"")


def dns_query(name):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack("!HHHHHH", 0x5353, 0x100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)


def first_address(answer):
    if struct.unpack("!H", answer[6:8])[0] == 0:
        return ""
    end = question_end(answer)
    return socket.inet_ntoa(answer[end + 12:end + 16])


def free_ports(count):
    ports = []
    with contextlib.ExitStack() as reserved:
        # 同一端口还要用于 UDP，两种协议都空闲才可用。
        for _ in range(128 * count):
            # Windows 新建 Wintun 后可能重新划分动态端口，令之前可以绑定
            # 的 UDP 端口在重启时返回 WSAEACCES。保留同端口重启检查。
            port = random.randrange(20_000, 49_152) if sys.platform == "win32" else 0
            with contextlib.ExitStack() as pair:
                tcp = pair.enter_context(socket.socket())
                udp = pair.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                try:
                    tcp.bind(("127.0.0.1", port))
                    udp.bind(tcp.getsockname())
                except OSError as exc:
                    if exc.errno not in (errno.EADDRINUSE, errno.EACCES, 10013, 10048):
                        raise
                    continue
                ports.append(tcp.getsockname()[1])
                reserved.enter_context(pair.pop_all())
            if len(ports) == count:
                break
    if len(ports) != count:
        raise Failure(f"could not reserve {count} loopback ports for TCP and UDP")
    return ports


class Fixtures:
    def __enter__(self):
        self.servers = [
            Threaded(("127.0.0.1", 0), Origin), Threaded(("127.0.0.1", 0), Node), Threaded(("127.0.0.1", 0), Nameserver),
        ]
        self.origin, self.node, self.nameserver = (server.server_address[1] for server in self.servers)
        self.origin_server, self.node_server = self.servers[:2]
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.echo = self.udp.getsockname()[1]
        threading.Thread(target=self.serve_udp, daemon=True).start()
        return self

    def serve_udp(self):
        while True:
            try:
                data, source = self.udp.recvfrom(65535)
                self.udp.sendto(data[::-1], source)
            except ConnectionResetError:
                continue
            except OSError:
                return

    def __exit__(self, *_):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.udp.close()


def output(command, timeout=60):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return result.returncode, result.stdout.decode(errors="replace")


class Local:
    """在本机运行的程序。"""

    remote = False

    def __init__(self, launcher):
        self.launcher = launcher
        self.linux = LINUX

    def prepare(self, program, _ports):
        self.root = Path(tempfile.mkdtemp(prefix="oxsmoke-"))
        self.home = str(self.root)
        self.program = [*self.launcher, str(Path(program).resolve())]

    def write(self, name, text):
        (self.root / name).write_text(text, encoding="utf-8")

    def path(self, name):
        return str(self.root / name)

    def run(self, *arguments):
        return output([*self.program, *arguments])

    def shell(self, command, *, required=False):
        try:
            code, text = output(shlex.split(command))
        except (OSError, subprocess.TimeoutExpired):
            if required:
                raise
            return ""
        if required and (code or not text.strip()):
            raise Failure(f"{command} exited with {code}: {text.strip() or 'empty output'}")
        return text

    def start(self, *arguments):
        if hasattr(self, "process") and self.running():
            raise Failure("previous process is still running")
        if WINDOWS:
            # 没有控制台的运行器也需要和新进程共享控制台，才能定向发送 CTRL_BREAK_EVENT。
            import ctypes
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            if not kernel.GetConsoleCP() and not kernel.AllocConsole():
                raise ctypes.WinError(ctypes.get_last_error())
        self.log = open(self.root / "log.txt", "ab")
        flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {}
        try:
            self.process = subprocess.Popen(
                [*self.program, *arguments], stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT, **flags,
            )
        except BaseException:
            self.log.close()
            raise

    def running(self):
        return self.process.poll() is None

    def stop(self, force=False):
        try:
            if not self.running():
                raise Failure(f"process exited before stop (exit {self.process.returncode})")
            if force:
                self.process.kill()
            elif WINDOWS:
                self.process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                self.process.terminate()
            status = self.process.wait(20)
            return True if force or status == 0 else f"exit {status}"
        except (OSError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait()
            raise
        finally:
            self.log.close()

    def read_log(self):
        try:
            return (self.root / "log.txt").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def rss(self):
        pid = self.process.pid
        if self.linux:
            text = Path(f"/proc/{pid}/status").read_text()
            return int(re.search(r"VmRSS:\s+(\d+)", text)[1])
        if WINDOWS:
            from windows_guard import working_set_kib
            return working_set_kib(pid)
        return int(output(["ps", "-o", "rss=", "-p", str(pid)])[1].strip())

    def fetch(self, host, port, timeout=5):
        """不经代理端口直接连接，用来验证 TUN。"""
        with socket.create_connection((host, port), timeout=timeout) as stream:
            stream.sendall(b"GET / HTTP/1.0\r\nHost: smoke\r\n\r\n")
            data = b""
            while chunk := stream.recv(4096):
                data += chunk
        return data.decode(errors="replace")

    def close(self):
        # Windows 释放程序文件稍慢。
        for _ in range(20):
            shutil.rmtree(self.root, ignore_errors=True)
            if not self.root.exists():
                break
            time.sleep(0.25)


class Android(Local):
    """adb 转发回环 TCP 端口。UDP 和 TUN 请求由安装包旁的 android-probe 在设备上发出。"""

    remote = True

    def __init__(self, packages=False):
        self.packages = packages
        self.linux = True
        self.pid = None
        self.observations = []

    def prepare(self, program, ports):
        probe = Path(program).with_name("android-probe")
        if not probe.is_file():
            raise Failure(f"{probe} is missing, build compat/android_probe.c as in compat/android_smoke.sh")
        self.mappings = []
        self.home = self.adb("shell", "mktemp -d /data/local/tmp/oxsmoke.XXXXXX")[1].strip()
        if not re.fullmatch(r"/data/local/tmp/oxsmoke\.[a-zA-Z0-9]+", self.home):
            raise Failure(f"invalid adb temporary directory: {self.home!r}")
        try:
            self.adb("push", str(program), f"{self.home}/program")
            self.adb("push", str(probe), self.path("oxprobe"))
            self.adb("shell", f"chmod 755 {self.home}/program {self.home}/oxprobe")
            self.program = [f"{self.home}/program"]
            inbound, outbound = ports
            for direction, selected in (("forward", inbound), ("reverse", outbound)):
                for port in selected:
                    address = f"tcp:{port}"
                    self.adb(direction, "--no-rebind", address, address)
                    self.mappings.append((direction, address))
        except BaseException:
            self.close()
            raise

    @staticmethod
    def adb(*arguments, check=True):
        code, text = output(["adb", *arguments])
        if check and code:
            raise Failure(f"adb {' '.join(arguments)}: {text}")
        return code, text

    def write(self, name, text):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / name
            source.write_text(text, encoding="utf-8")
            self.adb("push", str(source), self.path(name))

    def path(self, name):
        return f"{self.home}/{name}"

    def run(self, *arguments):
        # Android 7 的动态链接器会向 stderr 输出 DT_FLAGS_1 的警告。
        # 直接保留在日志里，版本仍须由程序的标准输出首行精确匹配。
        command = ["adb", "shell", "-T", shlex.join([*self.program, *arguments])]
        result = subprocess.run(command, stdout=subprocess.PIPE, timeout=60)
        return result.returncode, result.stdout.decode(errors="replace")

    def shell(self, command, *, required=False):
        text = self.adb("shell", command, check=required)[1]
        if required and not text.strip():
            raise Failure(f"adb shell {command}: empty output")
        return text

    def network(self):
        lines = set()
        for command in (
            "ip -o address", "ip rule", "ip -6 rule", "ip route show table all", "ip -6 route show table all",
        ):
            text = self.shell(command, required=True)
            lines.update(line.strip() for line in text.splitlines())
        return lines

    def start(self, *arguments):
        if self.running():
            raise Failure("previous Android process is still running")
        command = shlex.join([*self.program, *arguments])
        text = self.shell(f"nohup {command} >> {self.home}/log.txt 2>&1 < /dev/null & echo pid=$!", required=True)
        match = re.fullmatch(r"pid=(\d+)", text.strip())
        if not match or int(match[1]) <= 1:
            raise Failure(f"invalid Android pid: {text!r}")
        self.pid = int(match[1])

    def running(self, send=None):
        if self.pid is None:
            return False
        # adb 断开也会导致命令失败。只有设备明确回复 stopped 才表示进程已经退出。
        # 发信号前在同一条命令里核对可执行文件，避免误杀复用了 PID 的无关进程。
        proc = f"/proc/{self.pid}"
        action = f"kill -{send} {self.pid} && " if send else ""
        # 在带官方 ARM64 翻译层的 x86_64 Android 模拟器中，binfmt_misc 会将 exe 指向翻译器，
        # 此时额外核对 /proc/<pid>/cmdline 前两项精确等于被测程序路径，绝不放宽到任意进程。
        command = (
            f'exe=$(readlink {proc}/exe 2>/dev/null); '
            f'match=0; if [ "$exe" = "{self.home}/program" ]; then match=1; '
            'elif [ "$exe" = "/system/bin/berberis_program_runner_binfmt_misc_arm64" ] '
            '|| [ "$exe" = "/system/bin/ndk_translation_program_runner_binfmt_misc_arm64" ]; then '
            f'if tr "\\000" "\\n" < {proc}/cmdline 2>/dev/null | sed -n "1,2p" '
            f'| grep -qxF "{self.home}/program"; then match=1; fi; fi; '
            f'if [ "$match" = 1 ]; then {action}echo running; '
            f"elif [ ! -d {proc} ] || grep -q '^State:.*Z' {proc}/status 2>/dev/null; then echo stopped; "
            'elif [ -z "$exe" ]; then echo unreadable; '
            f"else echo 'unexpected executable for pid {self.pid}'; exit 1; fi"
        )
        # 退出中的进程可能已释放 exe，但尚未变为僵尸或从 procfs 消失。
        # 空路径不能证明它已经退出，也绝不能据此发送信号。
        for attempt in range(5):
            state = self.shell(command, required=True).strip()
            if state != "unreadable":
                break
            if attempt == 4:
                raise Failure(f"cannot identify Android process {self.pid}")
            time.sleep(0.1)
        if state == "stopped":
            self.pid = None
            return False
        if state != "running":
            raise Failure(f"unknown Android process state: {state!r}")
        return True

    def stop(self, force=False):
        if not self.running("KILL" if force else "TERM"):
            raise Failure("Android process exited before stop")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if not self.running():
                return True
            time.sleep(0.25)
        self.running("KILL")
        raise Failure("Android process did not stop within 20 seconds")

    def read_log(self):
        return "\n".join([self.shell(f"cat {self.home}/log.txt"), *self.observations])

    def rss(self):
        text = self.shell(f"cat /proc/{self.pid}/status", required=True)
        match = re.search(r"VmRSS:\s+(\d+)", text)
        if not match:
            raise Failure(f"no RSS for Android process {self.pid}")
        return int(match[1])

    def probe(self, mode, server, request, timeout=5, target=None):
        # -T 禁用伪终端，保留 DNS 报文中的零字节和 HTTP 的 CRLF。
        command = [self.path("oxprobe"), mode, server[0], str(server[1]), str(timeout), str(len(request))]
        if target is not None:
            command.append(str(target))
        result = subprocess.run(
            ["adb", "shell", "-T", shlex.join(command)], input=request,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 10,
        )
        if result.returncode or not result.stdout:
            detail = result.stderr.decode(errors="replace").strip()
            raise ConnectionError(f"Android {mode} probe {server} exited with {result.returncode}: {detail}")
        return result.stdout

    def fetch(self, host, port, timeout=5):
        answer = self.probe("http", (host, port), b"GET / HTTP/1.0\r\nHost: smoke\r\n\r\n", timeout)
        if not answer.startswith(b"HTTP/"):
            raise ConnectionError("no HTTP response from Android")
        return answer.decode()

    def resolve(self, server, name, *, tcp=False, relay=None):
        query = dns_query(name)
        header = b""
        if relay is not None:
            header = b"\x00\x00\x00\x01" + socket.inet_aton(server[0]) + struct.pack("!H", server[1])
            server = ("127.0.0.1", relay)
        request = struct.pack("!H", len(query)) + query if tcp else header + query
        answer = self.probe("dns-tcp" if tcp else "udp", server, request)
        if not answer.startswith(header + query[:2]) or len(answer) < len(header) + 12:
            raise Failure("Android probe returned an unexpected DNS reply")
        return first_address(answer[len(header):])

    def socks_udp(self, smoke):
        # adb 不转发 UDP。以设备上的 DNS 监听器为目标，核对 UDP ASSOCIATE 返回的地址和应答。
        stream, (_, port) = smoke.socks("0.0.0.0", 0, command=3)
        with stream:
            address = self.resolve(("127.0.0.1", smoke.dns), "real.smoke.test", relay=port)
        return "ok" if address == "127.0.0.1" else address

    def observe_process(self, smoke, *, shell=False):
        # 上一条连接可能还没从控制器中消失。只认本次 /hold 新建的连接，再核对源端口。
        existing = {c["id"] for c in smoke.api("GET", "/connections")[1]["connections"] or [] if "id" in c}
        Origin.release.clear()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            port = smoke.fixtures.origin
            mode = "socks-shell" if shell else "socks"
            worker = pool.submit(self.probe, mode, ("127.0.0.1", smoke.mixed), smoke.origin_request("/hold"), 35, port)
            try:
                deadline = time.monotonic() + 15
                while True:
                    connections = smoke.api("GET", "/connections")[1]["connections"] or []
                    entries = [
                        c["metadata"] for c in connections
                        if c.get("id") not in existing and str(c["metadata"]["destinationPort"]) == str(port)
                    ]
                    if len(entries) == 1:
                        data = {key: entries[0].get(key) for key in ("process", "processPath", "uid", "sourcePort")}
                        break
                    if worker.done():
                        worker.result()
                        raise Failure("Android /hold connection closed early")
                    if time.monotonic() >= deadline:
                        raise Failure("Android /hold connection not listed")
                    time.sleep(0.2)
            finally:
                Origin.release.set()
            answer = worker.result()
            command, _, response = answer[6:].partition(b"\0")
            if not response.startswith(b"HTTP/") or response.partition(b"\r\n\r\n")[2] != PROBE:
                raise Failure("wrong Android /hold response")
            source, uid = struct.unpack("!HI", answer[:6])
            if str(source) != str(data["sourcePort"]):
                raise Failure("Android /hold connection source port mismatch")
        line = "[Android probe] " + json.dumps(data, ensure_ascii=False)
        self.observations.append(line)
        print(line, flush=True)
        name = command.decode()
        if name != "org.oxidepath.probe:worker" or data["processPath"] != name:
            raise Failure(f"Android processPath does not match argv[0] {name!r}")
        if type(data["uid"]) is not int or data["uid"] != uid or uid != (2000 if shell else 0):
            raise Failure(f"Android process UID mismatch for {mode}: probe {uid}, controller {data['uid']}")
        if shell:
            if not isinstance(data["process"], str) or not data["process"]:
                raise Failure("missing Android shell process name")
            return {key: data[key] for key in ("uid", "process", "processPath")}
        if data["process"] != name:
            raise Failure(f"Android process name does not match {name!r}")
        return "found"

    def close(self):
        for direction, address in self.mappings:
            self.adb(direction, "--remove", address, check=False)
        if self.running():
            self.stop(force=True)
        self.shell(f"rm -rf {self.home}")


class Smoke:
    def __init__(self, host, fixtures, tun, openwrt, windows_strict=False, route_recovery=False):
        self.host = host
        self.fixtures = fixtures
        self.with_tun = tun
        self.openwrt = openwrt
        self.windows_strict = windows_strict
        self.route_recovery = route_recovery
        self.results = {}
        self.memory = {}
        self.mixed, self.controller, self.dns = free_ports(3)
        self.pipe = rf"\\.\pipe\oxsmoke-{os.getpid()}"

    def config(self):
        policy = f"tcp://127.0.0.1:{self.fixtures.nameserver}"
        config = {
            "mixed-port": self.mixed,
            "allow-lan": False,
            "mode": "rule",
            "log-level": "info",
            "ipv6": False,
            "secret": SECRET,
            "external-controller": f"127.0.0.1:{self.controller}",
            "find-process-mode": "always",
            "hosts": {"origin.smoke.test": "127.0.0.1"},
            "dns": {
                "enable": True,
                "listen": f"127.0.0.1:{self.dns}",
                "ipv6": False,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter-mode": "whitelist",
                "fake-ip-filter": ["+.fake.smoke.test"],
                # TUN 打开期间系统的其他查询照常由系统的服务器回答。
                "nameserver": [policy if self.host.remote else "system"],
                "nameserver-policy": {"+.smoke.test": policy},
            },
            "tun": {
                "enable": False,
                "device": TUN_DEVICE,
                "stack": "gvisor",
                "auto-route": True,
                "auto-redirect": self.openwrt,
                "auto-detect-interface": True,
                "route-address": [f"{TEST_NETWORK}.0/24", "198.18.0.0/16"],
                "dns-hijack": ["any:53"],
            },
            "proxies": [
                {"name": "node", "type": "socks5", "server": "127.0.0.1", "port": self.fixtures.node},
            ],
            "rules": [
                "DOMAIN,reject.smoke.test,REJECT",
                "DOMAIN-SUFFIX,fake.smoke.test,node",
                f"IP-CIDR,{TEST_NETWORK}.0/24,node,no-resolve",
                "MATCH,DIRECT",
            ],
        }
        if self.host.remote and self.host.packages:
            config["rules"].insert(0, f"IP-CIDR,{AVD_HOST}/32,node,no-resolve")
        if self.openwrt:
            # 局域网 UDP 经 TUN 还原域名，再由回环 DNS 上游解析到应答服务。
            config["rules"].insert(0, f"DOMAIN,{LAN_UDP_NAME},DIRECT")
        if WINDOWS:
            config["external-controller-pipe"] = self.pipe
            config["tun"]["strict-route"] = self.windows_strict
        elif not self.host.remote:
            config["external-controller-unix"] = "controller.sock"
            # macOS 默认不接管系统 DNS。显式开启后再检查系统实际公布的解析器。
            if MACOS and self.with_tun:
                config["tun"]["dns-mode"] = "hijack"
        return config

    def check(self, name, function):
        try:
            value = function()
        except Exception as error:
            value = f"{type(error).__name__}: {error}"
        self.results[name] = value
        print(f"  {name}: {value}", flush=True)

    def api(self, method, path, body=None, secret=SECRET):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.controller}{path}", method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {secret}", "Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=30) as response:
                status, data = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, data = error.code, error.read()
        return status, json.loads(data) if data.strip() else None

    def start(self):
        self.host.start("-d", self.host.home, "-f", self.host.path("config.yaml"))
        deadline = time.monotonic() + 60
        while True:
            try:
                # 固定版开放端口后，出站节点可能还未就绪。等一轮真实转发成功再开始检查。
                if self.api("GET", "/version")[0] == 200 and self.socks_probe("127.0.0.1") == "ok":
                    return
            except (OSError, ValueError, http.client.HTTPException):
                pass
            if not self.host.running():
                raise Failure("the program exited during startup")
            if time.monotonic() > deadline:
                raise Failure("the controller and SOCKS5 forwarding were not ready within 60 seconds")
            time.sleep(0.2)

    # 代理入站

    def proxy(self):
        stream = socket.create_connection(("127.0.0.1", self.mixed), timeout=15)
        stream.settimeout(15)
        return stream

    @staticmethod
    def http_body(stream, head):
        stream.sendall(head)
        response = http.client.HTTPResponse(stream)
        response.begin()
        return response.status, response.read()

    def origin_request(self, path="/probe"):
        return f"GET {path} HTTP/1.1\r\nHost: smoke\r\nConnection: close\r\n\r\n".encode()

    def expect_probe(self, stream, head=None):
        status, body = self.http_body(stream, head or self.origin_request())
        return "ok" if (status, body) == (200, PROBE) else f"HTTP {status}, {len(body)} bytes"

    def http_forward(self):
        with self.proxy() as stream:
            target = f"127.0.0.1:{self.fixtures.origin}"
            head = f"GET http://{target}/probe HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
            return self.expect_probe(stream, head.encode())

    def http_connect(self):
        with self.proxy() as stream:
            target = f"127.0.0.1:{self.fixtures.origin}"
            stream.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            head = read_head(stream)
            if b" 200 " not in head.split(b"\r\n")[0]:
                return head.split(b"\r\n")[0].decode(errors="replace")
            return self.expect_probe(stream)

    def socks(self, host, port, command=1):
        stream = self.proxy()
        try:
            stream.sendall(b"\x05\x01\x00")
            receive(stream, 2)
            try:
                address = b"\x01" + socket.inet_aton(host)
            except OSError:
                address = b"\x03" + bytes([len(host)]) + host.encode()
            stream.sendall(bytes([5, command, 0]) + address + struct.pack("!H", port))
            _, reply, _, kind = receive(stream, 4)
            bound = parse_address(kind, stream)
            if reply:
                raise ConnectionError(f"SOCKS5 reply {reply}")
            return stream, bound
        except BaseException:
            stream.close()
            raise

    def socks_probe(self, host):
        stream, _ = self.socks(host, self.fixtures.origin)
        with stream:
            return self.expect_probe(stream)

    def socks_node(self):
        stream, _ = self.socks(FAKE_NAME, 80)
        with stream:
            return self.http_body(stream, self.origin_request())[1].decode().strip()

    def rejected(self):
        try:
            stream, _ = self.socks("reject.smoke.test", 80)
            with stream:
                stream.sendall(self.origin_request())
                return "closed" if not stream.recv(1) else "answered"
        except (ConnectionError, socket.timeout) as error:
            return "closed" if isinstance(error, ConnectionError) else "timeout"

    def socks_udp(self):
        stream, (_, port) = self.socks("0.0.0.0", 0, command=3)
        with stream, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            header = b"\0\0\0\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", self.fixtures.echo)
            for _ in range(5):
                udp.sendto(header + PROBE, ("127.0.0.1", port))
                with contextlib.suppress(socket.timeout):
                    return "ok" if udp.recvfrom(65535)[0][10:] == PROBE[::-1] else "wrong payload"
            return "no answer"

    def large_download(self, sampling=False):
        stream, _ = self.socks("127.0.0.1", self.fixtures.origin)
        with stream:
            if sampling:
                stream.settimeout(60)
            request = self.origin_request("/sampling/big" if sampling else "/big")
            return "ok" if self.http_body(stream, request) == (200, BIG) else "wrong payload"

    # 控制器

    def connection_process(self):
        Origin.release.clear()
        stream, _ = self.socks("127.0.0.1", self.fixtures.origin)
        try:
            with stream:
                stream.sendall(self.origin_request("/hold"))
                source = str(stream.getsockname()[1])
                time.sleep(0.5)
                connections = self.api("GET", "/connections")[1]["connections"] or []
                for connection in connections:
                    metadata = connection["metadata"]
                    if metadata["sourcePort"] == source:
                        name = metadata["process"].lower()
                        if name != process_name():
                            return name or "unknown"
                        if LINUX and metadata.get("uid") != os.getuid():
                            return f"UID {metadata.get('uid')!r} does not match client UID {os.getuid()}"
                        return "found"
                return "connection not listed"
        finally:
            Origin.release.set()

    def patch_mode(self):
        status, _ = self.api("PATCH", "/configs", {"mode": "direct"})
        mode = self.api("GET", "/configs")[1]["mode"]
        self.api("PATCH", "/configs", {"mode": "rule"})
        return [status, mode]

    def reload(self):
        status, _ = self.api("PUT", "/configs?force=true", {"path": "", "payload": ""})
        time.sleep(1)
        return [status, self.socks_probe("127.0.0.1")]

    def local_controller(self):
        request = b"GET /version HTTP/1.1\r\nHost: smoke\r\nConnection: close\r\n\r\n"
        if WINDOWS:
            # 同步管道的读写没有套接字那样的超时，交给可限时结束的子进程。
            probe = (
                "import sys\n"
                "with open(sys.argv[1], 'r+b', buffering=0) as pipe:\n"
                "    pipe.write(sys.stdin.buffer.read())\n"
                "    sys.stdout.buffer.write(pipe.read(64))\n"
            )
            reply = subprocess.run(
                [sys.executable, "-I", "-B", "-c", probe, self.pipe], input=request,
                stdout=subprocess.PIPE, check=True, timeout=10,
            )
            return reply.stdout.split(b"\r\n")[0].decode()
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(10)
            # 套接字路径有长度上限，换到目录里用短名连接。
            previous = os.getcwd()
            os.chdir(self.host.home)
            try:
                stream.connect("controller.sock")
            finally:
                os.chdir(previous)
            stream.sendall(request)
            return stream.recv(64).split(b"\r\n")[0].decode()

    # DNS

    def resolve(self, name, server=None):
        query = dns_query(name)
        with socket.create_connection(server or ("127.0.0.1", self.dns), timeout=10) as stream:
            stream.sendall(struct.pack("!H", len(query)) + query)
            return first_address(receive(stream, struct.unpack("!H", receive(stream, 2))[0]))

    def resolve_udp(self, server, name):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            for _ in range(4):
                udp.sendto(dns_query(name), server)
                with contextlib.suppress(socket.timeout, ConnectionResetError):
                    return first_address(udp.recvfrom(4096)[0])
        return "no answer"

    @staticmethod
    def fake(address):
        return "fake address" if address.startswith(FAKE_NETWORK) else address

    # TUN

    def network(self):
        """系统的网卡、路由和 DNS 设置，每行一项。"""
        if self.host.remote:
            return self.host.network()
        if WINDOWS:
            commands = ["route print", "netsh interface ipv4 show dnsservers", "netsh interface show interface"]
        elif MACOS:
            commands = ["netstat -rn", "ifconfig", "scutil --dns"]
        elif FREEBSD:
            commands = ["netstat -rn", "ifconfig"]
        else:
            commands = [
                "ip -o address", "ip rule", "ip -6 rule",
                "ip route show table all", "ip -6 route show table all",
            ]
            if not self.openwrt:
                commands.append("nft list tables")
            elif shutil.which("fw4"):
                commands += ["ls /etc/nftables.d", "nft list ruleset"]
            else:
                commands += ["iptables-save -t filter", "iptables-save -t nat"]
        lines = set()
        for command in commands:
            firewall = self.openwrt and command.startswith(("iptables-save", "nft list"))
            output = self.host.shell(command, required=MACOS or WINDOWS or FREEBSD or firewall)
            lines.update(line.strip() for line in output.splitlines())
        if MACOS:
            lines.update(self.macos_dns_services())
        return lines

    @staticmethod
    def macos_dns_services():
        # scutil --dns 可能把多个服务合并为一个解析器。按动态服务的键逐个核对退出时的清理。
        result = subprocess.run(
            ["scutil"], input=b"list State:/Network/Service/.*/DNS\n", stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, check=True, timeout=10,
        )
        listing = result.stdout.decode(errors="replace").strip()
        if listing == "no keys.":
            return set()
        keys = re.findall(r"State:/Network/Service/[^/\s]+/DNS\b", listing)
        if not keys:
            raise Failure(f"cannot list DNS services: {listing}")
        return {key for key in keys if re.search(r"/(?:oxidepath|sing-tun)-", key)}

    def interface_dns(self):
        command = "scutil --dns" if MACOS else f"netsh interface ipv4 show dnsservers name={TUN_DEVICE}"
        pattern = r"nameserver\[\d+\]\s*:\s*198\.18\.0\.2\b" if MACOS else r"\b198\.18\.0\.2\b"
        deadline = time.monotonic() + 10
        while True:
            servers = self.host.shell(command, required=True)
            if re.search(pattern, servers):
                if not MACOS:
                    return "configured"
                services = self.macos_dns_services() - self.before
                if len(services) == 1:
                    return "configured"
                servers = f"expected one new DNS service, found {sorted(services)}"
            if time.monotonic() >= deadline:
                return servers.strip()
            time.sleep(0.5)

    def system_dns(self):
        # 查询不同的绝对域名，避免命中前一个程序的系统缓存或应用搜索后缀。
        name = f"resolver-{time.monotonic_ns()}.fake.smoke.test."
        script = (
            "import socket, sys; "
            "print(socket.getaddrinfo(sys.argv[1], 80, socket.AF_INET, socket.SOCK_STREAM)[0][4][0])"
        )
        code, address = output([sys.executable, "-c", script, name], timeout=20)
        if code:
            raise Failure(address.strip())
        address = address.strip()
        internal = self.resolve(name.rstrip("."))
        if address != internal:
            return f"system DNS returned {address}, internal DNS returned {internal}"
        return self.fake(address)

    def leftovers(self, wait=10):
        markers = (TUN_DEVICE.lower(), f"{TEST_NETWORK}.", FAKE_NETWORK, "lookup 2022", "mihomo", "oxidepath")
        if MACOS and not self.host.remote:
            markers += ("state:/network/service/sing-tun-",)
        deadline = time.monotonic() + wait
        while True:
            lines = sorted(
                line for line in self.network() - self.before
                if any(marker in line.lower() for marker in markers)
                or self.host.linux and re.match(r"^90(?:0[0-9]|10):", line)
            )
            if not lines:
                return "clean"
            if time.monotonic() >= deadline:
                return lines[:20]
            time.sleep(0.5)

    def set_tun(self, enable):
        return self.api("PATCH", "/configs", {"tun": {"enable": enable}})[0]

    @staticmethod
    def macos_routes(lines):
        destinations = {TEST_NETWORK, TEST_NETWORK + "/24", TEST_NETWORK + ".0/24"}
        return [fields for line in lines if (fields := line.split()) and fields[0] in destinations]

    def macos_test_route(self):
        table = self.host.shell("netstat -rn -f inet", required=True)
        routes = self.macos_routes(table.splitlines())
        if not routes:
            return None
        # 不带 -ifscope 的删除按未指定接口的前缀匹配，传入网关不能限制删除对象。
        # 先排除同前缀的其他路由，再确认这是本次测试安装的未限定接口的静态路由。
        if len(routes) != 1 or len(routes[0]) < 4:
            raise Failure(f"ambiguous test route: {routes}")
        _, gateway, flags, device = routes[0][:4]
        if (device != TUN_DEVICE or gateway != "198.18.0.1"
                or not set("UGS").issubset(flags) or "I" in flags):
            raise Failure(f"unexpected test route: {routes[0]}")
        return gateway

    def linux_test_route(self):
        # 保留完整的表号、网卡和网关检查，避免误删主表或别的 VPN 的同前缀路由。
        network = f"{TEST_NETWORK}.0/24"
        table = self.host.shell("ip route show table all", required=True)
        routes = [line.split() for line in table.splitlines() if line.split()[:1] == [network]]
        if not routes:
            return False
        if len(routes) != 1:
            raise Failure(f"ambiguous test route: {routes}")
        route = routes[0]

        def values(key):
            return [value for attr, value in zip(route, route[1:]) if attr == key]

        if (values("table") != ["2022"] or values("dev") != [TUN_DEVICE]
                or values("via") != ([] if self.host.remote else ["198.18.0.2"])):
            raise Failure(f"unexpected test route: {route}")
        return True

    def repair_route(self):
        """只移除本次测试网卡通往文档网段的路由。等系统重新出现这条路由后才发请求。"""
        network = f"{TEST_NETWORK}.0/24"
        if self.host.linux:
            if not self.linux_test_route():
                raise Failure(f"expected a route via {TUN_DEVICE} in table 2022")
            command = ["ip", "route", "del", network, "dev", TUN_DEVICE, "table", "2022"]
            if self.host.remote:
                self.host.adb("shell", *command)
            else:
                subprocess.run([*command, "via", "198.18.0.2"], check=True, timeout=10)
            deadline = time.monotonic() + 12
            while not self.linux_test_route():
                if time.monotonic() >= deadline:
                    return "missing route"
                time.sleep(0.5)
        elif MACOS:
            gateway = self.macos_test_route()
            if gateway is None:
                raise Failure(f"expected a route via {TUN_DEVICE}")
            self.host.shell(f"route -n delete -net {network} {gateway}", required=True)
            deadline = time.monotonic() + 12
            while self.macos_test_route() != gateway:
                if time.monotonic() >= deadline:
                    return "missing route"
                time.sleep(0.5)
        elif WINDOWS:
            # 仅从 ActiveStore 读取并按对象移除，避免影响持久路由或同网段的其他网卡。
            command = (
                "$ErrorActionPreference='Stop'; "
                "function Get-TestTunRoute { "
                f"Get-NetRoute -PolicyStore ActiveStore -InterfaceAlias '{TUN_DEVICE}' -AddressFamily IPv4 | "
                f"Where-Object {{ $_.DestinationPrefix -eq '{network}' -and $_.NextHop -eq '198.18.0.2' }} }}; "
                "$routes=@(Get-TestTunRoute); "
                "if ($routes.Count -ne 1) { throw 'no unique test route' }; "
                "Remove-NetRoute -InputObject $routes[0] -Confirm:$false; "
                "for ($i=0; $i -lt 24; $i++) { "
                "if (@(Get-TestTunRoute).Count -eq 1) { 'restored'; exit 0 }; "
                "Start-Sleep -Milliseconds 500 }; 'missing route'"
            )
            code, message = output(["powershell", "-NoProfile", "-Command", command], timeout=45)
            if code or message.strip() != "restored":
                return message.strip() or "failed to check the test route"
        else:
            raise Failure("unsupported system for route recovery")
        return self.tun_fetch(f"{TEST_NETWORK}.15")

    def unsupported_tun(self, offset):
        """FreeBSD 应明确拒绝创建 TUN，不能把任意网络超时当成成功。"""
        deadline = time.monotonic() + 5
        while True:
            message = self.host.read_log()[offset:]
            if re.search(r"Start TUN listening error: (?:configure tun interface: )?invalid argument\b", message):
                return "invalid argument"
            if time.monotonic() >= deadline:
                return "missing expected TUN error"
            time.sleep(0.1)

    def tun_fetch(self, host, port=80, wait=15):
        deadline = time.monotonic() + wait
        while True:
            try:
                return self.host.fetch(host, port).split("\r\n\r\n", 1)[1].strip()
            except (OSError, IndexError, subprocess.TimeoutExpired):
                if time.monotonic() > deadline:
                    return "unreachable"
                time.sleep(0.5)

    def forward_count(self, device=TUN_DEVICE):
        """只看 FORWARD 链中双向放行 TUN 的规则，返回发往 TUN 的包数。"""
        if shutil.which("fw4"):
            rules = self.host.shell("nft list chain inet fw4 forward", required=True)
            counts = dict(re.findall(
                rf'([io])ifname "?{device}"? counter packets (\d+) bytes \d+ accept\b', rules,
            ))
        else:
            # fw3 在 FORWARD 最前面跳入独立的链。仅检查 INPUT 也能让重定向的 TCP 通过。
            rules = self.host.shell("iptables-save -c -t filter", required=True)
            chains = set(re.findall(r" -A FORWARD -j (\S+)", rules))
            counts = {
                direction: count
                for count, chain, direction in re.findall(
                    rf"\[(\d+):\d+\] -A (\S+) -([io]) {device} -j ACCEPT\b", rules,
                )
                if chain in chains
            }
        if counts.keys() != {"i", "o"}:
            raise Failure(f"missing TUN accept rules in the forward chain: {rules}")
        return int(counts["o"])

    def firewall(self):
        self.forward_count()
        return "accepted"

    def renamed_fw4(self, device):
        """强杀后新网卡要被放行，旧网卡的放行规则须在重启时清除。"""
        self.forward_count(device)
        for chain in ("input", "forward"):
            rules = self.host.shell(f"nft list chain inet fw4 {chain}", required=True)
            if re.search(rf'\b[io]ifname "?{TUN_DEVICE}"? ', rules):
                raise Failure(f"stale fw4 rules for {TUN_DEVICE}: {rules}")
        return "ok"

    def forwarded(self):
        """局域网设备经软路由访问网站，设备由 openwrt_smoke.sh 放在另一个网络命名空间中。"""
        command = f"ip netns exec smokelan wget -q -T 5 -O - http://{TEST_NETWORK}.20/"
        return self.host.shell(command, required=True).strip()

    def forwarded_udp(self):
        """TCP 重定向会走 INPUT。用非 DNS 的 UDP 请求验证局域网经 FORWARD 双向转发。"""
        address = self.resolve(LAN_UDP_NAME)
        if not address.startswith(FAKE_NETWORK):
            raise Failure(f"expected a fake address for {LAN_UDP_NAME}, got {address}")
        probe = """
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(5)
    client.connect((sys.argv[1], int(sys.argv[2])))
    client.send(b"lan-udp")
    print(client.recv(128).hex())
"""
        before = self.forward_count()
        command = ["ip", "netns", "exec", "smokelan", sys.executable, "-c", probe, address, str(self.fixtures.echo)]
        answer = self.host.shell(shlex.join(command), required=True).strip()
        if answer != b"lan-udp"[::-1].hex():
            raise Failure(f"unexpected LAN UDP echo: {answer}")
        if self.forward_count() <= before:
            raise Failure("the LAN UDP packet did not traverse the TUN forward rule")
        return "ok"

    def sample_load(self, server, workers, key):
        # 有下载提前失败时，等待全部连接就绪只会超时，还会掩盖最初的异常。
        errors = []
        ready = server.ready

        def on_done(worker):
            error = worker.exception()
            if error is not None:
                errors.append(error)
                ready.abort()

        for worker in workers:
            worker.add_done_callback(on_done)
        try:
            ready.wait()
            self.memory[key] = self.host.rss()
        except threading.BrokenBarrierError:
            if errors:
                raise errors[0] from None
            raise Failure(f"{key}: timed out waiting for {len(workers)} downloads") from None
        finally:
            server.resume.set()

    def tun_load(self):
        """通过真实的 TUN 路由同时下载，采样时所有请求都仍在回环节点上等待。"""
        time.sleep(2)
        self.memory["tun.idle"] = self.host.rss()
        count = 8
        node = self.fixtures.node_server
        node.ready = threading.Barrier(count + 1, timeout=15)
        node.resume = threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            downloads = [pool.submit(self.host.fetch, TUN_LOAD_HOST, 80, 45) for _ in range(count)]
            self.sample_load(node, downloads, "tun.load")
            expected = TUN_CHUNK.decode() + f"via {TUN_LOAD_HOST}:80\n"
            for download in downloads:
                if download.result().partition("\r\n\r\n")[2] != expected:
                    return "wrong payload"
        time.sleep(3)
        self.memory["tun.settled"] = self.host.rss()
        return "ok"

    def android_package_routes(self):
        """系统 Shell 包与 root 访问同一服务。直连和 TUN 都必须拿到完整的成功响应。"""
        package = "com.android.shell"
        if self.host.shell("id -u", required=True).strip() != "0":
            raise Failure("Android package tests require root")
        details = self.host.shell(f"pm path {package} && dumpsys package {package}", required=True)
        if not (re.search(r"(?m)^package:\S+\.apk\s*$", details)
                and re.search(r"(?m)^\s*(?:userId|appId)=2000\b", details)):
            raise Failure(f"cannot verify installed {package} with UID 2000")

        def observe(mode):
            port = self.fixtures.origin
            response = self.host.probe(mode, (AVD_HOST, port), self.origin_request(), 10)
            header, _, body = response.partition(b"\r\n\r\n")
            if re.match(rb"HTTP/1\.[01] 200 ", header):
                if body == PROBE:
                    return "direct"
                if body == f"via {AVD_HOST}:{port}\n".encode():
                    return "node"
            raise Failure(f"unexpected {mode} response from Android: {response[:160]!r}")

        def paths():
            return {"shell": observe("http-shell"), "root": observe("http")}

        def configure(options):
            status, _ = self.api("PATCH", "/configs", {"tun": options})
            if status != 204:
                raise Failure(f"TUN package configuration returned HTTP {status}")

        result = {"disabled": paths()}
        networks = self.config()["tun"]["route-address"]
        reset = {"enable": False, "route-address": networks, "include-package": [], "exclude-package": []}
        for key in ("include-package", "exclude-package"):
            try:
                configure({**reset, "enable": True, "route-address": [*networks, f"{AVD_HOST}/32"], key: [package]})
                deadline = time.monotonic() + 15
                while not self.linux_test_route():
                    if time.monotonic() >= deadline:
                        raise Failure(f"TUN not ready after {key}")
                    time.sleep(0.5)
                result[key] = paths()
            finally:
                configure(reset)
                remaining = self.leftovers()
                if remaining != "clean":
                    raise Failure(f"leftovers after {key}: {remaining}")
        return result

    def tun(self):
        self.before = self.network()
        if self.route_recovery and self.host.linux:
            if any(line.startswith(f"{TEST_NETWORK}.0/24 ") or re.search(rf"\b{TUN_DEVICE}\b", line)
                   for line in self.before):
                raise Failure("test device or test network already in use")
        if (WINDOWS or MACOS) and not self.host.remote:
            if any(re.search(rf"\b{TUN_DEVICE}\b", line, re.IGNORECASE) for line in self.before):
                raise Failure(f"adapter {TUN_DEVICE} already exists, refusing to reuse it")
            # Windows 仅改测试网卡的 DNS。网卡名和 DNS 地址都应在退出后一并消失。
            if any(re.search(r"\b198\.18\.0\.2\b", line) for line in self.before):
                raise Failure("test DNS address 198.18.0.2 already in use")
        if MACOS and not self.host.remote and self.route_recovery and self.macos_routes(self.before):
            raise Failure(f"a route for {TEST_NETWORK}.0/24 already exists")
        unsupported = FREEBSD and not self.host.remote
        if unsupported:
            offset = len(self.host.read_log())
        self.check("tun.enable", lambda: self.set_tun(True))
        if unsupported:
            self.check("tun.unsupported", lambda: self.unsupported_tun(offset))
            self.check("tun.leftovers.unsupported", lambda: self.leftovers(wait=0))
            self.check("tun.disable", lambda: self.set_tun(False))
            self.check("tun.leftovers.disabled", self.leftovers)
            return
        self.check("tun.tcp", lambda: self.tun_fetch(f"{TEST_NETWORK}.10"))
        working = self.results["tun.tcp"].startswith("via ")
        if working:
            if (WINDOWS or MACOS) and not self.host.remote:
                self.check("tun.dns.interface", self.interface_dns)
                if self.results["tun.dns.interface"] == "configured":
                    self.check("tun.dns.system", self.system_dns)
            if not self.host.remote:
                server = (f"{TEST_NETWORK}.53", 53)
                self.check("tun.dns", lambda: self.fake(self.resolve_udp(server, FAKE_NAME)))
                self.check("tun.dns.tcp", lambda: self.fake(self.resolve(FAKE_NAME, server)))
            else:
                server = (f"{TEST_NETWORK}.53", 53)
                self.check("tun.dns", lambda: self.fake(self.host.resolve(server, FAKE_NAME)))
                self.check("tun.dns.tcp", lambda: self.fake(self.host.resolve(server, FAKE_NAME, tcp=True)))
            self.check("tun.fake-ip", lambda: self.tun_fetch(self.resolve(FAKE_NAME)))
            if self.openwrt:
                self.check("tun.firewall", self.firewall)
                self.check("tun.forwarded", self.forwarded)
                self.check("tun.forwarded.udp", self.forwarded_udp)
            self.check("tun.load", self.tun_load)
            if windows_adapter_check(self.route_recovery, self.host.remote):
                from windows_guard import reload_adapter
                self.check("tun.reload", lambda: reload_adapter(self, output))
            if self.route_recovery:
                self.check("tun.route-restored", self.repair_route)
        self.check("tun.disable", lambda: self.set_tun(False))
        self.check("tun.leftovers.disabled", self.leftovers)
        if not working:
            return
        if self.host.remote and self.host.packages:
            self.check("tun.android-packages", self.android_package_routes)
        self.check("tun.again", lambda: [self.set_tun(True), self.tun_fetch(f"{TEST_NETWORK}.11")])
        self.check("tun.stop", self.host.stop)
        self.check("tun.leftovers.stopped", self.leftovers)
        self.start()
        self.check("tun.before-kill", lambda: [self.set_tun(True), self.tun_fetch(f"{TEST_NETWORK}.12")])
        self.host.stop(force=True)
        self.check("tun.leftovers.after-kill", lambda: self.leftovers(wait=0))
        rename = self.openwrt and shutil.which("fw4")
        if rename:
            # fw4 的规则写在持久文件中。同名重启可能只覆盖旧文件，掩盖清理问题。
            config = self.config()
            config["tun"]["device"] = TUN_DEVICE + "2"
            self.host.write("config.yaml", json.dumps(config))
        self.start()
        self.check("tun.after-kill", lambda: [self.set_tun(True), self.tun_fetch(f"{TEST_NETWORK}.13")])
        if rename:
            self.check("tun.fw4.renamed", lambda: self.renamed_fw4(config["tun"]["device"]))
        self.check("tun.stop-after-kill", self.host.stop)
        self.check("tun.leftovers.after-recovery", self.leftovers)
        if rename:
            self.host.write("config.yaml", json.dumps(self.config()))
        self.start()

    def load(self):
        time.sleep(2)
        self.memory["idle"] = self.host.rss()
        # 不使用固定延时，在速度较快的机器上也能保证采样时仍有 16 条传输中的连接。
        count = 16
        origin = self.fixtures.origin_server
        origin.ready = threading.Barrier(count + 1, timeout=45)
        origin.resume = threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            workers = [pool.submit(self.load_worker) for _ in range(count)]
            self.sample_load(origin, workers, "load")
            for worker in workers:
                worker.result()
        time.sleep(3)
        self.memory["settled"] = self.host.rss()
        return "ok"

    def load_worker(self):
        for index in range(12):
            try:
                if self.large_download(sampling=index == 11) != "ok":
                    raise Failure("wrong payload during concurrent downloads")
            except Exception as error:
                raise Failure(f"download {index+1}/12: {type(error).__name__}: {error}") from error

    def run(self, program):
        fixtures = self.fixtures
        inbound = [self.mixed, self.controller, self.dns]
        self.host.prepare(program, (inbound, [fixtures.origin, fixtures.node, fixtures.nameserver]))
        try:
            self.host.write("config.yaml", json.dumps(self.config(), indent=1))
            self.host.write("invalid.yaml", json.dumps({"mode": "rule", "rules": ["MATCH,missing"]}))
            home = self.host.home
            code, self.version = self.host.run("-v")
            self.version = self.version.strip().splitlines()[0] if self.version.strip() else ""
            print(f"  {self.version}")
            self.check("version", lambda: code)
            self.check("test.valid", lambda: self.host.run("-d", home, "-f", self.host.path("config.yaml"), "-t")[0])
            self.check("test.invalid", lambda: self.host.run("-d", home, "-f", self.host.path("invalid.yaml"), "-t")[0])
            self.start()
            self.checks()
            if self.with_tun:
                self.tun()
            self.check("load", self.load)
            self.check("stop", self.host.stop)
            self.start()
            self.check("restart", lambda: self.socks_probe("127.0.0.1"))
            self.host.stop()
            if windows_adapter_check(self.route_recovery, self.host.remote):
                from windows_guard import collision
                self.check("tun.adapter-collision", lambda: collision(self, output))
        except BaseException:
            print(self.host.read_log()[-20000:], file=sys.stderr)
            with contextlib.suppress(Exception):
                self.host.stop(force=True)
            raise
        finally:
            self.log = self.host.read_log()
            self.host.close()

    def checks(self):
        self.check("controller.version", lambda: self.api("GET", "/version")[1]["meta"])
        self.check("controller.unauthorized", lambda: self.api("GET", "/version", secret="wrong")[0])
        self.check("controller.mode", self.patch_mode)
        self.check("controller.proxies", lambda: self.api("GET", "/proxies/node")[1]["type"])
        if not self.host.remote:
            self.check("controller.local", self.local_controller)
        self.check("http.forward", self.http_forward)
        self.check("http.connect", self.http_connect)
        self.check("socks5.address", lambda: self.socks_probe("127.0.0.1"))
        self.check("socks5.hosts", lambda: self.socks_probe("origin.smoke.test"))
        self.check("socks5.dns", lambda: self.socks_probe("real.smoke.test"))
        self.check("socks5.node", self.socks_node)
        self.check("socks5.large", self.large_download)
        self.check("rule.reject", self.rejected)
        self.check("dns.real", lambda: self.resolve("real.smoke.test"))
        self.check("dns.fake", lambda: self.fake(self.resolve(FAKE_NAME)))
        if not self.host.remote:
            self.check("socks5.udp", self.socks_udp)
            self.check("dns.udp", lambda: self.resolve_udp(("127.0.0.1", self.dns), "real.smoke.test"))
            self.check("process", self.connection_process)
        else:
            self.check("socks5.udp", lambda: self.host.socks_udp(self))
            self.check("dns.udp", lambda: self.host.resolve(("127.0.0.1", self.dns), "real.smoke.test"))
            if self.host.shell("id -u", required=True).strip() == "0":
                self.check("process", lambda: self.host.observe_process(self))
            self.check("process.android-shell", lambda: self.host.observe_process(self, shell=True))
        self.check("reload", self.reload)


def process_name():
    """系统报告的本进程程序名。虚拟环境中的 Python 只是链接。"""
    if LINUX:
        return Path(os.readlink("/proc/self/exe")).name.lower()
    if MACOS:
        return Path(output(["ps", "-o", "comm=", "-p", str(os.getpid())])[1].strip()).name.lower()
    # Windows 的虚拟环境会另起基础解释器。
    return Path(os.path.realpath(getattr(sys, "_base_executable", sys.executable))).name.lower()


EXPECTED = {
    "version": 0,
    "test.valid": 0,
    "test.invalid": 1,
    "controller.version": True,
    "controller.unauthorized": 401,
    "controller.mode": [204, "direct"],
    "controller.proxies": "Socks5",
    "controller.local": "HTTP/1.1 200 OK",
    "http.forward": "ok",
    "http.connect": "ok",
    "socks5.address": "ok",
    "socks5.hosts": "ok",
    "socks5.dns": "ok",
    "socks5.node": f"via {FAKE_NAME}:80",
    "socks5.large": "ok",
    "load": "ok",
    "socks5.udp": "ok",
    "rule.reject": "closed",
    "dns.real": "127.0.0.1",
    "dns.udp": "127.0.0.1",
    "dns.fake": "fake address",
    "process": "found",
    "reload": [204, "ok"],
    "stop": True,
    "restart": "ok",
    "tun.enable": 204,
    "tun.android-packages": {
        "disabled": {"shell": "direct", "root": "direct"},
        "include-package": {"shell": "node", "root": "direct"},
        "exclude-package": {"shell": "direct", "root": "node"},
    },
    "tun.unsupported": "invalid argument",
    "tun.leftovers.unsupported": "clean",
    "tun.tcp": f"via {TEST_NETWORK}.10:80",
    "tun.dns": "fake address",
    "tun.dns.interface": "configured",
    "tun.dns.system": "fake address",
    "tun.dns.tcp": "fake address",
    "tun.load": "ok",
    "tun.route-restored": f"via {TEST_NETWORK}.15:80",
    "tun.adapter-collision": "unchanged",
    "tun.reload": f"via {TEST_NETWORK}.16:80",
    "tun.fake-ip": f"via {FAKE_NAME}:80",
    "tun.firewall": "accepted",
    "tun.forwarded": f"via {TEST_NETWORK}.20:80",
    "tun.forwarded.udp": "ok",
    "tun.fw4.renamed": "ok",
    "tun.disable": 204,
    "tun.leftovers.disabled": "clean",
    "tun.again": [204, f"via {TEST_NETWORK}.11:80"],
    "tun.stop": True,
    "tun.leftovers.stopped": "clean",
    "tun.before-kill": [204, f"via {TEST_NETWORK}.12:80"],
    "tun.after-kill": [204, f"via {TEST_NETWORK}.13:80"],
    "tun.stop-after-kill": True,
    "tun.leftovers.after-kill": "clean",
    "tun.leftovers.after-recovery": "clean",
}


def freebsd_i686(program):
    # 32 位包在 amd64 虚拟机中运行，宿主或 Python 的位数都不能代表被测程序。
    if not FREEBSD:
        return False
    with program.open("rb") as binary:
        header = binary.read(20)
    return header[:6] == b"\x7fELF\x01\x01" and header[18:20] == b"\x03\x00"


def compare(candidate, reference, *, process_unsupported=False):
    """检查实际功能，避免两个程序都无法转发时误报通过。"""
    failures = []
    for name, value in candidate.items():
        if name == "process.android-shell":
            # 共享 UID 名称取决于系统镜像及包列表权限。在设备上先验证 UID 和启动名，再逐项对照固定版。
            if not isinstance(value, dict) or not value.get("process"):
                failures.append(f"{name}: {value!r}")
            elif reference is not None and value != reference.get(name):
                failures.append(f"{name}: got {value!r}, mihomo gives {reference.get(name)!r}")
            continue
        expected = EXPECTED[name]
        if type(value) is type(expected) and value == expected:
            continue
        # 强杀后系统可能仍在移除网卡，Linux 的策略规则还要等下次启用 TUN 才会清理。
        if name == "tun.leftovers.after-kill" and isinstance(value, list):
            print("note: network settings remained immediately after the forced stop")
            continue
        if name == "process" and process_unsupported and value == "unknown":
            print("note: process lookup is unavailable on 32-bit FreeBSD")
            continue
        failures.append(f"{name}: expected {expected!r}, got {value!r}")
        if reference is not None:
            failures[-1] += f", mihomo gives {reference.get(name, 'no result')!r}"
    if reference is not None:
        for name in reference.keys() - candidate.keys():
            failures.append(f"{name}: not reached, mihomo gives {reference[name]!r}")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", type=Path)
    parser.add_argument("--reference", type=Path, help="同平台的固定版 mihomo")
    parser.add_argument("--version", help="程序应报告的版本号")
    parser.add_argument("--launcher", default="", help="运行程序所用的模拟器命令")
    parser.add_argument("--adb", action="store_true", help="在 adb 连接的 Android 设备上运行")
    parser.add_argument("--android-packages", action="store_true", help="仅限 Android 模拟器，验证实际安装的系统 Shell 包的 TUN 分流")
    parser.add_argument("--tun", action="store_true", help="同时检查 TUN，需要管理员权限")
    parser.add_argument("--windows-strict", action="store_true", help="仅限 Windows 隔离测试机，启用严格路由，暂时限制系统 IPv6 和 DNS")
    parser.add_argument("--route-recovery", action="store_true", help="仅限隔离测试机，删除并验证测试网卡的一条路由")
    parser.add_argument("--openwrt", action="store_true", help="同时检查 auto-redirect 与 OpenWrt 防火墙")
    parser.add_argument("--json", type=Path, help="保存两个程序的结果和内存占用")
    arguments = parser.parse_args()
    if arguments.windows_strict and (not WINDOWS or not arguments.tun or arguments.adb):
        parser.error("--windows-strict requires local Windows and --tun")
    if arguments.android_packages and not (arguments.adb and arguments.tun and arguments.reference):
        parser.error("--android-packages requires --adb, --tun and --reference")
    if arguments.route_recovery or arguments.android_packages:
        if not (arguments.tun or arguments.openwrt) or not (WINDOWS or MACOS or LINUX or arguments.adb):
            parser.error("--route-recovery requires Windows, macOS, Linux or Android with TUN")
        if arguments.adb and not any(Android.adb("shell", "getprop", key)[1].strip() == "1"
                                     for key in ("ro.kernel.qemu", "ro.boot.qemu")):
            parser.error("Android route tests require an Android emulator")

    report = {}
    failures = []
    with Fixtures() as fixtures:
        programs = {}
        if arguments.reference:
            programs["mihomo"] = arguments.reference
        programs["oxidepath"] = arguments.program
        for name, program in programs.items():
            print(f"{name}:", flush=True)
            host = Android(arguments.android_packages) if arguments.adb else Local(shlex.split(arguments.launcher))
            smoke = Smoke(host, fixtures, arguments.tun or arguments.openwrt, arguments.openwrt,
                          arguments.windows_strict, arguments.route_recovery)
            try:
                smoke.run(program)
            except (Failure, OSError, subprocess.SubprocessError) as error:
                failures.append(f"{name}: {error}")
            report[name] = {"version": getattr(smoke, "version", ""), "results": smoke.results, "rss_kib": smoke.memory}
            print(f"  RSS (KiB): {smoke.memory}", flush=True)
            report[name]["log"] = getattr(smoke, "log", "")

    candidate, reference = report["oxidepath"], report.get("mihomo")
    if arguments.android_packages:
        routes = reference["results"].get("tun.android-packages")
        if routes != EXPECTED["tun.android-packages"]:
            failures.append(f"mihomo Android package routing did not match the test paths: {routes!r}")
    if arguments.version and candidate["version"] != f"oxidepath {arguments.version}":
        failures.append(f"version: expected {arguments.version}, got {candidate['version']!r}")
    failures += compare(candidate["results"], reference and reference["results"],
                        process_unsupported=freebsd_i686(arguments.program))
    for stage, value in candidate["rss_kib"].items():
        limit = reference and reference["rss_kib"].get(stage)
        if limit and value > limit * 1.1:
            print(f"::warning::{stage} RSS is {value} KiB, mihomo uses {limit} KiB")
    if arguments.json:
        arguments.json.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    if failures:
        print(candidate.get("log", "")[-20000:], file=sys.stderr)
        for failure in failures:
            print(f"::error::{failure}")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
