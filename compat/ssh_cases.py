from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import socket
import socketserver
import subprocess
import tempfile
from threading import Lock, Thread
import time

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from udp_cases import dropped, udp_socket


SSHD = "/usr/sbin/sshd"
BANNER = re.compile(rb"SSH-2\.0-OpenSSH_(7\.[0-9]|8\.[0-8])\r\n")


def keygen(directory, name, kind, *options):
    path = directory / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", kind, "-N", "", "-C", name, "-f", str(path), *options],
        check=True, capture_output=True,
    )
    return path


class Tap(socketserver.ThreadingTCPServer):
    """Counts SSH connections and keeps each client's identification line."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, upstream):
        super().__init__((LOOPBACK, 0), TapHandler)
        self.upstream = upstream
        self.banners = []
        self.lock = Lock()


class TapHandler(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection((LOOPBACK, self.server.upstream), TIMEOUT) as upstream:
            client = self.request
            head = b""

            def pump(source, sink):
                try:
                    while data := source.recv(65536):
                        sink.sendall(data)
                except OSError:
                    pass
                try:
                    sink.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            reverse = Thread(target=pump, args=(upstream, client), daemon=True)
            reverse.start()
            client.settimeout(TIMEOUT)
            while b"\n" not in head:
                data = client.recv(1)
                if not data:
                    break
                head += data
            with self.server.lock:
                self.server.banners.append(head)
            upstream.sendall(head)
            client.settimeout(None)
            pump(client, upstream)
            reverse.join(TIMEOUT)


@contextmanager
def tap(upstream):
    with Tap(upstream) as server:
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


@contextmanager
def ssh_server(directory, port, *, permit_open="any"):
    host_ed25519 = keygen(directory, "host_ed25519", "ed25519")
    host_rsa = keygen(directory, "host_rsa", "rsa", "-b", "2048")
    users = {
        "ed25519": keygen(directory, "user_ed25519", "ed25519"),
        "rsa": keygen(directory, "user_rsa", "rsa", "-b", "2048", "-m", "PEM"),
        "ecdsa": keygen(directory, "user_ecdsa", "ecdsa", "-b", "256"),
        "pkcs8": keygen(directory, "user_pkcs8", "rsa", "-b", "2048", "-m", "PKCS8"),
        "encrypted": keygen(directory, "user_encrypted", "ed25519"),
        "unknown": keygen(directory, "user_unknown", "ed25519"),
    }
    subprocess.run(
        ["ssh-keygen", "-q", "-p", "-N", "fixture-passphrase", "-f", str(users["encrypted"])],
        check=True, capture_output=True,
    )
    authorized = directory / "authorized_keys"
    authorized.write_text("".join(
        Path(f"{path}.pub").read_text() for name, path in users.items() if name != "unknown"
    ))
    config = directory / "sshd_config"
    config.write_text(
        f"Port {port}\nListenAddress {LOOPBACK}\nHostKey {host_ed25519}\nHostKey {host_rsa}\n"
        f"PidFile {directory / 'sshd.pid'}\nAuthorizedKeysFile {authorized}\nStrictModes no\nUsePAM no\n"
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nAllowTcpForwarding yes\n"
        f"PermitOpen {permit_open}\n"
    )
    process = subprocess.Popen(
        [SSHD, "-D", "-e", "-f", str(config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                socket.create_connection((LOOPBACK, port), 0.2).close()
                break
            except OSError:
                if time.monotonic() > deadline or process.poll() is not None:
                    raise RuntimeError("sshd did not start")
                time.sleep(0.05)
        yield {
            "users": users,
            "host-ed25519": Path(f"{host_ed25519}.pub").read_text().strip(),
            "host-rsa": Path(f"{host_rsa}.pub").read_text().strip(),
        }
    finally:
        process.terminate()
        process.wait(timeout=TIMEOUT)


def ssh_node(name, port, **options):
    # An unprivileged sshd can only log in the account it runs as.
    username = pwd.getpwuid(os.getuid()).pw_name
    return {"name": name, "type": "ssh", "server": LOOPBACK, "port": port, "username": username} | options


@contextmanager
def ssh_echo_fixture(fixture, *, ed25519=False, methods=False):
    args = ["--methods"] if methods else ["--ed25519"] if ed25519 else []
    with tempfile.TemporaryDirectory() as directory, subprocess.Popen(
        [fixture.resolve(), *args], cwd=directory, stdout=subprocess.PIPE, text=True
    ) as process:
        try:
            if not select.select([process.stdout], [], [], TIMEOUT * 3)[0]:
                raise TimeoutError("SSH fixture did not publish its loopback port")
            info = json.loads(process.stdout.readline())
            if methods:
                info["trace"] = Path(directory) / "methods"
                info["trace"].touch()
            yield info, (Path(directory) / "user.key").read_bytes()
        finally:
            process.terminate()
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()


def exercise_ssh_echo(binary, running_service, info, files, nodes, ready):
    proxy, *targets = available_ports(1 + len(nodes))
    config = {
        "mixed-port": proxy,
        "proxies": [ssh_node(name, info["port"], **fields) for name, fields in nodes.items()],
        "rules": [
            f"DST-PORT,{ready},DIRECT",
            *(f"DST-PORT,{port},{name}" for name, port in zip(nodes, targets)),
            "MATCH,REJECT",
        ],
    }
    results = {}
    with running_service(binary, json.dumps(config), proxy, files=files):
        wait_for_stream(proxy, ready)
        for name, port in zip(nodes, targets):
            try:
                result = stream_probe(proxy, LOOPBACK, port, STREAM_PAYLOAD, timeout=TIMEOUT * 2)
            except ConnectionError:
                result = False
            if "trace" in info:
                trace = info["trace"]
                # 同一条连接内按请求顺序记录，拨号重试时仅合并完全相同的序列。
                attempts = trace.read_text().strip().split("\n\n")
                methods = list(dict.fromkeys(" ".join(s.splitlines()) for s in attempts if s))
                results[f"ssh-methods-{name}"] = {"echo": result, "methods": methods}
                trace.write_text("")
            else:
                results[f"ssh-composite-tcp-{name}"] = result
    return results


def exercise_ssh_composite(binary, fixture, running_service, check_config):
    algorithm = "ssh-mldsa44-ed25519"
    results = {}
    with ssh_echo_fixture(fixture) as (info, private), stream_origin() as ready:
        files = {"user.key": private}
        options = {
            "username": "fixture", "private-key": "user.key", "host-key": [info["host"]],
        }
        host = info["host"]
        for label, fields in (
            ("public", {"host-key": [info["host"]]}),
            ("private", {"private-key": "user.key"}),
            ("both", options),
            ("inline", options | {"private-key": private.decode()}),
            ("authorized", {"host-key": ["no-pty " + info["host"]]}),
            ("quoted", {"host-key": ['command="echo hello",no-pty ' + host]}),
            ("escaped", {"host-key": ['command="echo \\"hello world\\"",no-pty ' + host]}),
            ("comment", {"host-key": ["# fixture\n\n" + host]}),
            ("tabs", {"host-key": [host.replace(" ", "\t")]}),
            ("tabs-option", {"host-key": ["no-pty\t" + host.replace(" ", "\t")]}),
            ("spaces", {"host-key": [host.replace(" ", "   ")]}),
            ("comment-only", {"host-key": ["# " + host]}),
            ("unclosed", {"host-key": ['command="echo hello ' + host]}),
            ("mismatch", {"host-key": [host.replace(algorithm, "ssh-ed25519")]}),
            ("algorithm", {"host-key-algorithms": [algorithm]}),
        ):
            config = {"proxies": [ssh_node("Check", info["port"], **fields)]}
            results[f"ssh-composite-config-{label}"] = check_config(binary, json.dumps(config), files=files)
        nodes = {
            "default": {},
            "explicit": {"host-key-algorithms": [algorithm]},
            "options": {"host-key": ['# ' + info["mismatch"] + '\ncommand="echo hello",no-pty\t' + host]},
            "first-only": {"host-key": [info["mismatch"] + "\n" + host]},
            "wrong-host": {"host-key": [info["mismatch"]]},
            "wrong-algorithm": {"host-key-algorithms": ["ssh-ed25519"]},
        }
        nodes = {name: options | extra for name, extra in nodes.items()}
        results.update(exercise_ssh_echo(binary, running_service, info, files, nodes, ready))
    with ssh_echo_fixture(fixture, methods=True) as (info, private), stream_origin() as ready:
        key = {"private-key": "user.key"}
        password = {"password": "oxidepath-fixture"}
        both = key | password
        nodes = {
            name: {"username": account, "host-key": [info["host"]]} | fields
            for name, account, fields in (
                ("guest", "guest", {}),
                ("guest-configured", "guest", both),
                ("password", "password", password),
                ("password-only", "password", both),
                ("password-missing", "password", key),
                ("key-only", "key", both),
                ("key-missing", "key", password),
                ("either", "either", both),
                ("fallback", "fallback", both),
                ("key-first", "key-first", both),
                ("password-first", "password-first", both),
                ("partial", "key-first", key),
                ("interactive", "interactive", both),
            )
        }
        results.update(exercise_ssh_echo(binary, running_service, info, {"user.key": private}, nodes, ready))
    return results


def exercise_ssh(binary, running_service, check_config, socks_address):
    results = {}
    if shutil.which("ssh-keygen") is None or not Path(SSHD).is_file():
        raise RuntimeError("the SSH cases need OpenSSH's ssh-keygen and sshd")
    labels = (
        "relay", "key-file", "rsa", "ecdsa", "pkcs8", "encrypted", "unknown-key",
        "host-key-mismatch", "host-key-both", "host-key-algorithm", "host-key-algorithm-rsa", "password-only",
    )
    with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
        directory = Path(temporary)
        origins = {label: stack.enter_context(stream_origin()) for label in labels}
        origin6 = stack.enter_context(stream_origin("::1"))
        ready = stack.enter_context(stream_origin())
        sshd_port, proxy, controller = available_ports(3)
        server = stack.enter_context(ssh_server(directory, sshd_port))
        relay_tap = stack.enter_context(tap(sshd_port))
        shared_tap = stack.enter_context(tap(sshd_port))
        users = server["users"]
        inline = {name: path.read_text() for name, path in users.items()}
        port = shared_tap.server_address[1]
        nodes = {
            # Go prefers RSA-SHA2 over Ed25519 host keys when no algorithms are configured.
            "relay": ssh_node("Relay", relay_tap.server_address[1], **{
                "private-key": inline["ed25519"], "host-key": [server["host-rsa"]],
            }),
            "key-file": ssh_node("KeyFile", port, **{"private-key": "user-key"}),
            "rsa": ssh_node("Rsa", port, **{"private-key": inline["rsa"]}),
            "ecdsa": ssh_node("Ecdsa", port, **{"private-key": inline["ecdsa"]}),
            "pkcs8": ssh_node("Pkcs8", port, **{"private-key": inline["pkcs8"]}),
            "encrypted": ssh_node("Encrypted", port, **{
                "private-key": inline["encrypted"], "private-key-passphrase": "fixture-passphrase",
            }),
            "unknown-key": ssh_node("UnknownKey", port, **{"private-key": inline["unknown"]}),
            "host-key-mismatch": ssh_node("HostKeyMismatch", port, **{
                "private-key": inline["ed25519"], "host-key": [server["host-ed25519"]],
            }),
            "host-key-both": ssh_node("HostKeyBoth", port, **{
                "private-key": inline["ed25519"], "host-key": [server["host-ed25519"], server["host-rsa"]],
            }),
            "host-key-algorithm": ssh_node("HostKeyAlgorithm", port, **{
                "private-key": inline["ed25519"], "host-key": [server["host-ed25519"]],
                "host-key-algorithms": ["ssh-ed25519"],
            }),
            "host-key-algorithm-rsa": ssh_node("HostKeyAlgorithmRsa", port, **{
                "private-key": inline["ed25519"], "host-key": [server["host-rsa"]],
                "host-key-algorithms": ["rsa-sha2-512"],
            }),
            "password-only": ssh_node("PasswordOnly", port, password="not-accepted"),
        }
        for label, options in (
            ("default", {"private-key": inline["ed25519"]}),
            ("invalid-key", {"private-key": "-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid\n-----END OPENSSH PRIVATE KEY-----\n"}),
            ("missing-key-file", {"private-key": "missing-key"}),
            ("wrong-passphrase", {"private-key": inline["encrypted"], "private-key-passphrase": "wrong"}),
            ("invalid-host-key", {"private-key": inline["ed25519"], "host-key": ["not a key"]}),
            ("no-auth", {}),
        ):
            config = {"proxies": [ssh_node("Check", 22, **options)]}
            results[f"ssh-config-{label}"] = check_config(binary, json.dumps(config))
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": list(nodes.values()),
            "rules": [
                f"DST-PORT,{ready},DIRECT", f"DST-PORT,{origin6},Relay",
                *(f"DST-PORT,{origins[label]},{nodes[label]['name']}" for label in labels), "MATCH,Relay",
            ],
        }
        files = {"user-key": users["rsa"].read_bytes()}
        with running_service(binary, json.dumps(config), proxy, files=files), udp_socket(timeout=0.5) as sender:
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            view = request(controller, "/proxies/Relay")["body"]
            results["ssh-view"] = {field: view.get(field) for field in ("name", "type", "udp", "uot", "xudp", "tfo", "mptcp")}
            relay = origins["relay"]
            results["ssh-tcp"] = [
                stream_probe(proxy, LOOPBACK, relay, STREAM_PAYLOAD),
                stream_probe(proxy, "localhost", relay, b"ssh-domain"),
                stream_probe(proxy, "::1", origin6, b"ssh-ipv6"),
            ]
            results["ssh-half-close"] = stream_probe(proxy, LOOPBACK, relay, b"ssh-half-close", half_close=True)
            parallel = []
            threads = [
                Thread(target=lambda: parallel.append(stream_probe(proxy, LOOPBACK, relay, b"parallel" * 64)))
                for _ in range(4)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(TIMEOUT)
            results["ssh-parallel"] = parallel == [True] * 4
            results["ssh-relay-connections"] = len(relay_tap.banners)
            results["ssh-client-banner"] = all(BANNER.fullmatch(banner) for banner in relay_tap.banners)
            with udp_socket(timeout=0.5) as receiver:
                target = socks_address(*receiver.getsockname())
                results["ssh-udp-dropped"] = dropped(sender, proxy, receiver, b"\0\0\0" + target + b"ssh-udp")
            for label in labels[1:]:
                origin = origins[label]
                results[f"ssh-{label}"] = not rejects(proxy, LOOPBACK, origin)
    return results


def exercise_ssh_dialer(binary, reference, running_service):
    results = {}
    sshd_port, first, remote, proxy, controller = available_ports(5)
    with (
        tempfile.TemporaryDirectory() as temporary,
        ssh_server(Path(temporary), sshd_port) as server,
        stream_origin() as origin,
        stream_origin() as ready,
    ):
        hop = {
            "mixed-port": first, "external-controller": f"{LOOPBACK}:{remote}", "secret": SECRET,
            "rules": ["MATCH,DIRECT"],
        }
        for kind in ("http", "socks5"):
            with tap(sshd_port) as relay:
                port = relay.server_address[1]
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                    "proxies": [
                        {"name": "First", "type": kind, "server": LOOPBACK, "port": first},
                        ssh_node("Relay", port, **{
                            "private-key": server["users"]["ed25519"].read_text(),
                            "host-key": [server["host-rsa"]], "dialer-proxy": "Hop",
                        }),
                    ],
                    "proxy-groups": [{"name": "Hop", "type": "select", "proxies": ["First"]}],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with (
                    running_service(reference, json.dumps(hop), first),
                    running_service(binary, json.dumps(config), proxy),
                ):
                    wait_for_controller(remote)
                    wait_for_controller(controller)
                    wait_for_stream(first, ready)
                    wait_for_stream(proxy, ready)
                    prefix = f"ssh-dialer-{kind}-"
                    results[prefix + "dialer"] = request(controller, "/proxies/Relay")["body"].get("dialer-proxy")
                    results[prefix + "relay"] = [
                        stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD),
                        stream_probe(proxy, "localhost", origin, b"ssh-domain"),
                    ]
                    results[prefix + "sessions"] = len(relay.banners)

                    def transport(state):
                        return [
                            item for item in state["connections"] or []
                            if item["metadata"]["network"] == "tcp" and item["metadata"]["destinationPort"] == str(port)
                        ]

                    for label, closer, observer in (("inner", controller, remote), ("hop", remote, controller)):
                        entry, = transport(wait_snapshot(closer, transport))
                        wait_snapshot(observer, transport)
                        results[prefix + label] = {
                            "chains": entry["chains"], "type": entry["metadata"]["type"],
                            "upload": entry["upload"] > 0, "download": entry["download"] > 0,
                            "close": request(closer, "/connections/" + entry["id"], "DELETE")["status"],
                        }
                        wait_snapshot(observer, lambda state: not transport(state))
                        wait_for_stream(proxy, origin)
                        results[prefix + label + "-sessions"] = len(relay.banners)
    return results
