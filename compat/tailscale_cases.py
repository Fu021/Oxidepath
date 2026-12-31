"""Tailscale outbound: option validation at load and a tailnet reached through real nodes.

The coordination server is the official headscale release and the peer is the official
tailscaled, both pinned in tailscale_reference.json. Inside `unshare -rn` headscale serves the
control plane and its embedded DERP over TLS on loopback, and tailscaled runs with userspace
networking, forwarding inbound tailnet connections to local services.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller

ROOT = Path(__file__).resolve().parent
SUBNET_IP = "10.77.0.1"
SUBNET = "10.77.0.0/24"
DOMAIN = "ts.example"
WARMUP = 60


def node(**options):
    return {"name": "ts", "type": "tailscale"} | options


def config_text(proxy, extra=None):
    return json.dumps({"proxies": [proxy], "rules": ["MATCH,DIRECT"]} | (extra or {}))


# 固定版拒绝时错误信息中的特征片段。
DIAGNOSTICS = {
    "tag-without-prefix": "tags must start with 'tag:'",
    "tag-empty": "tag names must not be empty",
    "tag-digit": "tag names must start with a letter",
    "tag-underscore": "tag names can only contain numbers, letters, or dashes",
    "state-dir-outside-home": "not subpath of home directory",
    "dns-missing-name": "missing Tailscale proxy name",
    "dns-short-missing-name": "missing Tailscale proxy name",
}


def exercise_tailscale_config(binary):
    import run

    cases = {
        "minimal": (node(), {}),
        "full": (node(hostname="edge", **{"auth-key": "tskey-auth-x", "control-url": "https://control.example",
                                           "state-dir": "ts/state", "ephemeral": True, "udp": True,
                                           "accept-routes": True, "exit-node": "100.64.0.1",
                                           "exit-node-allow-lan-access": True}), {}),
        "exit-node-auto": (node(**{"exit-node": "auto:any"}), {}),
        "exit-node-auto-unknown": (node(**{"exit-node": "auto:nearest"}), {}),
        "exit-node-name": (node(**{"exit-node": "peer"}), {}),
        "exit-node-lan-only": (node(**{"exit-node-allow-lan-access": False}), {}),
        "accept-routes-false": (node(**{"accept-routes": False}), {}),
        "accept-routes-null": (node(**{"accept-routes": None}), {}),
        "state-dir-relative": (node(**{"state-dir": "a/b"}), {}),
        "state-dir-outside-home": (node(**{"state-dir": "/etc/tailscale"}), {}),
        "control-url-plain": (node(**{"control-url": "not a url"}), {}),
        "dialer-proxy": (node(**{"dialer-proxy": "DIRECT"}), {}),
        "unknown-option": (node(**{"no-such-option": 1}), {}),
        "dns-proxy": (node(), {"dns": {"enable": True, "nameserver": ["tailscale://ts"]}}),
        "dns-short-scheme": (node(), {"dns": {"enable": True, "nameserver": ["ts://ts"]}}),
        "dns-missing-name": (node(), {"dns": {"enable": True, "nameserver": ["tailscale://"]}}),
        "dns-short-missing-name": (node(), {"dns": {"enable": True, "nameserver": ["ts://"]}}),
        "dns-unknown-proxy": (node(), {"dns": {"enable": True, "nameserver": ["tailscale://absent"]}}),
    }
    for label, tags in {
        "tag-valid": ["tag:edge-1", "tag:Office", "tag:A-"],
        "tag-duplicate": ["tag:edge", "tag:edge"],
        "tag-none": [], "tag-null": None, "tag-scalar": "tag:edge",
        "tag-without-prefix": ["edge"], "tag-upper-prefix": ["TAG:edge"], "tag-empty": ["tag:"],
        "tag-digit": ["tag:3edge"], "tag-leading-hyphen": ["tag:-proxy"],
        "tag-underscore": ["tag:edge", "tag:data_center"], "tag-non-ascii": ["tag:x汉"],
    }.items():
        cases[label] = (node(**{"advertise-tags": tags}), {})
    results = {}
    for label, (proxy, extra) in cases.items():
        results[f"tailscale-config-{label}"] = run.check_config(
            binary, config_text(proxy, extra), diagnostic=DIAGNOSTICS.get(label),
        )
    return results


def packages():
    """The pinned headscale binary and tailscale tarball, cached in .cache/tailscale and verified."""
    from assets import cached_archive, verify_archive

    lock = json.loads((ROOT / "tailscale_reference.json").read_text(encoding="utf-8"))
    machine = f"{platform.system().lower()}-{platform.machine().lower()}"
    cache = ROOT.parent / ".cache" / "tailscale"
    found = {}
    for component, base in (("headscale", "https://github.com/juanfont/headscale/releases/download/v{version}/{name}"),
                            ("tailscale", "https://pkgs.tailscale.com/stable/{name}")):
        entry = lock[component]
        asset = entry["assets"].get(machine)
        if asset is None:
            raise ValueError(f"No locked {component} asset for {machine}")
        url = base.format(version=entry["version"], name=asset["name"])
        path = cached_archive(cache, asset["name"], url, asset["sha256"])
        verify_archive(path, asset["sha256"])
        found[component] = path
    return found


def install(directory):
    found = packages()
    headscale = directory / "headscale"
    headscale.write_bytes(found["headscale"].read_bytes())
    headscale.chmod(0o700)
    with tarfile.open(found["tailscale"]) as bundle:
        for member in bundle.getmembers():
            name = Path(member.name).name
            if member.isfile() and name in ("tailscale", "tailscaled"):
                (directory / name).write_bytes(bundle.extractfile(member).read())
                (directory / name).chmod(0o700)
    return headscale, directory / "tailscale", directory / "tailscaled"


def exercise_tailscale(binary):
    # 网络命名空间内无法下载，先在外部缓存发行包。
    packages()
    command = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), str(Path(binary).resolve())]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=1200)
    if completed.returncode:
        raise RuntimeError(f"Tailscale cases failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


def wait_for(predicate, timeout, what):
    deadline = time.monotonic() + timeout
    while True:
        try:
            if value := predicate():
                return value
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        if time.monotonic() > deadline:
            raise RuntimeError(f"Timed out waiting for {what}")
        time.sleep(0.3)


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


class Headscale:
    def __init__(self, binary, home):
        self.binary, self.home = binary, home

    def run(self, *arguments):
        completed = subprocess.run([self.binary, "-c", self.home / "config.yaml", "--force", *arguments],
                                   capture_output=True, text=True, timeout=30, cwd=self.home)
        if completed.returncode:
            raise RuntimeError(f"headscale {arguments}: {completed.stdout}{completed.stderr}")
        return completed.stdout

    def key(self, *flags):
        return self.run("preauthkeys", "create", "-u", "1", "-e", "1h", *flags).strip().splitlines()[-1]

    def nodes(self):
        return json.loads(self.run("nodes", "list", "-o", "json") or "[]")

    def node(self, name):
        return next((entry for entry in self.nodes() if entry.get("given_name") == name or entry.get("name") == name), None)


@contextmanager
def coordination(directory, authority, host=LOOPBACK, split=None, policy=None):
    from tls_fixtures import issue_certificate

    headscale, tailscale, tailscaled = install(directory)
    home = directory / "headscale-home"
    home.mkdir()
    certificate, key = issue_certificate(
        home, authority, "control", f"subjectAltName=IP:{host}\nextendedKeyUsage=serverAuth\n",
    )
    port, stun, metrics, grpc = available_ports(4)
    url = f"https://{host}:{port}"
    if policy:
        (home / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    (home / "config.yaml").write_text(json.dumps({
        "server_url": url,
        "listen_addr": f"{host}:{port}",
        "metrics_listen_addr": f"127.0.0.1:{metrics}",
        "grpc_listen_addr": f"127.0.0.1:{grpc}",
        "tls_cert_path": str(certificate),
        "tls_key_path": str(key),
        "noise": {"private_key_path": str(home / "noise.key")},
        "prefixes": {"v4": "100.64.0.0/10", "v6": "fd7a:115c:a1e0::/48", "allocation": "sequential"},
        "derp": {
            "server": {"enabled": True, "region_id": 999, "region_code": "headscale", "region_name": "Headscale",
                       "stun_listen_addr": f"{host}:{stun}", "private_key_path": str(home / "derp.key"),
                       "automatically_add_embedded_derp_region": True},
            "urls": [], "paths": [], "auto_update_enabled": False,
        },
        "disable_check_updates": True,
        "database": {"type": "sqlite", "sqlite": {"path": str(home / "db.sqlite")}},
        "log": {"level": "info"},
        "dns": {"magic_dns": True, "base_domain": DOMAIN, "override_local_dns": False,
                "nameservers": {"global": [], "split": split or {}}},
        "unix_socket": str(home / "headscale.sock"),
        "unix_socket_permission": "0700",
        "policy": {"mode": "file", "path": str(home / "policy.json") if policy else ""},
    }))
    log = (directory / "headscale.log").open("w", encoding="utf-8")
    process = subprocess.Popen([headscale, "-c", home / "config.yaml", "serve"], cwd=home,
                               stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    try:
        control = Headscale(headscale, home)
        wait_for(lambda: socket.create_connection((host, port), timeout=1).close() or True, 30, "headscale")
        wait_for(lambda: control.run("users", "create", "lab") or True, 30, "headscale user")
        yield control, url, tailscale, tailscaled
    finally:
        stop(process)
        log.close()


@contextmanager
def peer_node(directory, authority, control, url, tailscale, tailscaled, *, environment=None):
    state = directory / "peer-state"
    state.mkdir()
    socket_path = state / "tailscaled.sock"
    log = (directory / "peer.log").open("w", encoding="utf-8")
    env = os.environ | {"SSL_CERT_FILE": str(authority[0])} | (environment or {})
    process = subprocess.Popen(
        [tailscaled, "--tun=userspace-networking", f"--statedir={state}", f"--socket={socket_path}", "--port=0"],
        stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env,
    )
    try:
        cli = [tailscale, f"--socket={socket_path}"]
        wait_for(lambda: socket_path.exists(), 30, "tailscaled socket")
        subprocess.run([*cli, "up", f"--login-server={url}", f"--authkey={control.key()}", "--hostname=peer",
                        f"--advertise-routes={SUBNET}", "--advertise-exit-node", "--timeout=60s"],
                       check=True, capture_output=True, timeout=90, env=env)
        addresses = subprocess.run([*cli, "ip"], check=True, capture_output=True, text=True, timeout=10).stdout.split()
        entry = control.node("peer")
        control.run("nodes", "approve-routes", "-i", str(entry["id"]), "-r", f"{SUBNET},0.0.0.0/0,::/0")
        yield addresses
    finally:
        stop(process)
        log.close()


def http_connect(proxy, host, port, timeout=10):
    """HTTP CONNECT through the mixed port: status, whether the echo works and elapsed seconds."""
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    started = time.monotonic()
    status, echo = None, False
    try:
        with socket.create_connection((LOOPBACK, proxy), timeout=timeout) as client:
            client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head and (chunk := client.recv(1024)):
                head += chunk
            status = int(head.split()[1]) if head.startswith(b"HTTP/") else None
            if status == 200:
                client.sendall(b"tailnet-ping")
                data = b""
                while len(data) < 12 and (chunk := client.recv(64)):
                    data += chunk
                echo = data == b"tailnet-ping"
    except OSError:
        pass
    return {"status": status, "echo": echo, "fast": time.monotonic() - started < 4.5}


def state_files(root):
    """Relative paths and modes under the state directory; per-profile names are masked."""
    files = []
    for path in sorted(root.rglob("*")) if root.exists() else ():
        relative = re.sub(r"profile-data/[0-9a-f]{4}", "profile-data/<profile>", "/".join(path.relative_to(root).parts))
        files.append([relative, "dir" if path.is_dir() else oct(path.stat().st_mode & 0o777)])
    return files


def state_summary(root):
    """Stable facts about tailscaled.state: its keys and the stored login."""
    path = root / "tailscaled.state"
    if not path.exists():
        return None
    import base64

    stored = json.loads(path.read_text())
    keys = sorted(re.sub(r"profile-[0-9a-f]{4}", "profile-<id>", key) for key in stored)
    summary = {"keys": keys}
    profiles = json.loads(base64.b64decode(stored.get("_profiles", "e30=")))
    for profile in profiles.values():
        summary["profile"] = {"name": profile.get("Name"), "control": profile.get("ControlURL", "").split(":")[0],
                              "magic-dns": profile.get("NetworkProfile", {}).get("MagicDNSName")}
    current = base64.b64decode(stored.get("_current-profile", "")).decode()
    if current in stored:
        prefs = json.loads(base64.b64decode(stored[current]))
        summary["prefs"] = {key: prefs.get(key) for key in ("RouteAll", "ExitNodeIP", "ExitNodeAllowLANAccess",
                                                            "CorpDNS", "WantRunning", "LoggedOut", "Hostname")}
        summary["machine-key"] = base64.b64decode(stored.get("_machinekey", "")).decode().split(":")[0]
    return summary


def node_summary(entry):
    if entry is None:
        return None
    return {"given-name": entry.get("given_name"), "online": entry.get("online"),
            "addresses": len(entry.get("ip_addresses", [])), "register-method": entry.get("register_method")}


def warm_up(proxy, host, port):
    deadline = time.monotonic() + WARMUP
    while not http_connect(proxy, host, port, timeout=6)["echo"]:
        if time.monotonic() > deadline:
            raise RuntimeError("Tailscale network did not come up")
        time.sleep(0.5)


def proxy_config(mixed, controller_port, dns_port, authority, **options):
    return {
        "mixed-port": mixed,
        "external-controller": f"{LOOPBACK}:{controller_port}",
        "secret": SECRET,
        "dns": {"enable": True, "listen": f"{LOOPBACK}:{dns_port}", "ipv6": True,
                "default-nameserver": ["127.0.0.1:9"], "nameserver": ["tailscale://ts"]},
        "proxies": [{"name": "ts", "type": "tailscale", "hostname": "edge", "udp": True} | options],
        "rules": ["MATCH,ts"],
    }


def service(binary, config, mixed, authority, **keywords):
    """mihomo 解析配置时即捕获证书池，custom-certificates 对控制面无效，故经系统根证书信任测试 CA。"""
    import run

    return run.running_service(binary, json.dumps(config), mixed,
                               environment={"SSL_CERT_FILE": str(authority[0])}, **keywords)


def observe(binary):
    import run
    from easytier_cases import dns_query, echo_servers, udp_echo
    from tls_fixtures import certificate_authority

    for command in ("ip link set lo up", "ip link add d0 type dummy",
                    f"ip addr add {SUBNET_IP}/24 dev d0", "ip link set d0 up"):
        subprocess.run(command.split(), check=True)
    results = {}
    with tempfile.TemporaryDirectory() as temporary, echo_servers() as echo:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        with coordination(directory, authority) as (control, url, tailscale, tailscaled), \
                peer_node(directory, authority, control, url, tailscale, tailscaled) as peer:
            peer4 = next(address for address in peer if "." in address)
            peer6 = next(address for address in peer if ":" in address)
            key = control.key("--reusable")
            mixed, api, dns = available_ports(3)
            state = directory / "edge-state"
            state.mkdir()
            config = proxy_config(mixed, api, dns, authority, **{"auth-key": key, "control-url": url,
                                                                 "accept-routes": True})
            with service(binary, config, mixed, authority, directory=state) as home:
                wait_for_controller(api)
                warm_up(mixed, peer4, echo)
                for label, host in {
                    "peer": peer4,
                    "peer-ipv6": peer6,
                    "peer-name": f"peer.{DOMAIN}",
                    "short-name": "peer",
                    "missing-name": f"missing.{DOMAIN}",
                    "subnet": SUBNET_IP,
                    "outside-route": "192.0.2.1",
                }.items():
                    results[f"tailscale-tcp-{label}"] = http_connect(mixed, host, echo)
                results["tailscale-tcp-absent-host"] = http_connect(mixed, "100.64.0.50", echo, timeout=12)
                for label, host in {"peer": peer4, "peer-name": f"peer.{DOMAIN}"}.items():
                    outcome = {"echo": False}
                    for _ in range(5):
                        outcome = udp_echo(mixed, host, echo)
                        if outcome["echo"]:
                            break
                    results[f"tailscale-udp-{label}"] = outcome
                for label, (name, qtype) in {
                    "peer-a": (f"peer.{DOMAIN}", 1),
                    "peer-aaaa": (f"peer.{DOMAIN}", 28),
                    "self-a": (f"edge.{DOMAIN}", 1),
                    "missing": (f"missing.{DOMAIN}", 1),
                    "outside": ("example.com", 1),
                }.items():
                    answer = dns_query(dns, name, qtype)
                    for record in answer.get("answers", []):
                        record[4] = {peer4: "<peer4>", peer6: "<peer6>"}.get(record[4], record[4])
                    results[f"tailscale-dns-{label}"] = answer
                view = request(api, "/proxies/ts")
                body = view.get("body", {})
                results["tailscale-proxy-view"] = {"status": view["status"], "type": body.get("type"),
                                                   "udp": body.get("udp")}
                results["tailscale-node"] = node_summary(control.node("edge"))
                first_id = (control.node("edge") or {}).get("id")
                results["tailscale-state-files"] = state_files(Path(home) / "tailscale")
                results["tailscale-state"] = state_summary(Path(home) / "tailscale")
            # 重启后沿用状态目录中的登录，不再需要认证密钥。
            mixed, api, dns = available_ports(3)
            config = proxy_config(mixed, api, dns, authority, **{"control-url": url})
            with service(binary, config, mixed, authority, directory=state):
                wait_for_controller(api)
                warm_up(mixed, peer4, echo)
                results["tailscale-restart"] = {"same-node": (control.node("edge") or {}).get("id") == first_id,
                                                "subnet-without-accept-routes": http_connect(mixed, SUBNET_IP, echo)}
            for label, options in {
                "exit-node-ip": {"exit-node": peer4},
                "exit-node-name": {"exit-node": "peer"},
                "exit-node-auto": {"exit-node": "auto:any"},
            }.items():
                mixed, api, dns = available_ports(3)
                config = proxy_config(mixed, api, dns, authority, **{"auth-key": key, "control-url": url,
                                                                     "hostname": label} | options)
                with service(binary, config, mixed, authority):
                    wait_for_controller(api)
                    warm_up(mixed, peer4, echo)
                    outcome = {"echo": False}
                    deadline = time.monotonic() + 20
                    while not outcome["echo"] and time.monotonic() < deadline:
                        outcome = http_connect(mixed, SUBNET_IP, echo)
                    results[f"tailscale-{label}"] = outcome
            mixed, api, dns = available_ports(3)
            config = proxy_config(mixed, api, dns, authority, **{"auth-key": control.key("--ephemeral"),
                                                                 "control-url": url, "hostname": "temp",
                                                                 "ephemeral": True})
            with service(binary, config, mixed, authority):
                wait_for_controller(api)
                warm_up(mixed, peer4, echo)
                results["tailscale-ephemeral"] = node_summary(control.node("temp"))
            mixed, api, dns = available_ports(3)
            config = proxy_config(mixed, api, dns, authority, **{"auth-key": key, "control-url": url,
                                                                 "hostname": "custom-ca"})
            config["tls"] = {"custom-certificates": [authority[0].read_text()]}
            with run.running_service(binary, json.dumps(config), mixed):
                wait_for_controller(api)
                results["tailscale-custom-certificates-only"] = http_connect(mixed, peer4, echo, timeout=12)
            # 不填密钥时日志给出认证链接，用户在网页上完成认证后，同一进程自动完成登录，重启后也不必再认证。
            mixed, api, dns = available_ports(3)
            config = proxy_config(mixed, api, dns, authority, **{"control-url": url, "hostname": "interactive"})
            config["log-level"] = "info"
            with tempfile.TemporaryDirectory() as directory:
                with service(binary, config, mixed, authority, directory=directory):
                    wait_for_controller(api)
                    before = http_connect(mixed, peer4, echo, timeout=12)
                    found = wait_for(lambda: re.findall(rf"{re.escape(url)}/register/\S+",
                                                        (Path(directory) / "proxy.log").read_text()), 20, "login URL")
                    links = {link.rstrip('"') for link in found}
                    control.run("auth", "register", "--auth-id", links.pop().rsplit("/", 1)[1], "--user", "lab")
                    warm_up(mixed, peer4, echo)
                    results["tailscale-interactive"] = {"before": before, "links": len(links) + 1,
                                                        "node": node_summary(control.node("interactive"))}
                with service(binary, config, mixed, authority, directory=directory):
                    wait_for_controller(api)
                    warm_up(mixed, peer4, echo)
                    results["tailscale-interactive"]["restarted"] = True
            for label, options in {
                "bad-auth-key": {"auth-key": "hskey-auth-bogus", "control-url": url},
                "no-auth-key": {"control-url": url},
                "control-down": {"auth-key": key, "control-url": "https://127.0.0.1:9"},
            }.items():
                mixed, api, dns = available_ports(3)
                config = proxy_config(mixed, api, dns, authority, **{"hostname": label} | options)
                with service(binary, config, mixed, authority):
                    wait_for_controller(api)
                    first = http_connect(mixed, peer4, echo, timeout=12)
                    time.sleep(2)
                    results[f"tailscale-{label}"] = {"first": first,
                                                     "again": http_connect(mixed, peer4, echo, timeout=12)}
    results.update(observe_tags(binary))
    return results


def observe_tags(binary):
    """单独的策略允许 lab 申请两项标签。登录后核对控制面的标签与状态文件的原顺序。"""
    import base64
    from tls_fixtures import certificate_authority

    tags = ["tag:office", "tag:edge"]
    policy = {
        "tagOwners": {tag: ["lab@"] for tag in tags},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
    }
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        with coordination(directory, authority, policy=policy) as (control, url, _, _):
            home = directory / "tagged"
            home.mkdir()
            mixed, api, dns = available_ports(3)
            config = proxy_config(mixed, api, dns, authority, **{"control-url": url, "advertise-tags": tags})
            config["log-level"] = "info"
            with service(binary, config, mixed, authority, directory=home):
                wait_for_controller(api)
                # 以独立命名空间内的空地址触发惰性启动，不需要额外的对端。
                http_connect(mixed, "100.64.0.50", 80, timeout=1)
                link = wait_for(lambda: re.search(rf"{re.escape(url)}/register/([^\s\"]+)",
                                                    (home / "proxy.log").read_text()), 20, "tag login URL")
                control.run("auth", "register", "--auth-id", link[1], "--user", "lab")
                wait_for(lambda: any(n.get("online") for n in control.nodes() or []), 30, "tagged node")
                stored = json.loads((home / "tailscale" / "tailscaled.state").read_text())
                profile = base64.b64decode(stored["_current-profile"]).decode()
                prefs = json.loads(base64.b64decode(stored[profile]))
                return {
                    "tailscale-advertise-tags": sorted(control.node("edge").get("tags", [])),
                    "tailscale-advertise-tags-state": prefs.get("AdvertiseTags"),
                }


if __name__ == "__main__":
    print(json.dumps(observe(sys.argv[1]), sort_keys=True))
