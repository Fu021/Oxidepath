"""`POST /upgrade` 内核升级：认证、方法、版本查询失败和只信任内嵌根证书。

固定版从 GitHub 下载升级包时只信任程序内嵌的 Mozilla 根证书，离线夹具无法伪造成功路径。
脚本在 `unshare -rnm` 中把 GitHub 域名经 `/etc/hosts` 指向本机 443 端口的 TLS 夹具，
并通过 `SSL_CERT_FILE` 让系统信任夹具 CA，观察升级请求是否拒绝该证书、是否经过规则，
以及失败后可执行文件、备份目录和控制器状态。成功路径由 Rust 单元测试覆盖。
"""

import argparse
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

EXPECTED = Path(__file__).resolve().parent / "upgrade_expected.json"
HOSTS = ("github.com", "api.github.com")
SECRET = "oxidepath-compat-upgrade"
AUTH = {"Authorization": f"Bearer {SECRET}"}
CONTROLLER = 19090


def certificates(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    validity = (now - datetime.timedelta(days=1), now + datetime.timedelta(days=30))
    authority_key = ec.generate_private_key(ec.SECP256R1())
    authority_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Oxidepath upgrade fixture CA")])
    authority = (
        x509.CertificateBuilder().subject_name(authority_name).issuer_name(authority_name)
        .public_key(authority_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(validity[0]).not_valid_after(validity[1])
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(authority_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOSTS[0])]))
        .issuer_name(authority_name).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(validity[0]).not_valid_after(validity[1])
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host) for host in HOSTS]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(authority_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    paths = {name: directory / f"{name}.pem" for name in ("authority", "leaf", "key")}
    paths["authority"].write_bytes(authority.public_bytes(pem))
    paths["leaf"].write_bytes(leaf.public_bytes(pem))
    paths["key"].write_bytes(leaf_key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    return paths


class Fixture:
    """在 127.0.0.1:443 上应答 TLS，统计 TCP 连接、完成的握手和 HTTP 请求。"""

    def __init__(self, paths):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(paths["leaf"], paths["key"])
        self.listener = socket.create_server(("127.0.0.1", 443))
        self.counts = {"connections": 0, "handshakes": 0, "requests": 0}
        self.lock = threading.Lock()
        threading.Thread(target=self.serve, daemon=True).start()

    def count(self, name):
        with self.lock:
            self.counts[name] += 1

    def serve(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            self.count("connections")
            threading.Thread(target=self.handle, args=(connection,), daemon=True).start()

    def handle(self, connection):
        connection.settimeout(10)
        try:
            with self.context.wrap_socket(connection, server_side=True) as stream:
                self.count("handshakes")
                if stream.recv(65536):
                    self.count("requests")
                    stream.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except (OSError, ssl.SSLError):
            pass

    def snapshot(self):
        with self.lock:
            return dict(self.counts)

    def close(self):
        self.listener.close()


def fixture_trusted(paths):
    """确认夹具本身可用：信任夹具 CA 的客户端能完成握手。"""
    context = ssl.create_default_context(cafile=str(paths["authority"]))
    connection = http.client.HTTPSConnection(HOSTS[1], 443, context=context, timeout=5)
    try:
        connection.request("GET", "/")
        return connection.getresponse().status == 404
    finally:
        connection.close()


def call(path, method="GET", headers=AUTH, timeout=30):
    connection = http.client.HTTPConnection("127.0.0.1", CONTROLLER, timeout=timeout)
    try:
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        content = response.read()
        outcome = {"status": response.status}
        if content and response.getheader("Content-Type", "").startswith("application/json"):
            outcome["body"] = json.loads(content)
        return outcome
    finally:
        connection.close()


def wait_controller(process):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"process exited with {process.returncode}")
        try:
            if call("/version", timeout=2)["status"] == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError("controller did not start")


def scenario(binary, directory, name, rules, query="", environment=None):
    root = directory / name
    executable_directory = root / "bin"
    home = root / "home"
    executable_directory.mkdir(parents=True)
    home.mkdir()
    executable = executable_directory / "core"
    shutil.copy2(binary, executable)
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    config = {
        "external-controller": f"127.0.0.1:{CONTROLLER}", "secret": SECRET,
        "log-level": "silent", "rules": rules, "hosts": {host: "127.0.0.1" for host in HOSTS},
    }
    (home / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
    process = subprocess.Popen(
        [str(executable), "-d", str(home), "-f", str(home / "config.yaml")],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=os.environ | (environment or {}),
    )
    try:
        wait_controller(process)
        response = call(f"/upgrade{query}", "POST")
        time.sleep(0.5)
        message = response.get("body", {}).get("message", "")
        return {
            "status": response["status"],
            "message-prefix": message.split(":", 1)[0] if ":" in message else message,
            "executable-unchanged": hashlib.sha256(executable.read_bytes()).hexdigest() == digest,
            "work-directories": sorted(path.name for path in executable_directory.iterdir() if path.is_dir()),
            "still-running": process.poll() is None and call("/version", timeout=2)["status"] == 200,
        }
    finally:
        process.kill()
        process.wait()


def observe_all(binary):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        hosts = directory / "hosts"
        hosts.write_text("127.0.0.1 localhost\n" + "".join(f"127.0.0.1 {host}\n" for host in HOSTS))
        subprocess.run(["mount", "--bind", str(hosts), "/etc/hosts"], check=True)
        paths = certificates(directory)
        environment = {"SSL_CERT_FILE": str(paths["authority"])}
        direct = ["MATCH,DIRECT"]
        root = directory / "methods"
        (root / "home").mkdir(parents=True)
        (root / "home" / "config.yaml").write_text(json.dumps({
            "external-controller": f"127.0.0.1:{CONTROLLER}", "secret": SECRET,
            "log-level": "silent", "rules": direct,
        }), encoding="utf-8")
        process = subprocess.Popen(
            [str(binary), "-d", str(root / "home"), "-f", str(root / "home" / "config.yaml")],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            wait_controller(process)
            results["get"] = call("/upgrade")["status"]
            results["unauthorized"] = call("/upgrade", "POST", headers={})["status"]
            results["wrong-secret"] = call("/upgrade", "POST", headers={"Authorization": "Bearer wrong"})["status"]
        finally:
            process.kill()
            process.wait()

        results["unreachable"] = scenario(binary, directory, "unreachable", direct, environment=environment)
        results["unreachable-alpha-force"] = scenario(
            binary, directory, "unreachable-alpha-force", direct, "?channel=alpha&force=true", environment,
        )
        fixture = Fixture(paths)
        try:
            results["fixture-trusted-by-system-ca"] = fixture_trusted(paths)
            before = fixture.snapshot()
            outcome = scenario(binary, directory, "system-ca", direct, environment=environment)
            after = fixture.snapshot()
            outcome["fixture"] = {
                key: after[key] - before[key] > 0 for key in ("connections", "handshakes", "requests")
            }
            results["system-ca-not-trusted"] = outcome
            before = fixture.snapshot()
            outcome = scenario(binary, directory, "release-system-ca", direct, "?channel=Release", environment)
            after = fixture.snapshot()
            outcome["fixture"] = {
                key: after[key] - before[key] > 0 for key in ("connections", "handshakes", "requests")
            }
            results["release-system-ca-not-trusted"] = outcome
            before = fixture.snapshot()
            outcome = scenario(
                binary, directory, "rule-reject", ["DOMAIN-SUFFIX,github.com,REJECT", "MATCH,DIRECT"],
                environment=environment,
            )
            after = fixture.snapshot()
            outcome["fixture-contacted"] = after["connections"] > before["connections"]
            results["rule-reject"] = outcome
        finally:
            fixture.close()
    return results


def exercise(binary):
    """在新的用户、网络和挂载命名空间中运行全部场景。"""
    completed = subprocess.run(
        ["unshare", "-rnm", sys.executable, "-B", str(Path(__file__).resolve()), "--inside", str(Path(binary).resolve())],
        capture_output=True, text=True, timeout=600,
    )
    if completed.returncode:
        raise RuntimeError(f"upgrade cases failed:\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite upgrade_expected.json.")
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.inside:
        print(json.dumps(observe_all(args.inside)))
        return
    if args.observe or args.update:
        from run import install_reference

        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate)
        failures = [name for name, value in expected.items() if actual.get(name) != value]
        for name in failures:
            print(f"{name}: expected {expected[name]}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"upgrade: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
