"""出站 TLS 客户端证书文件更新，与固定版对比。

SOCKS5、HTTP、Trojan、VLESS 和 VMess 节点启用 TLS，以配置目录内的文件提供客户端证书和私钥，指向回环上请求客户端证书的
TLS 服务。服务关闭会话票据，记录每次握手收到的客户端证书。被测进程启动后依次替换文件：完整替换为
新证书对、证书写成无效内容、只替换证书而私钥不匹配、随后补上匹配的私钥，检查之后的握手发送哪张
证书。另比较内联 PEM 的节点在文件变化后保持原证书。
"""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, SECRET, TIMEOUT  # noqa: E402
from reload_cases import available_ports, wait_for_controller  # noqa: E402
from tls_fixtures import certificate_authority, issue_certificate  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "outbound_certificate_reload_expected.json"
SETTLE = 1.5
CLIENT = "extendedKeyUsage=clientAuth\n"
NODES = {"socks5": 20001, "http": 20002, "trojan": 20003, "vless": 20004, "vmess": 20005, "inline": 20006}


@contextmanager
def recording_server(directory, authority):
    """A TLS server that requests a client certificate and records its SHA-256 per handshake,
    then answers one SOCKS5 or HTTP CONNECT request."""
    certificate, key = issue_certificate(
        directory, authority, "server", "subjectAltName=DNS:reload.test\nextendedKeyUsage=serverAuth\n",
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    context.load_verify_locations(authority[0])
    context.verify_mode = ssl.CERT_OPTIONAL
    context.options |= ssl.OP_NO_TICKET
    context.num_tickets = 0
    listener = socket.create_server((LOOPBACK, 0))
    listener.settimeout(0.1)
    seen = []
    stop = threading.Event()

    def handle(raw):
        with raw:
            raw.settimeout(5)
            try:
                with context.wrap_socket(raw, server_side=True) as secured:
                    peer = secured.getpeercert(binary_form=True)
                    seen.append(hashlib.sha256(peer).hexdigest() if peer else None)
                    first = secured.recv(1)
                    if first == b"\x05":
                        secured.recv(64)
                        secured.sendall(b"\x05\x00")
                        secured.recv(512)
                        secured.sendall(b"\x05\x00\x00\x01" + bytes(6))
                    else:
                        secured.recv(4096)
                        secured.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    secured.recv(1)
            except (OSError, ssl.SSLError):
                pass

    def serve():
        while not stop.is_set():
            try:
                raw, _ = listener.accept()
            except TimeoutError:
                continue
            threading.Thread(target=handle, args=(raw,), daemon=True).start()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield listener.getsockname()[1], seen
    finally:
        stop.set()
        worker.join()
        listener.close()


def handshake(mixed, target, seen):
    """Opens a SOCKS5 CONNECT through the tested process and returns the client certificate
    of the next handshake the server records."""
    count = len(seen)
    with socket.create_connection((LOOPBACK, mixed), timeout=TIMEOUT) as client:
        client.sendall(b"\x05\x01\x00")
        client.recv(2)
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.2") + target.to_bytes(2, "big"))
        deadline = time.monotonic() + 5
        while len(seen) == count and time.monotonic() < deadline:
            time.sleep(0.05)
    return seen[count] if len(seen) > count else "no-handshake"


def exercise(binary):
    from run import running_process

    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        pairs = {label: issue_certificate(directory, authority, f"client-{label}", CLIENT) for label in "abc"}

        def name(digest):
            for label, (certificate, _) in pairs.items():
                der = ssl.PEM_cert_to_DER_cert(certificate.read_text())
                if hashlib.sha256(der).hexdigest() == digest:
                    return label
            return digest

        with recording_server(directory, authority) as (server, seen):
            home = directory / "home"
            home.mkdir()
            (home / "cert.pem").write_bytes(pairs["a"][0].read_bytes())
            (home / "key.pem").write_bytes(pairs["a"][1].read_bytes())
            mixed, controller = available_ports(2)
            tls = {"server": LOOPBACK, "port": server, "tls": True, "skip-cert-verify": True}
            files = {"certificate": "cert.pem", "private-key": "key.pem"}
            inline = {"certificate": pairs["a"][0].read_text(), "private-key": pairs["a"][1].read_text()}
            config = {
                "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [
                    {"name": "socks5", "type": "socks5", **tls, **files},
                    {"name": "http", "type": "http", **tls, **files},
                    {"name": "trojan", "type": "trojan", "password": "unused", "sni": "reload.test", **tls, **files},
                    {"name": "vless", "type": "vless", "uuid": UUID, "servername": "reload.test", **tls, **files},
                    {"name": "vmess", "type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "auto",
                     "servername": "reload.test", **tls, **files},
                    {"name": "inline", "type": "socks5", **tls, **inline},
                ],
                "rules": [f"DST-PORT,{port},{node}" for node, port in NODES.items()] + ["MATCH,DIRECT"],
            }
            with running_process(binary, json.dumps(config), controller, directory=home):
                wait_for_controller(controller)
                observed = {node: [name(handshake(mixed, port, seen))] for node, port in NODES.items()}

                def write(certificate=None, key=None):
                    if certificate is not None:
                        (home / "cert.pem").write_bytes(certificate)
                    if key is not None:
                        (home / "key.pem").write_bytes(key)
                    time.sleep(SETTLE)
                    for node, port in NODES.items():
                        # The first handshake after the change may still use the old pair.
                        handshake(mixed, port, seen)
                    time.sleep(SETTLE)
                    for node, port in NODES.items():
                        observed[node].append(name(handshake(mixed, port, seen)))

                write(pairs["b"][0].read_bytes(), pairs["b"][1].read_bytes())
                write(b"not a certificate\n")
                write(pairs["c"][0].read_bytes())
                write(key=pairs["c"][1].read_bytes())
            for node, sequence in observed.items():
                results[f"outbound-certificate-reload-{node}"] = sequence
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite outbound_certificate_reload_expected.json.")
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
            print(f"outbound-certificate-reload: {len(expected)} cases passed")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
