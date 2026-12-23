from contextlib import contextmanager
import secrets
import select
import socket
import subprocess
from threading import Event, Thread

from controller_cases import LOOPBACK


def openssl(*arguments):
    subprocess.run(
        ["openssl", *arguments], check=True, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=10,
    )


def certificate_authority(directory):
    certificate = directory / "authority.pem"
    key = directory / "authority-key.pem"
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", key, "-out", certificate, "-subj", "/CN=Oxidepath test CA",
    )
    return certificate, key


def issue_certificate(directory, authority, name, extensions):
    certificate = directory / f"{name}.pem"
    key = directory / f"{name}-key.pem"
    request = directory / f"{name}.csr"
    extension_file = directory / f"{name}.cnf"
    extension_file.write_text(extensions, encoding="ascii")
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
        "-out", request, "-subj", f"/CN={name}",
    )
    openssl(
        "x509", "-req", "-days", "1", "-in", request, "-CA", authority[0],
        # 随机序列号的编码长度不固定，会改变线路上的证书长度。
        "-CAkey", authority[1], "-set_serial", f"0x5a{secrets.token_hex(19)}", "-extfile", extension_file,
        "-out", certificate,
    )
    return certificate, key


@contextmanager
def client_record_sizes(upstream, *, raw_after_tls12=False):
    """透明转发一条连接，按 TLS 记录头统计客户端的应用记录长度。"""
    stop = Event()
    sizes = []
    with socket.create_server((LOOPBACK, 0)) as listener:
        def forward():
            while not stop.is_set():
                if select.select([listener], [], [], 0.1)[0]:
                    break
            else:
                return
            client, _ = listener.accept()
            with client, socket.create_connection((LOOPBACK, upstream), timeout=3) as server:
                buffer = bytearray()
                switched = False
                try:
                    while not stop.is_set():
                        for source in select.select([client, server], [], [], 0.1)[0]:
                            data = source.recv(65536)
                            if not data:
                                return
                            if source == client:
                                buffer.extend(data)
                                while len(buffer) >= 5 and not (raw_after_tls12 and sizes):
                                    size = int.from_bytes(buffer[3:5], "big")
                                    if len(buffer) < size + 5:
                                        break
                                    # ShadowTLS v1 在 TLS 1.2 Finished 后改为裸字节流。
                                    if raw_after_tls12 and switched and buffer[0] == 22:
                                        sizes.append(0)
                                        del buffer[:size + 5]
                                        break
                                    if buffer[0] == 20:
                                        switched = True
                                    if buffer[0] == 23:
                                        sizes.append(size)
                                    del buffer[:size + 5]
                                if raw_after_tls12 and sizes:
                                    sizes[0] += len(buffer)
                                    buffer.clear()
                                server.sendall(data)
                            else:
                                client.sendall(data)
                except (ConnectionError, TimeoutError):
                    pass

        worker = Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield listener.getsockname()[1], sizes
        finally:
            stop.set()
            worker.join()
