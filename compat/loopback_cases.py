"""回环检测：DIRECT 出站连回本进程入站时的拒绝行为。

主差分为避免误判同机回显服务，会让固定版关闭回环检测。本脚本单独以默认设置
运行两端，并比较设置 `DISABLE_LOOPBACK_DETECTOR=true` 后的行为。
"""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reload_cases import available_ports  # noqa: E402
from run import LOOPBACK, install_reference, running_process, socks_address  # noqa: E402

WAIT = 2.0
EXPECTED = Path(__file__).resolve().parent / "loopback_expected.json"
PAYLOAD = b"loopback\x00probe"


@contextmanager
def tcp_echo():
    server = socket.create_server((LOOPBACK, 0))
    server.settimeout(0.1)
    contacts = []
    stop = threading.Event()

    def serve(connection):
        with connection:
            connection.settimeout(WAIT)
            try:
                while data := connection.recv(65535):
                    connection.sendall(data)
            except OSError:
                pass

    def accept():
        while not stop.is_set():
            try:
                connection, peer = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            contacts.append(peer)
            threading.Thread(target=serve, args=(connection,), daemon=True).start()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    try:
        yield server.getsockname()[1], contacts
    finally:
        stop.set()
        thread.join()
        server.close()


@contextmanager
def udp_echo():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((LOOPBACK, 0))
    server.settimeout(0.1)
    contacts = []
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                data, peer = server.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                return
            contacts.append(peer)
            server.sendto(b"echo:" + data, peer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield server.getsockname()[1], contacts
    finally:
        stop.set()
        thread.join()
        server.close()


def read_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def http_hop(sock, port, host=LOOPBACK):
    authority = f"{host}:{port}"
    sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(1)
        if not chunk:
            return "closed" if not response else response.split(b"\r\n", 1)[0].decode()
        response += chunk
    return response.split(b" ", 2)[1].decode()


def socks_hop(sock, port):
    sock.sendall(b"\x05\x01\x00")
    if read_exact(sock, 2) != b"\x05\x00":
        return "closed"
    sock.sendall(b"\x05\x01\x00" + socks_address(LOOPBACK, port))
    header = read_exact(sock, 4)
    if len(header) < 4:
        return "closed"
    read_exact(sock, {1: 4, 4: 16}.get(header[3], 0) + 2)
    return f"reply-{header[1]}"


def echo_after(sock):
    try:
        sock.sendall(PAYLOAD)
        return read_exact(sock, len(PAYLOAD)) == PAYLOAD
    except OSError:
        return False


def nested_tcp(entry, hops, echo, contacts, hop):
    """Chain CONNECT requests through `hops` listeners, ending at the echo origin."""
    before = len(contacts)
    started = time.monotonic()
    with socket.create_connection((LOOPBACK, entry), timeout=WAIT) as sock:
        replies = []
        try:
            for port in [*hops, echo]:
                reply = hop(sock, port)
                replies.append(reply)
                if reply not in ("200", "reply-0"):
                    break
            echoed = replies[-1] in ("200", "reply-0") and echo_after(sock)
        except OSError as error:
            replies.append(type(error).__name__)
            echoed = False
    return {
        # 被拒绝的一跳可能先回复成功再断开，回复受时序影响，不纳入比较。
        "echo": echoed,
        "origin-contacted": len(contacts) > before,
        "within-wait": time.monotonic() - started < WAIT,
    }


def udp_header(port):
    return b"\0\0\0" + socks_address(LOOPBACK, port)


def nested_udp(entry, relay, echo, contacts):
    """Send a SOCKS5 datagram whose target is another SOCKS5 UDP relay."""
    before = len(contacts)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((LOOPBACK, 0))
        client.settimeout(WAIT)
        inner = udp_header(echo) + PAYLOAD
        client.sendto(udp_header(relay) + inner, (LOOPBACK, entry))
        try:
            reply, _ = client.recvfrom(65535)
        except TimeoutError:
            reply = b""
    expected = udp_header(relay) + udp_header(echo) + b"echo:" + PAYLOAD
    return {
        "reply": reply == expected if reply else None,
        "origin-contacted": len(contacts) > before,
    }


def wait_until_forwarding(mixed, socks, echo, contacts):
    # 监听端口可连接时配置可能仍在加载，先确认两个入口都能直连回显。
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if all(
            nested_tcp(entry, [], echo, contacts, hop)["echo"]
            for entry, hop in ((mixed, http_hop), (socks, socks_hop))
        ):
            return
        time.sleep(0.1)
    raise RuntimeError("proxy did not start forwarding")


def configuration(mixed, socks, controller):
    return (
        "allow-lan: false\nmode: rule\nlog-level: debug\n"
        f"mixed-port: {mixed}\nsocks-port: {socks}\n"
        f"external-controller: {LOOPBACK}:{controller}\n"
        "proxies:\n  - { name: second, type: direct }\n"
        f"rules:\n  - IN-PORT,{socks},second\n  - MATCH,DIRECT\n"
    )


def observe(binary, environment):
    mixed, socks, controller = available_ports(3)
    contents = configuration(mixed, socks, controller)
    results = {}
    with (
        tempfile.TemporaryDirectory() as directory,
        running_process(binary, contents, mixed, environment=environment, directory=Path(directory)),
        tcp_echo() as (echo, tcp_contacts),
        udp_echo() as (udp_port, udp_contacts),
    ):
        wait_until_forwarding(mixed, socks, echo, tcp_contacts)
        results["tcp-http-self"] = nested_tcp(mixed, [mixed], echo, tcp_contacts, http_hop)
        results["tcp-socks-self"] = nested_tcp(mixed, [mixed], echo, tcp_contacts, socks_hop)
        results["tcp-http-self-twice"] = nested_tcp(mixed, [mixed, mixed], echo, tcp_contacts, http_hop)
        results["tcp-cross-instance"] = nested_tcp(mixed, [socks], echo, tcp_contacts, socks_hop)
        results["tcp-named-self"] = nested_tcp(socks, [socks], echo, tcp_contacts, socks_hop)
        results["tcp-named-then-builtin"] = nested_tcp(socks, [mixed], echo, tcp_contacts, socks_hop)
        results["udp-self"] = nested_udp(mixed, mixed, udp_port, udp_contacts)
        results["udp-cross-instance"] = nested_udp(mixed, socks, udp_port, udp_contacts)
        results["udp-named-self"] = nested_udp(socks, socks, udp_port, udp_contacts)
    return results


def exercise(binary):
    return {
        "default": observe(binary, None),
        "disabled": observe(binary, {"DISABLE_LOOPBACK_DETECTOR": "true"}),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite loopback_expected.json.")
    args = parser.parse_args()
    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            reference = install_reference(args.reference_archive, Path(directory))
            observed = exercise(reference)
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [
            (mode, name) for mode, cases in expected.items() for name, value in cases.items()
            if actual.get(mode, {}).get(name) != value
        ]
        for mode, name in failures:
            print(f"{mode}/{name}: expected {expected[mode][name]}, got {actual.get(mode, {}).get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"loopback: {sum(map(len, expected.values()))} cases passed")


if __name__ == "__main__":
    main()
