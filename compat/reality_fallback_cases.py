"""REALITY 入站把未认证连接转交给伪装站点的过程与固定版对比。

伪装站点是由用例控制的裸 TCP 服务。比较 ClientHello 尚未收齐时的逐段转发、站点先发数据、
任一方关闭后的表现，以及 limit-fallback-upload 与 limit-fallback-download 的限速耗时。
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK, TIMEOUT  # noqa: E402
from reality_cases import COVER_NAME, SHORT_ID, keypair  # noqa: E402
from reload_cases import available_ports  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "reality_fallback_expected.json"
PARTIAL = b"\x16\x03\x01"
# 声明 512 字节的 ClientHello 记录，只发出开头。
TRUNCATED = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + bytes(20)
REQUEST = b"GET / HTTP/1.0\r\n\r\n"
REPLY = b"HTTP/1.0 200 OK\r\n\r\nfixture"
RATE = 400_000
LIMITS = {
    "plain": {},
    # 只有余量和突发而没有速率时不限速。
    "no-rate": {"after-bytes": 1000, "burst-bytes-per-sec": 1000},
    "rate": {"bytes-per-sec": RATE},
    "small-burst": {"bytes-per-sec": RATE, "burst-bytes-per-sec": 1000},
    "burst": {"bytes-per-sec": RATE, "burst-bytes-per-sec": 3 * RATE},
    "after": {"bytes-per-sec": RATE, "after-bytes": 2 * RATE},
}
VOLUME = 4 * RATE


def drain(connection, size):
    received = bytearray()
    while len(received) < size:
        chunk = connection.recv(min(65536, size - len(received)))
        if not chunk:
            break
        received += chunk
    return bytes(received)


def state(connection, wait=1.5):
    """连接在一段时间内的表现：收到的数据、结束，或仍然保持。"""
    connection.settimeout(wait)
    data = b""
    try:
        while received := connection.recv(4096):
            data += received
            # 同一段数据可能分几次到达，停顿后才算收完。
            connection.settimeout(0.2)
    except TimeoutError:
        return data.decode("latin-1") or "open"
    except ConnectionError:
        pass
    finally:
        connection.settimeout(TIMEOUT)
    return data.decode("latin-1") if data else "closed"


class Fixture:
    """一个带 REALITY 的 Trojan 监听器和它的裸 TCP 伪装站点。"""

    def __init__(self, private, limits):
        self.cover = socket.create_server((LOOPBACK, 0))
        self.cover.settimeout(TIMEOUT)
        self.port, = available_ports(1)
        self.listener = {
            "name": f"Server{self.port}", "type": "trojan", "listen": LOOPBACK, "port": self.port,
            "users": [{"username": "fixture", "password": "fixture"}],
            "reality-config": {
                "dest": f"{LOOPBACK}:{self.cover.getsockname()[1]}", "private-key": private,
                "short-id": [SHORT_ID], "server-names": [COVER_NAME],
            } | limits,
        }

    def connect(self, first=b""):
        client = socket.create_connection((LOOPBACK, self.port), TIMEOUT)
        if first:
            client.sendall(first)
        site, _ = self.cover.accept()
        site.settimeout(TIMEOUT)
        return client, site


def partial(fixture, hello):
    client, site = fixture.connect(hello)
    with client, site:
        result = {"site": state(site)}
        site.sendall(b"early")
        result["client"] = state(client)
        client.sendall(b"more")
        result["next"] = state(site)
    return result


def site_first(fixture):
    client, site = fixture.connect()
    with client, site:
        site.sendall(b"220 fixture")
        result = {"client": state(client)}
        client.sendall(REQUEST)
        result["site"] = state(site)
    return result


def site_closes(fixture, first):
    client, site = fixture.connect(first)
    with client:
        with site:
            if first:
                state(site)
        return state(client)


def client_leaves(fixture, first, half):
    client, site = fixture.connect(first)
    with client, site:
        if first:
            state(site)
        if half:
            client.shutdown(socket.SHUT_WR)
        else:
            client.close()
        # 转发开始后，固定版不把客户端的结束传给站点，站点一侧的连接会一直留着。
        # Rust 实现照常传递，与直接访问站点相同，这里不比较。
        result = {} if first == REQUEST else {"site": state(site)}
        if half:
            result["client"] = state(client)
        return result


def reply(fixture):
    client, site = fixture.connect(REQUEST)
    with client, site:
        result = {"site": state(site)}
        site.sendall(REPLY)
        result["client"] = state(client)
    return result


def patient(fixture, first):
    """十二秒没有新数据时，连接是否仍由伪装站点决定去留。"""
    client, site = fixture.connect(first)
    with client, site:
        time.sleep(12)
        if first:
            state(site)
        result = {"idle": state(client, 0.5)}
        try:
            site.sendall(b"late")
            result["client"] = state(client)
        except OSError:
            result["client"] = "closed"
    return result


def limited(fixture, upload):
    """传完固定数据量的耗时，按半秒取整。"""
    client, site = fixture.connect(REQUEST)
    with client, site, ThreadPoolExecutor(1) as pool:
        assert drain(site, len(REQUEST)) == REQUEST
        # 让两个方向都进入转发。
        site.sendall(b"ready")
        assert drain(client, 5) == b"ready"
        source, sink = (client, site) if upload else (site, client)
        began = time.monotonic()
        sending = pool.submit(source.sendall, bytes(VOLUME))
        assert len(drain(sink, VOLUME)) == VOLUME
        elapsed = time.monotonic() - began
        sending.result()
    return round(elapsed * 2) / 2


def exercise(binary):
    from run import running_service

    private, _ = keypair()
    cases, fixtures = {}, []

    def add(name, limits, action, *arguments):
        fixture = Fixture(private, limits)
        fixtures.append(fixture)
        cases[name] = (action, fixture, *arguments)

    for label, first in (("partial-header", PARTIAL), ("partial-hello", TRUNCATED)):
        add(label, {}, partial, first)
        add(f"{label}-half-close", {}, client_leaves, first, True)
        add(f"{label}-close", {}, client_leaves, first, False)
        add(f"{label}-site-close", {}, site_closes, first)
        add(f"{label}-idle", {}, patient, first)
    add("silent-idle", {}, patient, b"")
    add("silent-close", {}, client_leaves, b"", False)
    add("silent-site-close", {}, site_closes, b"")
    add("site-first", {}, site_first)
    add("request", {}, reply)
    add("request-half-close", {}, client_leaves, REQUEST, True)
    add("request-site-close", {}, site_closes, REQUEST)
    for direction in ("upload", "download"):
        for label, limit in LIMITS.items():
            add(
                f"{direction}-{label}", {f"limit-fallback-{direction}": limit} if limit else {},
                limited, direction == "upload",
            )
        # 另一方向的限制不影响本方向。
        other = "download" if direction == "upload" else "upload"
        add(f"{direction}-other", {f"limit-fallback-{other}": LIMITS["rate"]}, limited, direction == "upload")
    config = {"listeners": [fixture.listener for fixture in fixtures], "rules": ["MATCH,DIRECT"]}
    try:
        # 就绪检查会连接第一个监听器，留一个不参与用例的端口给它。
        spare = Fixture(private, {})
        fixtures.append(spare)
        config["listeners"].append(spare.listener)
        with running_service(binary, json.dumps(config), spare.port), ThreadPoolExecutor(len(cases)) as pool:
            for fixture in fixtures:
                deadline = time.monotonic() + TIMEOUT
                while fixture.listener and not listening(fixture.port):
                    assert time.monotonic() < deadline, f"{fixture.port} is not listening"
                    time.sleep(0.05)
            running = {name: pool.submit(action, *arguments) for name, (action, *arguments) in cases.items()}
            return {name: attempt(future) for name, future in running.items()}
    finally:
        for fixture in fixtures:
            fixture.cover.close()


def listening(port):
    """只看监听表，不发起连接，避免伪装站点收到多余的连接。"""
    suffix = f":{port:04X}"
    for line in Path("/proc/net/tcp").read_text(encoding="ascii").splitlines()[1:]:
        fields = line.split()
        if fields[1].endswith(suffix) and fields[3] == "0A":
            return True
    return False


def attempt(future):
    try:
        return future.result()
    except (OSError, AssertionError) as error:
        return type(error).__name__


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite reality_fallback_expected.json.")
    args = parser.parse_args()
    from run import install_reference

    if args.observe or args.update:
        with tempfile.TemporaryDirectory() as directory:
            observed = exercise(install_reference(args.reference_archive, Path(directory)))
        print(json.dumps(observed, indent=2, sort_keys=True))
        if args.update:
            EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [name for name in expected.keys() | actual.keys() if actual.get(name) != expected.get(name)]
        for name in sorted(failures):
            print(f"{name}: expected {expected.get(name)}, got {actual.get(name)}")
        if failures:
            raise SystemExit(1)
        print(f"reality-fallback: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
