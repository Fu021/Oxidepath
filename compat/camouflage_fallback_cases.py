"""ShadowTLS、ResTLS 与 JLS 入站把未认证连接转交给伪装站点的过程与固定版对比。

伪装站点是由用例控制的裸 TCP 服务。分别发送残缺的 ClientHello、完整的普通 ClientHello 和
明文请求，比较站点收到的数据、站点先发数据时的表现、任一方关闭后的结果，以及 ResTLS 与
JLS 的 `rate-limit` 限速耗时。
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
from jls_cases import tls_hello  # noqa: E402
from reality_fallback_cases import (  # noqa: E402
    PARTIAL, REQUEST, TRUNCATED, attempt, drain, listening, partial, reply, state,
)
from reload_cases import available_ports  # noqa: E402
from silent_client_cases import CAMOUFLAGED, bare_listeners  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "camouflage_fallback_expected.json"
ALERT = b"\x15\x03\x03\x00\x02\x02\x28"
VOLUME = 400_000
LIMIT = {"rate-limit": 1_600_000}


class Fixture:
    def __init__(self, kind, options):
        self.cover = socket.create_server((LOOPBACK, 0))
        # ShadowTLS 与 JLS 收齐 ClientHello 后才连接站点。
        self.cover.settimeout(4)
        self.port, = available_ports(1)
        listener = bare_listeners(f"{LOOPBACK}:{self.cover.getsockname()[1]}")[kind]
        listener = {
            key: value | options if key in ("res-tls", "jls-config") else value for key, value in listener.items()
        }
        self.listener = {"name": f"Server{self.port}", "listen": LOOPBACK, "port": self.port} | listener

    def connect(self, first=b""):
        client = socket.create_connection((LOOPBACK, self.port), TIMEOUT)
        if first:
            client.sendall(first)
        try:
            site, _ = self.cover.accept()
        except TimeoutError:
            client.close()
            raise
        site.settimeout(TIMEOUT)
        return client, site


def quiet(site):
    """读走站点已经收到的数据。"""
    site.settimeout(1)
    try:
        while site.recv(65536):
            pass
    except OSError:
        pass
    site.settimeout(TIMEOUT)


def hello(fixture, first):
    client, site = fixture.connect(first)
    with client, site:
        result = {"site": drain(site, len(first)) == first}
        site.sendall(ALERT)
        result["client"] = state(client)
        client.sendall(b"more")
        result["next"] = state(site)
        try:
            site.sendall(b"again")
            result["back"] = state(client)
        except OSError:
            result["back"] = "closed"
    return result


def client_leaves(fixture, first, half):
    client, site = fixture.connect(first)
    with client, site:
        quiet(site)
        if half:
            client.shutdown(socket.SHUT_WR)
        else:
            client.close()
        # 固定版多在客户端半关闭后断开两个方向，Rust 实现只传递半关闭，因此只比较站点一侧。
        return state(site)


def site_closes(fixture, first):
    client, site = fixture.connect(first)
    with client:
        with site:
            quiet(site)
        return state(client)


def limited(fixture, first, upload):
    client, site = fixture.connect(first)
    with client, site, ThreadPoolExecutor(1) as pool:
        assert drain(site, len(first)) == first
        site.sendall(b"ready")
        assert drain(client, 5) == b"ready"
        source, sink = (client, site) if upload else (site, client)
        began = time.monotonic()
        sending = pool.submit(source.sendall, bytes(VOLUME))
        assert len(drain(sink, VOLUME)) == VOLUME
        sending.result()
        return round((time.monotonic() - began) * 2) / 2


def exercise(binary):
    from run import running_service

    complete = tls_hello()
    cases, fixtures = {}, []

    def add(name, kind, action, *arguments, options=None):
        fixture = Fixture(kind, options or {})
        fixtures.append(fixture)
        cases[f"{kind}-{name}"] = (action, fixture, *arguments)

    for kind in CAMOUFLAGED:
        for label, first in (("partial-header", PARTIAL), ("partial-hello", TRUNCATED)):
            add(label, kind, partial, first)
            add(f"{label}-site-close", kind, site_closes, first)
        add("request", kind, reply)
        add("hello", kind, hello, complete)
        for label, first in (("request", REQUEST), ("hello", complete)):
            add(f"{label}-half-close", kind, client_leaves, first, True)
            add(f"{label}-close", kind, client_leaves, first, False)
            # 固定版的 ShadowTLS v2 在站点关闭后仍留着客户端连接，Rust 实现随之关闭。
            if (kind, label) != ("shadowtls-2", "hello"):
                add(f"{label}-site-close", kind, site_closes, first)
            if kind in ("restls", "jls"):
                for direction in ("upload", "download"):
                    add(f"{label}-{direction}-limit", kind, limited, first, direction == "upload", options=LIMIT)
    # 就绪检查会连接一个监听器，留一个不参与用例的端口给它。
    spare = Fixture("jls", {})
    fixtures.append(spare)
    config = {"listeners": [fixture.listener for fixture in fixtures], "rules": ["MATCH,DIRECT"]}
    try:
        with running_service(binary, json.dumps(config), spare.port), ThreadPoolExecutor(len(cases)) as pool:
            deadline = time.monotonic() + TIMEOUT
            while not all(listening(fixture.port) for fixture in fixtures):
                assert time.monotonic() < deadline, "listeners are not ready"
                time.sleep(0.05)
            running = {name: pool.submit(*case) for name, case in cases.items()}
            return {name: attempt(future) for name, future in running.items()}
    finally:
        for fixture in fixtures:
            fixture.cover.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    parser.add_argument("--update", action="store_true", help="Rewrite camouflage_fallback_expected.json.")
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
        print(f"camouflage-fallback: {len(expected)} cases passed")


if __name__ == "__main__":
    main()
