"""QUIC 出站首个飞行段在线路上的形态，与固定版对比。

任何旁观者都能用报文里的连接标识解开 QUIC Initial 包，因此客户端的 ClientHello、传输参数、帧布局和数据报长度都是明文特征。
脚本在回环上接收 Hysteria、Hysteria2、TUIC、TrustTunnel、MASQUE、ShadowQUIC 和 VLESS XHTTP（HTTP/3）出站以及 DoQ、HTTP/3 DoH 上游的首批数据报，
解开后逐项比较。目的连接标识的长度逐连接随机，只比较取值范围和是否变化。
"""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controller_cases import LOOPBACK  # noqa: E402
from masque_l4_cases import key_material  # noqa: E402
from quic_probe_cases import SALT, joined, keys, read_varint, transport_parameters  # noqa: E402
from reload_cases import available_ports  # noqa: E402
from run import running_service  # noqa: E402
from sniffer_payload_cases import expand  # noqa: E402
from vmess_cases import UUID  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "quic_client_expected.json"
NAME = "quic-client.test"
PASSWORD = "quic-client-password"
FRAMES = {0: "padding", 1: "ping", 6: "crypto"}


def layout(data):
    """帧的顺序与长度，以及 CRYPTO 内容。"""
    names, content, offset = [], {}, 0
    while offset < len(data):
        kind, offset = read_varint(data, offset)
        if kind == 6:
            start, offset = read_varint(data, offset)
            length, offset = read_varint(data, offset)
            content[start] = data[offset:offset + length]
            offset += length
            names.append("crypto")
        elif kind == 0:
            if names[-1:] != ["padding"]:
                names.append("padding")
        elif kind == 1:
            names.append("ping")
        else:
            names.append(hex(kind))
            break
    return names, content


def client_hello(message):
    offset = 38 + 1 + message[38]
    size = int.from_bytes(message[offset:offset + 2], "big")
    suites = message[offset + 2:offset + 2 + size].hex()
    shape = {"version": message[4:6].hex(), "session": message[38], "suites": suites, "extensions": []}
    offset += 2 + size + 2 + 2
    while offset < len(message):
        kind, length = struct.unpack_from("!HH", message, offset)
        body = message[offset + 4:offset + 4 + length]
        offset += 4 + length
        if kind == 57:
            shape["parameters"] = transport_parameters(body)
        elif kind == 51:
            groups, position = [], 2
            while position < len(body):
                group, share = struct.unpack_from("!HH", body, position)
                groups.append([group, share])
                position += 4 + share
            shape["extensions"].append([kind, groups])
            continue
        shape["extensions"].append([kind, None if kind == 57 else body.hex()])
    return shape


def initial(data):
    """解开一个数据报开头的 Initial 包。"""
    if data[0] & 0xF0 != 0xC0:
        return None
    position, identifiers = 5, []
    for _ in range(2):
        identifiers.append(data[position + 1:position + 1 + data[position]])
        position += 1 + data[position]
    token, position = read_varint(data, position)
    position += token
    length, position = read_varint(data, position)
    secret = hmac.digest(SALT, identifiers[0], hashlib.sha256)
    key, iv, protection = keys(expand(secret, "client in", 32))
    engine = Cipher(algorithms.AES(protection), modes.ECB()).encryptor()
    mask = engine.update(data[position + 4:position + 20])
    first = data[0] ^ mask[0] & 0x0F
    size = (first & 3) + 1
    number = bytes(a ^ b for a, b in zip(data[position:position + size], mask[1:]))
    header = bytes([first]) + data[1:position] + number
    nonce = (int.from_bytes(iv, "big") ^ int.from_bytes(number, "big")).to_bytes(12, "big")
    plain = AESGCM(key).decrypt(nonce, data[position + size:position + length], header)
    names, content = layout(plain)
    shape = {
        "size": len(data), "version": data[1:5].hex(), "destination-id": len(identifiers[0]),
        "source-id": len(identifiers[1]),
        "token": token, "number": [size, int.from_bytes(number, "big")], "frames": names,
        "trailing": len(data) - position - length,
    }
    return shape, content


def observe(server):
    """首个数据报到达后 80 毫秒内的全部数据报，早于首次重传。"""
    server.settimeout(5)
    received = [server.recv(65535)]
    deadline = time.monotonic() + 0.08
    while (remaining := deadline - time.monotonic()) > 0:
        server.settimeout(remaining)
        try:
            received.append(server.recv(65535))
        except TimeoutError:
            break
    shapes, pieces = [], {}
    for data in received:
        parsed = initial(data)
        if parsed is None:
            shapes.append(["other", len(data)])
            continue
        shapes.append(parsed[0])
        pieces.update(parsed[1])
    message = joined(pieces)
    complete = len(message) >= 4 and len(message) == 4 + int.from_bytes(message[1:4], "big")
    return {"datagrams": shapes, "hello": client_hello(message) if complete else None}


def nodes():
    tls = {"skip-cert-verify": True, "sni": NAME}
    with tempfile.TemporaryDirectory() as directory:
        _, _, private, public, _, _ = key_material(Path(directory))
    masque = {"type": "masque", "private-key": private, "public-key": public, "udp": True}
    shadow = {"type": "shadowquic", "username": "u", "password": PASSWORD, "sni": NAME}
    return {
        "hysteria": {"type": "hysteria", "auth-str": "x", "up": 10, "down": 10} | tls,
        "hysteria2": {"type": "hysteria2", "password": PASSWORD} | tls,
        "hysteria2-bandwidth": {"type": "hysteria2", "password": PASSWORD, "up": 10, "down": 10} | tls,
        "hysteria2-alpn": {"type": "hysteria2", "password": PASSWORD, "alpn": ["h3", "other"]} | tls,
        "tuic": {"type": "tuic", "uuid": UUID, "password": PASSWORD} | tls,
        "tuic-bbr": {"type": "tuic", "uuid": UUID, "password": PASSWORD, "congestion-controller": "bbr"} | tls,
        "tuic-no-name": {"type": "tuic", "uuid": UUID, "password": PASSWORD, "disable-sni": True} | tls,
        "tuic-0rtt": {"type": "tuic", "uuid": UUID, "password": PASSWORD, "reduce-rtt": True} | tls,
        "trusttunnel": {"type": "trusttunnel", "username": "u", "password": PASSWORD, "quic": True} | tls,
        "vless-xhttp": {
            "type": "vless", "uuid": UUID, "tls": True, "servername": NAME, "skip-cert-verify": True,
            "network": "xhttp", "alpn": ["h3"]},
        "masque": masque | {"ip": "192.0.2.1/24"},
        "masque-l4": masque | {"network": "h3-l4proxy"},
        "shadowquic": shadow,
        "shadowquic-alpn": shadow | {"alpn": ["h3", "other"]},
        "shadowquic-0rtt": shadow | {"zero-rtt": True},
    }


def exercise(binary):
    results = {}
    cases = nodes()
    sinks = {name: socket.socket(type=socket.SOCK_DGRAM) for name in [*cases, "doq", "doh3"]}
    try:
        for sink in sinks.values():
            sink.bind((LOOPBACK, 0))
        proxy, *entries = available_ports(1 + len(cases))
        port = {name: sink.getsockname()[1] for name, sink in sinks.items()}
        config = {
            "mixed-port": proxy,
            "listeners": [
                {"name": f"in-{name}", "type": "mixed", "listen": LOOPBACK, "port": entry, "proxy": name}
                for name, entry in zip(cases, entries)
            ],
            "proxies": [{"name": name, "server": LOOPBACK, "port": port[name]} | node for name, node in cases.items()],
            "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), proxy):
            time.sleep(1)
            for name, entry in zip(cases, entries):
                with socket.create_connection((LOOPBACK, entry), timeout=5) as client:
                    # 四层代理模式先在本地解析目标域名。
                    target = b"192.0.2.80" if name == "masque-l4" else b"target.test"
                    client.sendall(b"CONNECT " + target + b":443 HTTP/1.1\r\n\r\n")
                    results[name] = observe(sinks[name])
        for name, upstream in (
            ("doq", f"quic://{LOOPBACK}:{port['doq']}#skip-cert-verify=true"),
            ("doh3", f"https://{LOOPBACK}:{port['doh3']}/dns-query#h3=true&skip-cert-verify=true"),
        ):
            listen, proxy = available_ports(2, udp=True)
            config = {
                "mixed-port": proxy, "rules": ["MATCH,DIRECT"],
                "dns": {"enable": True, "listen": f"{LOOPBACK}:{listen}", "nameserver": [upstream]},
            }
            with running_service(binary, json.dumps(config), proxy):
                time.sleep(1)
                with socket.socket(type=socket.SOCK_DGRAM) as client:
                    query = b"\0\1\1\0\0\1\0\0\0\0\0\0\6lookup\4test\0\0\1\0\1"
                    client.sendto(query, (LOOPBACK, listen))
                    results[name] = observe(sinks[name])
    finally:
        for sink in sinks.values():
            sink.close()
    # 目的连接标识的长度逐连接随机，只比较取值范围和是否变化。
    lengths = {
        datagram.pop("destination-id")
        for result in results.values() for datagram in result["datagrams"] if isinstance(datagram, dict)
    }
    results["destination-ids"] = {"within": min(lengths) >= 8 and max(lengths) <= 20, "varies": len(lengths) > 1}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--update", action="store_true", help="Rewrite quic_client_expected.json.")
    args = parser.parse_args()
    if args.update:
        from run import install_reference

        with tempfile.TemporaryDirectory() as directory:
            reference = install_reference(args.reference_archive, Path(directory))
            observed, again = exercise(reference), exercise(reference)
        unstable = {key: (observed[key], again[key]) for key in observed if observed[key] != again[key]}
        assert not unstable, json.dumps(unstable)
        EXPECTED.write_text(json.dumps(observed, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.candidate is not None:
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        actual = exercise(args.candidate.resolve())
        failures = [name for name in expected if actual.get(name) != expected[name]]
        for name in failures:
            print(f"{name}:\n  expected {json.dumps(expected[name])}\n  got      {json.dumps(actual.get(name))}")
        print(f"quic-client: {len(expected) - len(failures)}/{len(expected)} cases passed")
        if failures:
            raise SystemExit(1)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
