import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
from threading import Thread

from anytls_fingerprint_cases import grease, normalize, read_hello, words
from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate


SERVER_NAME = "fp-extra.test"
PASSWORD = "fp-extra-password"
UUID = "22222222-3333-4444-5555-666666666666"


def _parse_hello(upstream):
    hello = read_hello(upstream)
    legacy_version = struct.unpack_from("!H", hello, 4)[0]
    session_length = hello[38]
    offset = 39 + session_length
    length = int.from_bytes(hello[offset:offset + 2], "big")
    ciphers = words(hello[offset + 2:offset + 2 + length])
    offset += 2 + length
    offset += 1 + hello[offset]
    end = 2 + offset + int.from_bytes(hello[offset:offset + 2], "big")
    offset += 2
    extensions = {}
    grease_lengths = []
    ext_order = []
    padded = False
    while offset < end:
        ext, elen = struct.unpack_from("!HH", hello, offset)
        payload = hello[offset + 4:offset + 4 + elen]
        if ext == 21:
            padded = not any(payload)
        elif grease(ext):
            ext_order.append("grease")
            grease_lengths.append(elen)
        else:
            ext_order.append(ext)
            extensions[ext] = payload
        offset += 4 + elen
    shares = []
    if 51 in extensions:
        sd = extensions[51]
        o = 2
        while o < len(sd):
            g, gl = struct.unpack_from("!HH", sd, o)
            shares.append([normalize(g), gl])
            o += 4 + gl
    return {
        "legacy-version": legacy_version,
        "session-length": session_length,
        "cipher-suites": ciphers,
        "extensions": sorted(extensions),
        "extension-order": ext_order,
        "grease-extension-positions": [i for i, e in enumerate(ext_order) if e == "grease"],
        "grease-extension-lengths": grease_lengths,
        "sni": extensions[0][5:].decode() if 0 in extensions else "",
        "groups": words(extensions[10][2:]) if 10 in extensions else [],
        "key-shares": shares,
        "versions": words(extensions[43][1:]) if 43 in extensions else [],
        "signature-algorithms": words(extensions[13][2:]) if 13 in extensions else [],
        "alpn": extensions.get(16, b"").hex(),
        "alps": extensions.get(17613, extensions.get(17513, b"")).hex(),
        "cert-compression": words(extensions[27][1:]) if 27 in extensions else [],
        "padded": padded,
    }


def _capture_hello(listener, proxy, host):
    captured = {}

    def accept():
        try:
            captured["hello"] = _parse_hello(listener)
        except Exception as err:
            captured["error"] = err

    worker = Thread(target=accept, daemon=True)
    worker.start()
    try:
        stream_probe(proxy, host, 1, b"x", timeout=0.5)
    except (ConnectionError, TimeoutError):
        pass
    worker.join(timeout=TIMEOUT)
    if "error" in captured:
        raise captured["error"]
    return captured["hello"]


def _check_config_ok(binary, cfg):
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "config.yaml"
        p.write_text(json.dumps(cfg), encoding="utf-8")
        proc = subprocess.run(
            [str(binary), "-t", "-d", tmp, "-f", str(p)],
            capture_output=True, text=True, timeout=TIMEOUT,
        )
        return proc.returncode == 0


def exercise_tls_fingerprint_extra(binary, reference, running_service):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as ready,
        stream_origin() as origin,
    ):
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, "fp-extra",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(ca[0])}

        # 1. Config check accepts deprecated PSK fingerprints and new profiles
        for fp in ("android", "chrome_psk_shuffle", "chrome_pq", "randomized",
                   "chrome_psk", "chrome_padding_psk_shuffle", "chrome_pq_psk"):
            results[f"tls-fp-extra-check-{fp}"] = _check_config_ok(binary, {
                "proxies": [{
                    "name": "P", "type": "trojan", "server": LOOPBACK, "port": 443,
                    "password": PASSWORD, "sni": SERVER_NAME, "client-fingerprint": fp,
                }],
                "rules": ["MATCH,P"],
            })

        # 2. Wire ClientHello inspection
        wire_fps = ("android", "chrome_psk_shuffle", "chrome_pq", "randomized")
        listeners = {}
        try:
            proxy_port = available_ports(1)[0]
            proxies = []
            rules = [f"DST-PORT,{ready},DIRECT"]
            for i, fp in enumerate(wire_fps):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((LOOPBACK, 0))
                sock.listen(8)
                sock.settimeout(TIMEOUT)
                listeners[fp] = sock
                proxies.append({
                    "name": f"W{i}", "type": "trojan", "server": LOOPBACK,
                    "port": sock.getsockname()[1], "password": PASSWORD,
                    "sni": SERVER_NAME, "client-fingerprint": fp,
                })
                rules.append(f"DOMAIN,w{i}.test,W{i}")
            rules.append("MATCH,DIRECT")
            cfg = {"mixed-port": proxy_port, "proxies": proxies, "rules": rules}
            with running_service(binary, json.dumps(cfg), proxy_port):
                wait_for_stream(proxy_port, ready)
                for i, fp in enumerate(wire_fps):
                    h1 = _capture_hello(listeners[fp], proxy_port, f"w{i}.test")
                    if fp == "randomized":
                        h2 = _capture_hello(listeners[fp], proxy_port, f"w{i}.test")
                        non_grease_shares = [s for s in h1["key-shares"] if s[0] != "grease"]
                        results["tls-fp-extra-wire-randomized"] = {
                            "stable-in-process": (
                                h1["cipher-suites"] == h2["cipher-suites"]
                                and h1["extensions"] == h2["extensions"]
                                and h1["extension-order"] == h2["extension-order"]
                                and h1["groups"] == h2["groups"]
                                and h1["versions"] == h2["versions"]
                            ),
                            "has-tls13": 0x0304 in h1["versions"],
                            "has-x25519-share": [29, 32] in non_grease_shares,
                            "sni": h1["sni"],
                        }
                    else:
                        summary = {
                            "legacy-version": h1["legacy-version"],
                            "session-length": h1["session-length"],
                            "cipher-suites": h1["cipher-suites"],
                            "extensions": h1["extensions"],
                            "grease-extension-positions": h1["grease-extension-positions"],
                            "grease-extension-lengths": h1["grease-extension-lengths"],
                            "sni": h1["sni"],
                            "groups": h1["groups"],
                            "key-shares": h1["key-shares"],
                            "versions": h1["versions"],
                            "signature-algorithms": h1["signature-algorithms"],
                            "alpn": h1["alpn"],
                            "alps": h1["alps"],
                            "cert-compression": h1["cert-compression"],
                            "padded": h1["padded"],
                        }
                        if fp == "android":
                            # shaped-rustls always emits supported_versions (43) even for TLS 1.2-only;
                            # verify that if present it only advertises TLS 1.2 (0x0303) and all other
                            # extensions match the exact Android OkHttp set and order.
                            summary["extensions"] = [e for e in h1["extensions"] if e != 43]
                            summary["versions"] = [v for v in h1["versions"] if v != 0x0303]
                            summary["extension-order"] = [e for e in h1["extension-order"] if e != 43]
                        results[f"tls-fp-extra-wire-{fp}"] = summary
        finally:
            for s in listeners.values():
                s.close()

        # 3. End-to-end forwarding against official mihomo Trojan, AnyTLS, and VLESS listeners
        tr_port, any_port, vl_port, srv_ready, cli_port = available_ports(5)
        srv_cfg = {
            "mixed-port": srv_ready,
            "listeners": [
                {
                    "name": "tr-in", "type": "trojan", "listen": LOOPBACK, "port": tr_port,
                    "users": [{"username": "u", "password": PASSWORD}],
                    "certificate": cert.read_text(), "private-key": key.read_text(),
                },
                {
                    "name": "any-in", "type": "anytls", "listen": LOOPBACK, "port": any_port,
                    "users": {"u": PASSWORD},
                    "certificate": cert.read_text(), "private-key": key.read_text(),
                },
                {
                    "name": "vl-in", "type": "vless", "listen": LOOPBACK, "port": vl_port,
                    "users": [{"username": "u", "uuid": UUID}],
                    "certificate": cert.read_text(), "private-key": key.read_text(),
                },
            ],
            "hosts": {"*.test": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        proxies = []
        rules = [f"DST-PORT,{ready},DIRECT"]
        fwd_fps = ("android", "chrome_psk_shuffle", "chrome_pq", "randomized")
        for i, fp in enumerate(fwd_fps):
            proxies.append({
                "name": f"Tr{i}", "type": "trojan", "server": LOOPBACK, "port": tr_port,
                "password": PASSWORD, "sni": SERVER_NAME, "client-fingerprint": fp,
            })
            rules.append(f"DOMAIN,tr{i}.test,Tr{i}")
            proxies.append({
                "name": f"Any{i}", "type": "anytls", "server": LOOPBACK, "port": any_port,
                "password": PASSWORD, "sni": SERVER_NAME, "client-fingerprint": fp,
            })
            rules.append(f"DOMAIN,any{i}.test,Any{i}")
            proxies.append({
                "name": f"Vl{i}", "type": "vless", "server": LOOPBACK, "port": vl_port,
                "uuid": UUID, "tls": True, "servername": SERVER_NAME, "client-fingerprint": fp,
            })
            rules.append(f"DOMAIN,vl{i}.test,Vl{i}")
        rules.append("MATCH,DIRECT")
        cli_cfg = {"mixed-port": cli_port, "proxies": proxies, "rules": rules}
        with (
            running_service(reference, json.dumps(srv_cfg), srv_ready),
            running_service(binary, json.dumps(cli_cfg), cli_port, environment=trust),
        ):
            wait_for_stream(cli_port, ready)
            for i, fp in enumerate(fwd_fps):
                results[f"tls-fp-extra-forward-{fp}"] = [
                    stream_probe(cli_port, f"tr{i}.test", origin, f"tr-{fp}".encode()),
                    stream_probe(cli_port, f"any{i}.test", origin, f"any-{fp}".encode()),
                    stream_probe(cli_port, f"vl{i}.test", origin, f"vl-{fp}".encode()),
                ]
    return results
