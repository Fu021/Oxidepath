import base64
import json
from pathlib import Path
from queue import Queue
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import quote

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_cases import UUID
from vless_vision_cases import FLOW, SERVER_NAME, forwards, inner_tls_round_trip, tls_origin
from vless_vision_inbound_cases import TlsTap, direct_record

X25519_PRIV_1 = "AAIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2A"
X25519_PUB_1 = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"
X25519_PRIV_2 = "ICIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0A"
X25519_PUB_2 = "WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns"
MLKEM_SEED_1 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QA"
MLKEM_PUB_1 = (
    "ZZcX3rK4Z_wjl9whLPCrNeV0d_eVAlc_bPa0G1iQSrx81Vd8YdiipxF1FLmQUMKrxvoVvwajS5iwxCpARGsUNIAweDN_C5ci"
    "FbyyMwWtpZjO2HOmCmAsT1t1PcUqGVF0njZMLOextZc_riGIVykedsawv0kMlrkhwyG5P2h6bVzASDo6wHE7LgyoEnezoUgE"
    "wwGe3DGM8jezKdWmYKUI_UZm--UsgcuEbZnHb4xVKVRvDCQhwDUXN7ePYgcE8hA0spRJpOuX6OLM3Wi0DXGubcBQx0u6MswK"
    "ZHADTNot91aa-cOPtVRTiYRVXUxV05MHVMGgOgdedvZU1snNDiF-ChdV7YlUtxvDCSGSawqkTRe71ciRhIck3exl7YWEvUVo"
    "bbp0NOXFlokFO6ddKWRl1NicmXV6YxunCFlnX5rPGZmOcgEOWWppOcZXpVk51uu_tvjDFVQl9CufNOQuhRRn95A_ivI9N5cf"
    "ChfALeaNUCEU8uhaMIhbr5CwHpmsZslpCJAlcxAqMLeVOwAfRxoOzswn3_cBIoRWVaworkydO0qx30LG6Ch7ehYMcQdDwyaS"
    "rthSwhLIj_g36yQweQelhcNrdAAjFxF8NdYQpniRN5aZAMoiI7lIU5p0Z_MvHLogh8RMX0y1Kgu_z5mO3JZCKucZGlo0ZBdZx"
    "kHBhBtYYvh8kksl0xclkIA1lMK0KNFDFRSJhEpJOQZg_AK9NfwH_CsX9hxwNxuWmOi-vvN_oCKc5uU5wgEY4aWPB3mpxHyOr"
    "UF_oLqXKggjk5NpLIBO88l5nFsoUogShBNPrAMcJiDHPMZvnbrLs6mcaOa7I6JfwmbHr_EIAyQiDZdhTPkTACqRUcBkHNmm6"
    "mGQUlMYOmmGoVSOqhNmPCLHZswsuLF0moGEgna-3Ph9CZER9WDMUukLCRcE1dUKL0lUmPRpLcAnKCCkXWiUanufOXMNHgizt5"
    "OLMQdH7tLBFsAFZBxRz7tDr8eZwbWviiUa-sKPRSCeU4RAggVcURYl-6PC19SssnpfWEFouHhhDnCEpGJl-8iZM1RfAmaoPNw"
    "lAhMgYhcD7ExyueuO3GZJyGi9iDQs9OA9--AcKjNyIZpygPfG8Zq7wPBEw9Ut9SZWolEq1wd1-itqeQYgxJUVe_hU0aO8JBt"
    "glUwVZMO0Takeu-HNRLJnO3wjureMhPdB2qoXaAZ5WacPaDtmliFJeGlA4bQ517SPbRpJ7NV2amCVFGuyokkOwodGQ9mux5g"
    "ZUTXBolMwH5yQADTC8FQSOqbGVpizbexrA7IOkhizb2opoaKYI_XDQ5JeEMsVOxGDZRgsvNzOYCm7hukzecB2kUvA-OwwLTB"
    "GGvcL1BoK9CuLAkldPKMHhXzB64xYbAI6ipMBt8u9ERNKaMJreeUIF6GV0CaALuMfmAag8FIrxpsHecNg4tkf1ydz92w2REO"
    "qacJGQPupvfJb_ZlvGyBR_YtCfpoVioaIpsNwJ7hpBXWpqMgptRjLBbVfg2O3RFZxuFGfdxRH6yW8oDN0UWRMh7ADqGtmarE"
    "V6O-PhBZVrqjVLFZAtzxjarvrHPzzoYwSgZTqZJ4"
)
INVALID_MLKEM_PUB = base64.urlsafe_b64encode(b"\xff" * 1184).rstrip(b"=").decode()


class _TapServer(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def wire_tap(upstream):
    server = _TapServer((LOOPBACK, 0), TlsTap)
    server.upstream = upstream
    server.requests = Queue()
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    class Handle:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            server.shutdown()
            server.server_close()

        @property
        def port(self):
            return server.server_address[1]

        @property
        def requests(self):
            return server.requests

    return Handle()


def _has_tls_record_header(data, start_min=0):
    i = start_min
    limit = len(data) - 5
    while i <= limit:
        if data[i] == 0x17 and data[i + 1] == 0x03 and data[i + 2] == 0x03:
            length = int.from_bytes(data[i + 3:i + 5], "big")
            if 17 <= length <= 17000 and i + 5 + length <= len(data):
                return True
        i += 1
    return False


def _port_listening(port):
    try:
        with socket.create_connection((LOOPBACK, port), 0.5):
            return True
    except OSError:
        return False


def _exercise_direction(
    label,
    client_bin,
    server_bin,
    running_service,
    socks_address,
    ca,
    cert,
    key,
    origin,
    ready,
    echo,
    other_udp,
):
    results = {}
    trust = {"SSL_CERT_FILE": str(ca[0])}
    # 1. Core modes: X25519 (native/xorpub/random), ML-KEM-768 (native/xorpub/random),
    # multi-key chain (X25519+MLKEM & MLKEM+X25519), custom padding, and default padding.
    mode_specs = [
        ("x25519-native-1rtt", f"mlkem768x25519plus.native.600s.100-40-40.0-0-0.{X25519_PRIV_1}", f"mlkem768x25519plus.native.1rtt.100-40-40.0-0-0.{X25519_PUB_1}"),
        ("x25519-xorpub-0rtt", f"mlkem768x25519plus.xorpub.600s.100-40-40.0-0-0.{X25519_PRIV_1}", f"mlkem768x25519plus.xorpub.0rtt.100-40-40.0-0-0.{X25519_PUB_1}"),
        ("x25519-random-0rtt", f"mlkem768x25519plus.random.600s.100-40-40.0-0-0.{X25519_PRIV_1}", f"mlkem768x25519plus.random.0rtt.100-40-40.0-0-0.{X25519_PUB_1}"),
        ("mlkem-native-1rtt", f"mlkem768x25519plus.native.600s.100-40-40.0-0-0.{MLKEM_SEED_1}", f"mlkem768x25519plus.native.1rtt.100-40-40.0-0-0.{MLKEM_PUB_1}"),
        ("mlkem-xorpub-0rtt", f"mlkem768x25519plus.xorpub.600s.100-40-40.0-0-0.{MLKEM_SEED_1}", f"mlkem768x25519plus.xorpub.0rtt.100-40-40.0-0-0.{MLKEM_PUB_1}"),
        ("mlkem-random-0rtt", f"mlkem768x25519plus.random.600s.100-40-40.0-0-0.{MLKEM_SEED_1}", f"mlkem768x25519plus.random.0rtt.100-40-40.0-0-0.{MLKEM_PUB_1}"),
        ("chain-xm-xorpub", f"mlkem768x25519plus.xorpub.600s.100-40-40.0-0-0.{X25519_PRIV_1}.{MLKEM_SEED_1}", f"mlkem768x25519plus.xorpub.0rtt.100-40-40.0-0-0.{X25519_PUB_1}.{MLKEM_PUB_1}"),
        ("chain-mx-random", f"mlkem768x25519plus.random.300-600s.100-50-70.100-5-5.100-40-60.{MLKEM_SEED_1}.{X25519_PRIV_2}", f"mlkem768x25519plus.random.1rtt.100-50-70.100-5-5.100-40-60.{MLKEM_PUB_1}.{X25519_PUB_2}"),
        ("default-padding", f"mlkem768x25519plus.native.600.{X25519_PRIV_1}", f"mlkem768x25519plus.native.0rtt.{X25519_PUB_1}"),
        ("zero-seconds", f"mlkem768x25519plus.native.0s.100-40-40.0-0-0.{X25519_PRIV_1}", f"mlkem768x25519plus.native.0rtt.100-40-40.0-0-0.{X25519_PUB_1}"),
    ]

    ports = available_ports(len(mode_specs) + 1 + 4)
    server_ports = ports[:len(mode_specs)]
    proxy_port = ports[len(mode_specs)]
    bad_listener_port, tls_port, ws_port, grpc_port = ports[len(mode_specs) + 1:]

    listeners = []
    proxies = []
    rules = [f"DST-PORT,{ready},DIRECT"]
    for idx, (name, dec, enc) in enumerate(mode_specs):
        listeners.append({
            "name": f"in-{name}",
            "type": "vless",
            "listen": LOOPBACK,
            "port": server_ports[idx],
            "decryption": dec,
            "users": [{"username": f"u-{name}", "uuid": UUID}],
        })
        proxies.append({
            "name": name,
            "type": "vless",
            "server": LOOPBACK,
            "port": server_ports[idx],
            "uuid": UUID,
            "udp": True,
            "encryption": enc,
        })
        rules.append(f"DOMAIN,{name}.test,{name}")

    # Error / mismatch proxies pointing at the first two listeners
    mismatch_specs = [
        ("wrong-key", server_ports[0], f"mlkem768x25519plus.native.1rtt.100-40-40.0-0-0.{X25519_PUB_2}"),
        ("wrong-xormode", server_ports[0], f"mlkem768x25519plus.xorpub.1rtt.100-40-40.0-0-0.{X25519_PUB_1}"),
        ("wrong-random", server_ports[1], f"mlkem768x25519plus.random.1rtt.100-40-40.0-0-0.{X25519_PUB_1}"),
        ("wrong-chain-order", server_ports[6], f"mlkem768x25519plus.xorpub.1rtt.100-40-40.0-0-0.{MLKEM_PUB_1}.{X25519_PUB_1}"),
        ("plain-to-enc", server_ports[0], ""),
    ]
    for name, port, enc in mismatch_specs:
        proxies.append({
            "name": name,
            "type": "vless",
            "server": LOOPBACK,
            "port": port,
            "uuid": UUID,
            "encryption": enc,
        })
        rules.append(f"DOMAIN,{name}.test,{name}")

    # Invalid decryption listener must not bind
    listeners.append({
        "name": "in-invalid-dec",
        "type": "vless",
        "listen": LOOPBACK,
        "port": bad_listener_port,
        "decryption": "mlkem768x25519plus.bad.600s." + X25519_PRIV_1,
        "users": [{"username": "bad", "uuid": UUID}],
    })

    # Transport combinations: TLS TCP, WS (with early data), gRPC, and XHTTP
    xhttp_port = available_ports(1)[0]
    enc_t = f"mlkem768x25519plus.xorpub.0rtt.100-40-40.0-0-0.{X25519_PUB_1}"
    dec_t = f"mlkem768x25519plus.xorpub.600s.100-40-40.0-0-0.{X25519_PRIV_1}"
    listeners.extend([
        {
            "name": "in-tls",
            "type": "vless",
            "listen": LOOPBACK,
            "port": tls_port,
            "certificate": cert.read_text(),
            "private-key": key.read_text(),
            "decryption": dec_t,
            "users": [{"username": "u-tls", "uuid": UUID}],
        },
        {
            "name": "in-ws",
            "type": "vless",
            "listen": LOOPBACK,
            "port": ws_port,
            "ws-path": "/vless-enc-ws",
            "decryption": dec_t,
            "users": [{"username": "u-ws", "uuid": UUID}],
        },
        {
            "name": "in-grpc",
            "type": "vless",
            "listen": LOOPBACK,
            "port": grpc_port,
            "grpc-service-name": "VlessEncGrpc",
            "decryption": dec_t,
            "users": [{"username": "u-grpc", "uuid": UUID}],
        },
        {
            "name": "in-xhttp",
            "type": "vless",
            "listen": LOOPBACK,
            "port": xhttp_port,
            "xhttp-config": {"path": "/vless-enc-xhttp", "mode": "stream-one"},
            "decryption": dec_t,
            "users": [{"username": "u-xhttp", "uuid": UUID}],
        },
    ])
    proxies.extend([
        {
            "name": "tr-tls",
            "type": "vless",
            "server": LOOPBACK,
            "port": tls_port,
            "uuid": UUID,
            "tls": True,
            "servername": SERVER_NAME,
            "udp": True,
            "encryption": enc_t,
        },
        {
            "name": "tr-ws",
            "type": "vless",
            "server": LOOPBACK,
            "port": ws_port,
            "uuid": UUID,
            "network": "ws",
            "ws-opts": {"path": "/vless-enc-ws", "max-early-data": 2048, "early-data-header-name": "Sec-WebSocket-Protocol"},
            "udp": True,
            "encryption": enc_t,
        },
        {
            "name": "tr-grpc",
            "type": "vless",
            "server": LOOPBACK,
            "port": grpc_port,
            "uuid": UUID,
            "network": "grpc",
            "grpc-opts": {"grpc-service-name": "VlessEncGrpc"},
            "udp": True,
            "encryption": enc_t,
        },
        {
            "name": "tr-xhttp",
            "type": "vless",
            "server": LOOPBACK,
            "port": xhttp_port,
            "uuid": UUID,
            "network": "xhttp",
            "xhttp-opts": {"path": "/vless-enc-xhttp", "mode": "stream-one"},
            "udp": True,
            "encryption": enc_t,
        },
    ])
    for name in ("tr-tls", "tr-ws", "tr-grpc", "tr-xhttp"):
        rules.append(f"DOMAIN,{name}.test,{name}")

    # Default rule goes to x25519-random-0rtt for UDP tests
    rules.append("MATCH,x25519-random-0rtt")

    hosts = {f"{n}.test": LOOPBACK for n, _, _ in mode_specs}
    hosts.update({f"{n}.test": LOOPBACK for n, _, _ in mismatch_specs})
    hosts.update({f"{n}.test": LOOPBACK for n in ("tr-tls", "tr-ws", "tr-grpc", "tr-xhttp")})
    server_cfg = {"listeners": listeners, "hosts": hosts, "rules": ["MATCH,DIRECT"]}
    client_cfg = {"mixed-port": proxy_port, "proxies": proxies, "rules": rules}

    with (
        running_service(server_bin, json.dumps(server_cfg), server_ports[0]),
        running_service(client_bin, json.dumps(client_cfg), proxy_port, environment=trust),
        udp_socket(timeout=TIMEOUT) as sender,
    ):
        wait_for_stream(proxy_port, ready)
        results[f"{label}-invalid-dec-not-listening"] = not _port_listening(bad_listener_port)

        large = b"VLESS-ENC-LARGE-" * 1500  # 24000 bytes, spans multiple 8192-byte AEAD chunks
        for name, _, _ in mode_specs:
            # Two calls to exercise both 1-RTT and 0-RTT (when enabled)
            first_ok = stream_probe(proxy_port, f"{name}.test", origin, f"{label}-{name}-1".encode())
            second_ok = stream_probe(proxy_port, f"{name}.test", origin, large if name == "chain-xm-xorpub" else f"{label}-{name}-2".encode())
            results[f"{label}-{name}"] = [first_ok, second_ok]

        for name, _, _ in mismatch_specs:
            results[f"{label}-reject-{name}"] = forwards(proxy_port, f"{name}.test", origin)

        for name in ("tr-tls", "tr-ws", "tr-grpc", "tr-xhttp"):
            ok1 = stream_probe(proxy_port, f"{name}.test", origin, f"{label}-{name}-1".encode())
            ok2 = stream_probe(proxy_port, f"{name}.test", origin, f"{label}-{name}-2".encode())
            results[f"{label}-{name}"] = [ok1, ok2]

        # UDP multi-target over x25519-random-0rtt
        first_addr = socks_address(*echo.getsockname())
        second_addr = socks_address(*other_udp.getsockname())
        peer = round_trip(sender, proxy_port, echo, first_addr, first_addr, b"vless-enc-udp-1")
        same_peer = round_trip(sender, proxy_port, other_udp, second_addr, second_addr, b"vless-enc-udp-2") == peer
        third_ok = round_trip(sender, proxy_port, echo, first_addr, first_addr, b"vless-enc-udp-3") == peer
        results[f"{label}-udp"] = [same_peer, third_ok]

    # 2. Wire inspection + 0-RTT ticket expiration & recovery + 0s server behavior
    srv_native_port, srv_random_port, proxy2_port = available_ports(3)
    with wire_tap(srv_native_port) as tap_native, wire_tap(srv_random_port) as tap_random:
        srv_cfg_1 = {
            "listeners": [
                {
                    "name": "wire-native",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": srv_native_port,
                    "decryption": f"mlkem768x25519plus.native.600s.100-40-40.0-0-0.{X25519_PRIV_1}",
                    "users": [{"username": "wn", "uuid": UUID}],
                },
                {
                    "name": "wire-random",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": srv_random_port,
                    "decryption": f"mlkem768x25519plus.random.600s.100-40-40.0-0-0.{X25519_PRIV_1}",
                    "users": [{"username": "wr", "uuid": UUID}],
                },
            ],
            "hosts": {"wn.test": LOOPBACK, "wr.test": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        cli_cfg_2 = {
            "mixed-port": proxy2_port,
            "proxies": [
                {
                    "name": "wn",
                    "type": "vless",
                    "server": LOOPBACK,
                    "port": tap_native.port,
                    "uuid": UUID,
                    "encryption": f"mlkem768x25519plus.native.0rtt.100-40-40.0-0-0.{X25519_PUB_1}",
                },
                {
                    "name": "wr",
                    "type": "vless",
                    "server": LOOPBACK,
                    "port": tap_random.port,
                    "uuid": UUID,
                    "encryption": f"mlkem768x25519plus.random.0rtt.100-40-40.0-0-0.{X25519_PUB_1}",
                },
            ],
            "rules": [
                f"DST-PORT,{ready},DIRECT",
                "DOMAIN,wn.test,wn",
                "DOMAIN,wr.test,wr",
                "MATCH,DIRECT",
            ],
        }
        with running_service(client_bin, json.dumps(cli_cfg_2), proxy2_port):
            wait_for_stream(proxy2_port, ready)
            with running_service(server_bin, json.dumps(srv_cfg_1), srv_native_port):
                # 1st connection: 1-RTT (long clientHello >= 16+32+18+1216+16+40 = 1338)
                ok_n1 = stream_probe(proxy2_port, "wn.test", origin, b"wire-native-1")
                sent_n1, recv_n1 = tap_native.requests.get(timeout=TIMEOUT)
                # 2nd connection: 0-RTT (much shorter clientHello: 16+32+18+32=98 + encrypted VLESS frame)
                ok_n2 = stream_probe(proxy2_port, "wn.test", origin, b"wire-native-2")
                sent_n2, recv_n2 = tap_native.requests.get(timeout=TIMEOUT)

                ok_r1 = stream_probe(proxy2_port, "wr.test", origin, b"wire-random-1")
                sent_r1, recv_r1 = tap_random.requests.get(timeout=TIMEOUT)
                ok_r2 = stream_probe(proxy2_port, "wr.test", origin, b"wire-random-2")
                sent_r2, recv_r2 = tap_random.requests.get(timeout=TIMEOUT)

                results[f"{label}-wire-native"] = [
                    ok_n1,
                    ok_n2,
                    len(sent_n1) >= 1300,
                    len(sent_n2) < 400,
                    _has_tls_record_header(sent_n2, 98),
                ]
                results[f"{label}-wire-random"] = [
                    ok_r1,
                    ok_r2,
                    len(sent_r1) >= 1300,
                    len(sent_r2) < 400,
                    # In random mode, record headers after PreWrite (98B) are XORed, so no literal 17 03 03 record at offset 98
                    sent_r2[98:101] != b"\x17\x03\x03",
                ]

            # Restart server so old 0-RTT tickets are unknown (expired)
            restarted, = available_ports(1)
            with running_service(server_bin, json.dumps(srv_cfg_1 | {"mixed-port": restarted}), srv_native_port):
                # 固定版先打开端口再接受连接，此时到达的连接会被直接关闭。
                wait_for_stream(restarted, ready)
                # 3rd connection uses stale ticket -> fails, server sends noise, client invalidates cached ticket
                stale_ok = forwards(proxy2_port, "wn.test", origin)
                stale_sent, stale_recv = tap_native.requests.get(timeout=TIMEOUT)
                # 4th connection falls back to 1-RTT -> succeeds
                recover_ok = stream_probe(proxy2_port, "wn.test", origin, b"wire-native-recover")
                rec_sent, _ = tap_native.requests.get(timeout=TIMEOUT)
                # 5th connection uses fresh ticket -> 0-RTT again
                re0rtt_ok = stream_probe(proxy2_port, "wn.test", origin, b"wire-native-0rtt-again")
                re0_sent, _ = tap_native.requests.get(timeout=TIMEOUT)
                results[f"{label}-0rtt-expire-recover"] = [
                    stale_ok,
                    len(stale_recv) >= 1279,
                    recover_ok,
                    len(rec_sent) >= 1300,
                    re0rtt_ok,
                    len(re0_sent) < 400,
                ]

    # 3. Vision + VLESS encryption without outer TLS (native + random)
    vis_native_port, vis_random_port, vis_proxy_port = available_ports(3)
    with (
        tls_origin(cert, key) as inner_tls,
        wire_tap(vis_native_port) as tap_vis_native,
    ):
        vis_srv = {
            "listeners": [
                {
                    "name": "vis-native",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": vis_native_port,
                    "decryption": f"mlkem768x25519plus.native.600s.100-40-40.0-0-0.{X25519_PRIV_1}",
                    "users": [{"username": "vn", "uuid": UUID, "flow": FLOW}],
                },
                {
                    "name": "vis-random",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": vis_random_port,
                    "decryption": f"mlkem768x25519plus.random.600s.100-40-40.0-0-0.{X25519_PRIV_1}",
                    "users": [{"username": "vr", "uuid": UUID, "flow": FLOW}],
                },
            ],
            "hosts": {"vn.test": LOOPBACK, "vr.test": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        vis_cli = {
            "mixed-port": vis_proxy_port,
            "proxies": [
                {
                    "name": "vn",
                    "type": "vless",
                    "server": LOOPBACK,
                    "port": tap_vis_native.port,
                    "uuid": UUID,
                    "flow": FLOW,
                    "encryption": f"mlkem768x25519plus.native.0rtt.100-40-40.0-0-0.{X25519_PUB_1}",
                },
                {
                    "name": "vr",
                    "type": "vless",
                    "server": LOOPBACK,
                    "port": vis_random_port,
                    "uuid": UUID,
                    "flow": FLOW,
                    "encryption": f"mlkem768x25519plus.random.0rtt.100-40-40.0-0-0.{X25519_PUB_1}",
                },
            ],
            "rules": [
                f"DST-PORT,{ready},DIRECT",
                "DOMAIN,vn.test,vn",
                "DOMAIN,vr.test,vr",
                "MATCH,vn",
            ],
        }
        with (
            running_service(server_bin, json.dumps(vis_srv), vis_native_port),
            running_service(client_bin, json.dumps(vis_cli), vis_proxy_port),
        ):
            wait_for_stream(vis_proxy_port, ready)
            plain_n = stream_probe(vis_proxy_port, "vn.test", origin, b"vision-enc-plain-native")
            tap_vis_native.requests.get(timeout=TIMEOUT)
            plain_r = stream_probe(vis_proxy_port, "vr.test", origin, b"vision-enc-plain-random")

            # Inner TLS 1.3 through Vision + VLESS encryption (native): verify splice direct copy
            with wire_tap(inner_tls) as inner_tap:
                tls13_n = inner_tls_round_trip(vis_proxy_port, inner_tap.port, ca[0], ssl.TLSVersion.TLSv1_3)
                outer_sent, outer_recv = tap_vis_native.requests.get(timeout=TIMEOUT)
                inner_sent, inner_recv = inner_tap.requests.get(timeout=TIMEOUT)
            spliced = direct_record(inner_sent, outer_sent) and direct_record(inner_recv, outer_recv)

            # Inner TLS 1.3 through Vision + VLESS encryption (random)
            tls13_r = inner_tls_round_trip(vis_proxy_port, inner_tls, ca[0], ssl.TLSVersion.TLSv1_3)
            results[f"{label}-vision-no-tls"] = [plain_n, plain_r, tls13_n, spliced, tls13_r]

    return results


def exercise_vless_encryption(binary, reference, running_service, check_config, socks_address):
    results = {}
    # 0. Config validation checks
    base_out = {
        "name": "p",
        "type": "vless",
        "server": LOOPBACK,
        "port": 443,
        "uuid": UUID,
    }
    base_in = {
        "name": "l",
        "type": "vless",
        "listen": LOOPBACK,
        "port": 12345,
        "users": [{"username": "u", "uuid": UUID}],
    }
    out_checks = {
        "empty": "",
        "none": "none",
        "x25519": f"mlkem768x25519plus.native.0rtt.{X25519_PUB_1}",
        "mlkem": f"mlkem768x25519plus.xorpub.1rtt.{MLKEM_PUB_1}",
        "chain-pad": f"mlkem768x25519plus.random.0rtt.100-50-50.0-0-0.{X25519_PUB_1}.{MLKEM_PUB_1}",
        "bad-proto": f"other.native.0rtt.{X25519_PUB_1}",
        "bad-xor": f"mlkem768x25519plus.bad.0rtt.{X25519_PUB_1}",
        "bad-rtt": f"mlkem768x25519plus.native.600s.{X25519_PUB_1}",
        "no-key": "mlkem768x25519plus.native.0rtt.100-50-50",
        "short-pad": f"mlkem768x25519plus.native.0rtt.100-34-50.{X25519_PUB_1}",
        "low-prob-pad": f"mlkem768x25519plus.native.0rtt.99-50-50.{X25519_PUB_1}",
        "over-pad": f"mlkem768x25519plus.native.0rtt.100-65554-65554.{X25519_PUB_1}",
        "bad-keylen": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "bad-mlkem": f"mlkem768x25519plus.native.0rtt.{INVALID_MLKEM_PUB}",
    }
    for name, enc in out_checks.items():
        results[f"vless-enc-cfg-out-{name}"] = check_config(
            binary, json.dumps({"proxies": [base_out | {"encryption": enc}]})
        )
    results["vless-enc-cfg-out-vision-no-tls"] = check_config(
        binary,
        json.dumps({"proxies": [base_out | {"flow": FLOW, "encryption": f"mlkem768x25519plus.native.0rtt.{X25519_PUB_1}"}]}),
    )
    in_checks = {
        "valid-600s": f"mlkem768x25519plus.native.600s.{X25519_PRIV_1}",
        "valid-range": f"mlkem768x25519plus.xorpub.300-600s.{MLKEM_SEED_1}",
        "valid-0s": f"mlkem768x25519plus.random.0s.{X25519_PRIV_1}",
        "invalid": "mlkem768x25519plus.bad.600s." + X25519_PRIV_1,
    }
    for name, dec in in_checks.items():
        results[f"vless-enc-cfg-in-{name}"] = check_config(
            binary, json.dumps({"listeners": [base_in | {"decryption": dec}]})
        )

    with (
        TemporaryDirectory() as temporary,
        stream_origin() as ready,
        stream_origin() as origin,
        udp_socket(timeout=TIMEOUT) as echo,
        udp_socket(timeout=TIMEOUT) as other_udp,
    ):
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, "vless-encryption",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        # Outbound: candidate client -> reference server
        results.update(_exercise_direction(
            "vless-enc-out", binary, reference, running_service, socks_address,
            ca, cert, key, origin, ready, echo, other_udp,
        ))
        # Inbound: reference client -> candidate server
        results.update(_exercise_direction(
            "vless-enc-in", reference, binary, running_service, socks_address,
            ca, cert, key, origin, ready, echo, other_udp,
        ))

        # Subscription link with encryption= parameter (candidate client -> reference server)
        sub_srv_port, sub_proxy_port = available_ports(2)
        enc_val = f"mlkem768x25519plus.xorpub.0rtt.100-40-40.0-0-0.{X25519_PUB_1}"
        dec_val = f"mlkem768x25519plus.xorpub.600s.100-40-40.0-0-0.{X25519_PRIV_1}"
        link = f"vless://{UUID}@{LOOPBACK}:{sub_srv_port}?encryption={quote(enc_val, safe='')}&security=none#VlessEncSub"
        sub_srv_cfg = {
            "listeners": [{
                "name": "sub-in",
                "type": "vless",
                "listen": LOOPBACK,
                "port": sub_srv_port,
                "decryption": dec_val,
                "users": [{"username": "sub", "uuid": UUID}],
            }],
            "rules": ["MATCH,DIRECT"],
        }
        sub_cli_cfg = {
            "mixed-port": sub_proxy_port,
            "proxy-providers": {
                "enc": {"type": "file", "path": "vless_enc_sub.txt"},
            },
            "proxy-groups": [
                {"name": "G", "type": "select", "use": ["enc"]},
            ],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,G"],
        }
        with (
            running_service(reference, json.dumps(sub_srv_cfg), sub_srv_port),
            running_service(binary, json.dumps(sub_cli_cfg), sub_proxy_port, files={"vless_enc_sub.txt": link + "\n"}),
        ):
            wait_for_stream(sub_proxy_port, ready)
            results["vless-enc-sub-link"] = stream_probe(sub_proxy_port, LOOPBACK, origin, b"vless-enc-sub-link")

    return results
