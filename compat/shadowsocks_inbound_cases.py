import base64
import json
import socket

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import PASSWORD, STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from trojan_transport_cases import rejected
from udp_cases import START_TIMEOUT, round_trip, udp_socket


KEY_128 = base64.b64encode(b"0123456789abcdef").decode()
KEY_256 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
USER_A_KEY = base64.b64encode(b"aaaaaaaaaaaaaaaa").decode()
USER_B_KEY = base64.b64encode(b"bbbbbbbbbbbbbbbb").decode()


def exercise_shadowsocks_inbound(binary, reference, running_service, check_config, socks_address):
    results = {}

    # 1. Config checks
    for label, listener in (
        ("missing-password", {"name": "s", "type": "shadowsocks", "listen": LOOPBACK, "port": 8388, "cipher": "aes-128-gcm"}),
        ("valid-aead", {"name": "s", "type": "shadowsocks", "listen": LOOPBACK, "port": 8388, "cipher": "aes-128-gcm", "password": PASSWORD}),
        ("valid-2022", {"name": "s", "type": "shadowsocks", "listen": LOOPBACK, "port": 8388, "cipher": "2022-blake3-aes-128-gcm", "password": KEY_128, "udp": True}),
        ("valid-users", {"name": "s", "type": "shadowsocks", "listen": LOOPBACK, "port": 8388, "cipher": "2022-blake3-aes-128-gcm", "password": KEY_128, "users": {"alice": USER_A_KEY}}),
    ):
        results[f"ss-inbound-config-{label}"] = check_config(
            binary, json.dumps({"listeners": [listener]}),
        )

    with (
        stream_origin() as origin,
        stream_origin("::1") as origin6,
        stream_origin() as ready,
        udp_socket(timeout=START_TIMEOUT) as receiver_a,
        udp_socket(timeout=START_TIMEOUT) as receiver_b,
        udp_socket("::1", timeout=START_TIMEOUT) as receiver6,
    ):
        udp_a = socks_address(*receiver_a.getsockname())
        udp_b = socks_address(*receiver_b.getsockname())
        udp_6 = socks_address(*receiver6.getsockname()[:2])

        ports = available_ports(9, udp=True)
        (
            p_aes128, p_chacha, p_2022_128, p_2022_chacha,
            p_multi, p_obfs_http, p_obfs_tls,
            controller, proxy,
        ) = ports

        server_cfg = {
            "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET,
            "listeners": [
                {
                    "name": "ss-aes128", "type": "shadowsocks", "listen": LOOPBACK, "port": p_aes128,
                    "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True,
                },
                {
                    "name": "ss-chacha", "type": "shadowsocks", "listen": LOOPBACK, "port": p_chacha,
                    "cipher": "chacha20-ietf-poly1305", "password": PASSWORD, "udp": True,
                },
                {
                    # 不写 `udp` 时固定版默认监听 UDP，下方的 2022 UDP 用例经过这个监听器。
                    "name": "ss-2022-128", "type": "shadowsocks", "listen": LOOPBACK, "port": p_2022_128,
                    "cipher": "2022-blake3-aes-128-gcm", "password": KEY_128,
                },
                {
                    "name": "ss-2022-chacha", "type": "shadowsocks", "listen": LOOPBACK, "port": p_2022_chacha,
                    "cipher": "2022-blake3-chacha20-poly1305", "password": KEY_256, "udp": True,
                },
                {
                    "name": "ss-multi", "type": "shadowsocks", "listen": LOOPBACK, "port": p_multi,
                    "cipher": "2022-blake3-aes-128-gcm", "password": KEY_128, "udp": True,
                    "users": {"alice": USER_A_KEY, "bob": USER_B_KEY},
                },
                {
                    "name": "ss-obfs-http", "type": "shadowsocks", "listen": LOOPBACK, "port": p_obfs_http,
                    "cipher": "aes-128-gcm", "password": PASSWORD,
                    "simple-obfs": {"enable": True, "mode": "http"},
                },
                {
                    "name": "ss-obfs-tls", "type": "shadowsocks", "listen": LOOPBACK, "port": p_obfs_tls,
                    "cipher": "2022-blake3-aes-128-gcm", "password": KEY_128,
                    "simple-obfs": {"enable": True, "mode": "tls"},
                },
            ],
            "hosts": {
                "+.invalid": LOOPBACK,
                "ipv6.invalid": "::1",
            },
            "rules": [
                "DOMAIN,blocked.invalid,REJECT",
                "IN-USER,bob,REJECT",
                "AND,((IN-TYPE,SHADOWSOCKS),(IN-NAME,ss-aes128)),DIRECT",
                "MATCH,DIRECT",
            ],
        }

        nodes = [
            ("aes128", {
                "type": "ss", "server": LOOPBACK, "port": p_aes128,
                "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True,
            }),
            ("aes128-uot1", {
                "type": "ss", "server": LOOPBACK, "port": p_aes128,
                "cipher": "aes-128-gcm", "password": PASSWORD,
                "udp": True, "udp-over-tcp": True, "udp-over-tcp-version": 1,
            }),
            ("aes128-uot2", {
                "type": "ss", "server": LOOPBACK, "port": p_aes128,
                "cipher": "aes-128-gcm", "password": PASSWORD,
                "udp": True, "udp-over-tcp": True, "udp-over-tcp-version": 2,
            }),
            ("aes128-bad", {
                "type": "ss", "server": LOOPBACK, "port": p_aes128,
                "cipher": "aes-128-gcm", "password": "wrong-password",
            }),
            ("chacha", {
                "type": "ss", "server": LOOPBACK, "port": p_chacha,
                "cipher": "chacha20-ietf-poly1305", "password": PASSWORD, "udp": True,
            }),
            ("2022-128", {
                "type": "ss", "server": LOOPBACK, "port": p_2022_128,
                "cipher": "2022-blake3-aes-128-gcm", "password": KEY_128, "udp": True,
            }),
            ("2022-128-uot2", {
                "type": "ss", "server": LOOPBACK, "port": p_2022_128,
                "cipher": "2022-blake3-aes-128-gcm", "password": KEY_128,
                "udp": True, "udp-over-tcp": True, "udp-over-tcp-version": 2,
            }),
            ("2022-128-bad", {
                "type": "ss", "server": LOOPBACK, "port": p_2022_128,
                "cipher": "2022-blake3-aes-128-gcm", "password": USER_B_KEY,
            }),
            ("2022-chacha", {
                "type": "ss", "server": LOOPBACK, "port": p_2022_chacha,
                "cipher": "2022-blake3-chacha20-poly1305", "password": KEY_256, "udp": True,
            }),
            ("multi-alice", {
                "type": "ss", "server": LOOPBACK, "port": p_multi,
                "cipher": "2022-blake3-aes-128-gcm", "password": f"{KEY_128}:{USER_A_KEY}", "udp": True,
            }),
            ("multi-bob", {
                "type": "ss", "server": LOOPBACK, "port": p_multi,
                "cipher": "2022-blake3-aes-128-gcm", "password": f"{KEY_128}:{USER_B_KEY}", "udp": True,
            }),
            ("obfs-http", {
                "type": "ss", "server": LOOPBACK, "port": p_obfs_http,
                "cipher": "aes-128-gcm", "password": PASSWORD,
                "udp": True, "udp-over-tcp": True,
                "plugin": "obfs", "plugin-opts": {"mode": "http", "host": "obfs-in.test"},
            }),
            ("obfs-tls", {
                "type": "ss", "server": LOOPBACK, "port": p_obfs_tls,
                "cipher": "2022-blake3-aes-128-gcm", "password": KEY_128,
                "udp": True, "udp-over-tcp": True,
                "plugin": "obfs", "plugin-opts": {"mode": "tls", "host": "obfs-in.test"},
            }),
        ]

        # Dedicated ports for UDP routing per outbound via proxy-groups/rules
        client_cfg = {
            "mixed-port": proxy,
            "proxies": [node | {"name": label} for label, node in nodes],
            "rules": [
                *(f"DOMAIN,{label}.invalid,{label}" for label, _ in nodes),
                "DOMAIN,ipv6.invalid,aes128",
                "DOMAIN,blocked.invalid,aes128",
                "DOMAIN,meta.invalid,multi-alice",
                f"DST-PORT,{ready},DIRECT",
                f"DST-PORT,{receiver_a.getsockname()[1]},aes128",
                f"DST-PORT,{receiver_b.getsockname()[1]},2022-128",
                f"DST-PORT,{receiver6.getsockname()[1]},aes128-uot2",
                "MATCH,aes128",
            ],
        }

        with (
            running_service(binary, json.dumps(server_cfg), p_aes128),
            running_service(reference, json.dumps(client_cfg), proxy),
            udp_socket(timeout=START_TIMEOUT) as sender_a,
            udp_socket(timeout=START_TIMEOUT) as sender_b,
            udp_socket(timeout=START_TIMEOUT) as sender_6,
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)

            # TCP forwarding across legacy AEAD, AEAD-2022, multi-user, and simple-obfs
            for label in (
                "aes128", "chacha", "2022-128", "2022-chacha",
                "multi-alice", "obfs-http", "obfs-tls",
            ):
                results[f"ss-inbound-{label}-tcp"] = stream_probe(
                    proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                )

            results["ss-inbound-ipv6-tcp"] = stream_probe(
                proxy, "ipv6.invalid", origin6, STREAM_PAYLOAD,
            )
            results["ss-inbound-half-close"] = stream_probe(
                proxy, "aes128.invalid", origin, b"half-close-check", half_close=True,
            )

            # Rejection: bad credentials, rule rejection, and IN-USER rejection
            for label in ("aes128-bad", "2022-128-bad", "multi-bob"):
                results[f"ss-inbound-{label}-rejected"] = rejected(
                    proxy, f"{label}.invalid", origin,
                )
            results["ss-inbound-rule-rejected"] = rejected(proxy, "blocked.invalid", origin)

            # Native UDP (legacy AEAD + AEAD-2022) & UoT v2 (IPv6)
            peer_a = round_trip(sender_a, proxy, receiver_a, udp_a, udp_a, b"legacy-udp")
            results["ss-inbound-aes128-udp"] = (
                round_trip(sender_a, proxy, receiver_a, udp_a, udp_a, b"") == peer_a
            )
            peer_b = round_trip(sender_b, proxy, receiver_b, udp_b, udp_b, b"2022-udp")
            results["ss-inbound-2022-udp"] = (
                round_trip(sender_b, proxy, receiver_b, udp_b, udp_b, b"second-2022") == peer_b
            )
            peer_6 = round_trip(sender_6, proxy, receiver6, udp_6, udp_6, b"uot2-ipv6")
            results["ss-inbound-uot2-ipv6"] = (
                round_trip(sender_6, proxy, receiver6, udp_6, udp_6, b"") == peer_6
            )

            # Also test UoT v1 and AEAD-2022 UoT v2 and obfs UoT via a small second client
            proxy2, = available_ports(1, udp=True)
            client2_cfg = {
                "mixed-port": proxy2,
                "proxies": [node | {"name": label} for label, node in nodes],
                "rules": [
                    f"DST-PORT,{ready},DIRECT",
                    f"DST-PORT,{receiver_a.getsockname()[1]},aes128-uot1",
                    f"DST-PORT,{receiver_b.getsockname()[1]},2022-128-uot2",
                    "MATCH,obfs-http",
                ],
            }
            with (
                running_service(reference, json.dumps(client2_cfg), proxy2),
                udp_socket(timeout=START_TIMEOUT) as s_uot1,
                udp_socket(timeout=START_TIMEOUT) as s_2022_uot2,
            ):
                wait_for_stream(proxy2, ready)
                p_u1 = round_trip(s_uot1, proxy2, receiver_a, udp_a, udp_a, b"uot1")
                results["ss-inbound-uot1"] = (
                    round_trip(s_uot1, proxy2, receiver_a, udp_a, udp_a, b"uot1-2") == p_u1
                )
                p_u2 = round_trip(s_2022_uot2, proxy2, receiver_b, udp_b, udp_b, b"2022-uot2")
                results["ss-inbound-2022-uot2"] = (
                    round_trip(s_2022_uot2, proxy2, receiver_b, udp_b, udp_b, b"") == p_u2
                )

            # Verify connection metadata (type, inboundName, inboundUser) while a connection is open
            with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as hold, hold.makefile("rb") as hstream:
                target = f"meta.invalid:{origin}"
                hold.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                assert hstream.readline().split()[1:2] == [b"200"]
                while hstream.readline() not in (b"", b"\r\n"):
                    pass
                hold.sendall(b"ping")
                assert hstream.read(4) == b"ping"
                conns = request(controller, "/connections")["body"]["connections"]
                meta = next(
                    (
                        {
                            "type": c["metadata"]["type"],
                            "inboundName": c["metadata"]["inboundName"],
                            "inboundUser": c["metadata"]["inboundUser"],
                        }
                        for c in conns
                        if c["metadata"].get("host") == "meta.invalid"
                    ),
                    None,
                )
                results["ss-inbound-metadata"] = meta

    return results
