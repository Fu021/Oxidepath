import json
import socket
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import round_trip, udp_socket


def _port_listening(port):
    try:
        with socket.create_connection((LOOPBACK, port), 0.5):
            return True
    except OSError:
        return False


def _forwards(proxy_port, host, port):
    try:
        return stream_probe(proxy_port, host, port, b"ss-legacy-multi-check")
    except Exception:
        return False


def exercise_ss_legacy_multi_user(binary, reference, running_service, check_config, socks_address):
    results = {}
    base = {
        "name": "ss-multi",
        "type": "shadowsocks",
        "listen": LOOPBACK,
        "port": 12345,
        "cipher": "aes-128-gcm",
    }
    cfg_cases = {
        "users-nopw": base | {"users": {"alice": "alice-pw", "bob": "bob-pw"}},
        "users-emptypw": base | {"cipher": "chacha20-ietf-poly1305", "password": "", "users": {"alice": "alice-pw"}},
        "users-withpw": base | {"password": "top-secret", "users": {"alice": "alice-pw"}},
        "no-pw-no-users": base,
    }
    for name, listener in cfg_cases.items():
        results[f"ss-legacy-multi-cfg-{name}"] = check_config(
            binary, json.dumps({"listeners": [listener]})
        )

    with (
        stream_origin() as ready,
        stream_origin() as origin_a,
        stream_origin() as origin_b,
        udp_socket(timeout=TIMEOUT) as udp_echo_a,
        udp_socket(timeout=TIMEOUT) as udp_echo_b,
    ):
        ciphers = [
            ("aes128", "aes-128-gcm"),
            ("aes192", "aes-192-gcm"),
            ("aes256", "aes-256-gcm"),
            ("chacha20", "chacha20-ietf-poly1305"),
        ]
        ports = available_ports(len(ciphers) + 4)
        cipher_ports = ports[:len(ciphers)]
        obfs_port, bad_port, ctrl_port, proxy_port = ports[len(ciphers):]

        listeners = []
        for idx, (label, cipher) in enumerate(ciphers):
            listeners.append({
                "name": f"ss-{label}",
                "type": "shadowsocks",
                "listen": LOOPBACK,
                "port": cipher_ports[idx],
                "cipher": cipher,
                "udp": True,
                "users": {
                    "alice": f"alice-{label}-secret",
                    "bob": f"bob-{label}-secret",
                },
            })
        listeners.append({
            "name": "ss-obfs",
            "type": "shadowsocks",
            "listen": LOOPBACK,
            "port": obfs_port,
            "cipher": "aes-128-gcm",
            "simple-obfs": {"enable": True, "mode": "http"},
            "users": {
                "alice": "alice-obfs-secret",
                "bob": "bob-obfs-secret",
            },
        })
        listeners.append({
            "name": "ss-invalid-withpw",
            "type": "shadowsocks",
            "listen": LOOPBACK,
            "port": bad_port,
            "cipher": "aes-128-gcm",
            "password": "must-be-empty",
            "users": {"alice": "alice-secret"},
        })

        # Server routes: alice -> origin_a allowed, origin_b rejected; bob -> origin_b allowed, origin_a rejected.
        # For UDP: alice -> udp_echo_a allowed, udp_echo_b rejected; bob -> udp_echo_b allowed, udp_echo_a rejected.
        server_cfg = {
            "external-controller": f"{LOOPBACK}:{ctrl_port}",
            "secret": SECRET,
            "listeners": listeners,
            "rules": [
                f"AND,((IN-USER,alice),(DST-PORT,{origin_a})),DIRECT",
                f"AND,((IN-USER,alice),(DST-PORT,{origin_b})),REJECT",
                f"AND,((IN-USER,bob),(DST-PORT,{origin_b})),DIRECT",
                f"AND,((IN-USER,bob),(DST-PORT,{origin_a})),REJECT",
                f"AND,((IN-USER,alice),(DST-PORT,{udp_echo_a.getsockname()[1]})),DIRECT",
                f"AND,((IN-USER,alice),(DST-PORT,{udp_echo_b.getsockname()[1]})),REJECT",
                f"AND,((IN-USER,bob),(DST-PORT,{udp_echo_b.getsockname()[1]})),DIRECT",
                f"AND,((IN-USER,bob),(DST-PORT,{udp_echo_a.getsockname()[1]})),REJECT",
                "MATCH,REJECT",
            ],
        }

        proxies = []
        rules = [f"DST-PORT,{ready},DIRECT"]
        for idx, (label, cipher) in enumerate(ciphers):
            for user in ("alice", "bob"):
                pname = f"{label}-{user}"
                proxies.append({
                    "name": pname,
                    "type": "ss",
                    "server": LOOPBACK,
                    "port": cipher_ports[idx],
                    "cipher": cipher,
                    "password": f"{user}-{label}-secret",
                    "udp": True,
                })
                rules.append(f"DOMAIN,{pname}.test,{pname}")
            # UoT for aes128 and chacha20
            if label in ("aes128", "chacha20"):
                for user in ("alice", "bob"):
                    pname = f"{label}-{user}-uot"
                    proxies.append({
                        "name": pname,
                        "type": "ss",
                        "server": LOOPBACK,
                        "port": cipher_ports[idx],
                        "cipher": cipher,
                        "password": f"{user}-{label}-secret",
                        "udp": True,
                        "udp-over-tcp": True,
                    })
                    rules.append(f"DOMAIN,{pname}.test,{pname}")
        # Wrong password client
        proxies.append({
            "name": "wrong-pw",
            "type": "ss",
            "server": LOOPBACK,
            "port": cipher_ports[0],
            "cipher": "aes-128-gcm",
            "password": "not-a-valid-user-password",
            "udp": True,
        })
        rules.append("DOMAIN,wrong-pw.test,wrong-pw")
        # simple-obfs clients
        for user in ("alice", "bob"):
            pname = f"obfs-{user}"
            proxies.append({
                "name": pname,
                "type": "ss",
                "server": LOOPBACK,
                "port": obfs_port,
                "cipher": "aes-128-gcm",
                "password": f"{user}-obfs-secret",
                "plugin": "obfs",
                "plugin-opts": {"mode": "http", "host": "obfs.example.com"},
            })
            rules.append(f"DOMAIN,{pname}.test,{pname}")

        # UDP routing on client by destination port + separate proxies for alice/bob UDP
        # Use two client mixed-ports? Simpler: route by destination UDP port? No, both alice and bob test both ports!
        # Let's use two separate client processes or two named listeners on client!
        cli_alice_port, cli_bob_port, cli_uot_alice_port, cli_uot_bob_port = available_ports(4)
        client_listeners = [
            {"name": "l-alice", "type": "mixed", "listen": LOOPBACK, "port": cli_alice_port, "udp": True, "proxy": "aes128-alice"},
            {"name": "l-bob", "type": "mixed", "listen": LOOPBACK, "port": cli_bob_port, "udp": True, "proxy": "aes128-bob"},
            {"name": "l-uot-alice", "type": "mixed", "listen": LOOPBACK, "port": cli_uot_alice_port, "udp": True, "proxy": "chacha20-alice-uot"},
            {"name": "l-uot-bob", "type": "mixed", "listen": LOOPBACK, "port": cli_uot_bob_port, "udp": True, "proxy": "chacha20-bob-uot"},
        ]
        hosts = {f"{p['name']}.test": LOOPBACK for p in proxies}
        client_cfg = {
            "mixed-port": proxy_port,
            "listeners": client_listeners,
            "proxies": proxies,
            "hosts": hosts,
            "rules": rules + ["MATCH,DIRECT"],
        }

        with (
            running_service(binary, json.dumps(server_cfg), cipher_ports[0]),
            running_service(reference, json.dumps(client_cfg), proxy_port),
            udp_socket(timeout=TIMEOUT) as sender_a,
            udp_socket(timeout=TIMEOUT) as sender_b,
            udp_socket(timeout=TIMEOUT) as sender_ua,
            udp_socket(timeout=TIMEOUT) as sender_ub,
        ):
            wait_for_controller(ctrl_port)
            wait_for_stream(proxy_port, ready)
            results["ss-legacy-multi-withpw-not-listening"] = not _port_listening(bad_port)

            large = b"SS-LEGACY-MULTI-LARGE-" * 1000
            for label, _ in ciphers:
                a_allow = stream_probe(proxy_port, f"{label}-alice.test", origin_a, large if label == "aes128" else f"a-{label}".encode())
                a_deny = _forwards(proxy_port, f"{label}-alice.test", origin_b)
                b_allow = stream_probe(proxy_port, f"{label}-bob.test", origin_b, f"b-{label}".encode())
                b_deny = _forwards(proxy_port, f"{label}-bob.test", origin_a)
                results[f"ss-legacy-multi-tcp-{label}"] = [a_allow, a_deny, b_allow, b_deny]

            results["ss-legacy-multi-wrong-pw"] = _forwards(proxy_port, "wrong-pw.test", origin_a)
            results["ss-legacy-multi-obfs"] = [
                stream_probe(proxy_port, "obfs-alice.test", origin_a, b"obfs-alice"),
                _forwards(proxy_port, "obfs-alice.test", origin_b),
                stream_probe(proxy_port, "obfs-bob.test", origin_b, b"obfs-bob"),
                _forwards(proxy_port, "obfs-bob.test", origin_a),
            ]

            # Native UDP multi-user on same port: alice allowed to udp_echo_a, bob allowed to udp_echo_b
            addr_a = socks_address(*udp_echo_a.getsockname())
            addr_b = socks_address(*udp_echo_b.getsockname())
            peer_a = round_trip(sender_a, cli_alice_port, udp_echo_a, addr_a, addr_a, b"ss-udp-alice")
            peer_b = round_trip(sender_b, cli_bob_port, udp_echo_b, addr_b, addr_b, b"ss-udp-bob")
            # Verify a fresh UDP session from bob to udp_echo_a is rejected by IN-USER rule
            bob_to_a_rejected = False
            with udp_socket(timeout=0.8) as sender_b_reject:
                try:
                    round_trip(sender_b_reject, cli_bob_port, udp_echo_a, addr_a, addr_a, b"should-drop")
                except TimeoutError:
                    bob_to_a_rejected = True
            results["ss-legacy-multi-udp"] = [
                peer_a != peer_b,
                round_trip(sender_a, cli_alice_port, udp_echo_a, addr_a, addr_a, b"ss-udp-alice-2") == peer_a,
                round_trip(sender_b, cli_bob_port, udp_echo_b, addr_b, addr_b, b"ss-udp-bob-2") == peer_b,
                bob_to_a_rejected,
            ]

            # UoT v2 over chacha20-ietf-poly1305 multi-user
            uot_peer_a = round_trip(sender_ua, cli_uot_alice_port, udp_echo_a, addr_a, addr_a, b"ss-uot-alice")
            uot_peer_b = round_trip(sender_ub, cli_uot_bob_port, udp_echo_b, addr_b, addr_b, b"ss-uot-bob")
            results["ss-legacy-multi-uot"] = [
                uot_peer_a != uot_peer_b,
                round_trip(sender_ua, cli_uot_alice_port, udp_echo_a, addr_a, addr_a, b"ss-uot-alice-2") == uot_peer_a,
                round_trip(sender_ub, cli_uot_bob_port, udp_echo_b, addr_b, addr_b, b"ss-uot-bob-2") == uot_peer_b,
            ]

            # Check inboundUser metadata via controller on an active TCP connection
            with socket.create_connection((LOOPBACK, cli_alice_port), TIMEOUT) as sock:
                sock.sendall(
                    f"CONNECT {LOOPBACK}:{origin_a} HTTP/1.1\r\nHost: {LOOPBACK}:{origin_a}\r\n\r\n".encode()
                )
                resp = sock.recv(4096)
                sock.sendall(b"meta-probe")
                echoed = sock.recv(4096)
                resp_data = request(ctrl_port, "/connections")
                conns = resp_data.get("body", {}).get("connections", []) if resp_data.get("status") == 200 else []
                tcp_users = sorted({
                    c.get("metadata", {}).get("inboundUser", "")
                    for c in conns
                    if c.get("metadata", {}).get("inboundName") == "ss-aes128"
                    and c.get("metadata", {}).get("network") == "tcp"
                })
                udp_users = sorted({
                    c.get("metadata", {}).get("inboundUser", "")
                    for c in conns
                    if c.get("metadata", {}).get("inboundName") == "ss-aes128"
                    and c.get("metadata", {}).get("network") == "udp"
                })
                results["ss-legacy-multi-metadata"] = [b"200" in resp, echoed == b"meta-probe", tcp_users, udp_users]

    return results
