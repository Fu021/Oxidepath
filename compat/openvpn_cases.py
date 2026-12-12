"""OpenVPN 出站配置、隧道、拨号链及失败路径的黑盒观测。"""

import base64
import json
import ssl
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from hysteria2_cases import rejects
from openvpn_peer import STATIC, WRAPPED, V2, openvpn_peer
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trusttunnel_wire_cases import collect
from udp_cases import udp_socket


def pem(label, data):
    return f"-----BEGIN {label}-----\n{base64.b64encode(data).decode()}\n-----END {label}-----\n"


def node(ca, port, **options):
    return {
        "type": "openvpn", "name": "VPN", "server": LOOPBACK, "port": port,
        "ca": ca, "username": "user", "password": "pass",
    } | options


def exercise_openvpn_config(binary, check_config, running_service):
    results = {}
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        authority = certificate_authority(directory)
        ca = authority[0].read_text()
        cert, key = (p.read_text() for p in issue_certificate(directory, authority, "client", "extendedKeyUsage=clientAuth\n"))
        static = STATIC.hex()
        v2 = pem(V2, STATIC + WRAPPED)
        cases = {
            "default": {}, "empty-host": {"server": " "}, "zero-port": {"port": 0},
            "negative-port": {"port": -1}, "wrap-port": {"port": 65536}, "large-port": {"port": 65537},
            "no-ca": {"ca": None}, "bad-ca": {"ca": "invalid"},
            "opaque-ca": {"ca": pem("TEST", b"x")}, "no-user": {"username": " "},
            "no-password": {"password": None}, "only-cert": {"cert": cert}, "only-key": {"key": key},
            "bad-cert": {"cert": "bad", "key": key}, "bad-key": {"cert": cert, "key": "bad"},
            "client-cert": {"cert": cert, "key": key, "username": None, "password": None},
            "client-cert-user": {"cert": cert, "key": key},
            "dev-tap": {"dev": "tap"}, "dev-normalized": {"dev": " TUN "}, "dev-space": {"dev": " "},
            "data-ciphers-list": {"data-ciphers": ["unknown", "AES-256-GCM"]},
            "data-ciphers-string": {"data-ciphers": "AES-128-GCM:AES-256-GCM"},
            "fallback": {"data-ciphers-fallback": "unknown"},
            "peer": {"peer-info": {"TEST": 1}}, "peer-invalid": {"peer-info": ["one"]},
            "auth-key": {"tls-auth": static}, "auth-comment": {"tls-auth": "# key\n-----BEGIN OpenVPN Static key V1-----\n" + static + "\n-----END OpenVPN Static key V1-----"},
            "auth-short": {"tls-auth": static[:-2]}, "auth-invalid": {"tls-auth": "zz" * 256},
            "crypt": {"tls-crypt": static}, "crypt-long": {"tls-crypt": static + "ab"},
            "v2": {"tls-crypt-v2": v2}, "v2-short": {"tls-crypt-v2": pem(V2, STATIC)},
            "v2-wrong-type": {"tls-crypt-v2": ca}, "v2-bad": {"tls-crypt-v2": "bad"},
            "auth-crypt": {"tls-auth": static, "tls-crypt": static},
            "auth-v2": {"tls-auth": static, "tls-crypt-v2": v2},
            "crypt-v2": {"tls-crypt": static, "tls-crypt-v2": v2},
            "direction-num": {"key-direction": 1}, "direction-space": {"key-direction": " 1 "},
            "negative-mtu": {"mtu": -1}, "dns-invalid": {"dns": ["bad://host"]},
            "remote-dns-invalid": {"remote-dns-resolve": True, "dns": ["bad://host"]},
            "remote-dns": {"remote-dns-resolve": True, "dns": ["192.0.2.53"]},
            "remote-dns-empty": {"remote-dns-resolve": True},
            "tran-limit": {"tran-window": 9223372036}, "tran-over": {"tran-window": 9223372037},
        }
        for field, values in {
            "dev": ["tun"], "proto": ["udp", "udp4", "udp6", "tcp", "tcp-client", "tcp4", "tcp4-client", "tcp6", " TCP "],
            "cipher": ["aes-cbc", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "BF-CBC", "none"],
            "auth": ["MD5", "sha-1", "sha1", "sha256", "sha384", "sha512", "sha-256", "none"],
            "comp-lzo": ["yes", "no", "adaptive", "other", True],
            "key-direction": ["0", "1", "2"], "ping": [-1, 0, 5], "ping-restart": [-1, 0, 5],
            "handshake-timeout": [-1, 0, 5], "tran-window": [-1, 0, 5],
        }.items():
            for value in values:
                cases[f"{field}-{str(value).replace(' ', '_')}"] = {field: value}
        for field, values in [("mode", ["auto", "gVisor", "mips", "bad"]), ("congestion-controller", ["CUBIC", "reno", "bbr", "bbr3", "bad"])]:
            for value in values:
                cases[f"stack-{field}-{value}"] = {"ip-stack": {field: value}}
        for name, options in cases.items():
            entry = node(ca, 1194) | options
            entry = {key: value for key, value in entry.items() if value is not None}
            results["openvpn-config-" + name] = check_config(binary, json.dumps({"proxies": [entry]}))
        for label, value in (
            ("null", None), ("mode-null", {"mode": None}), ("cc-null", {"congestion-controller": None}),
            ("bad-mode", {"mode": 123}), ("bad-type", True),
        ):
            entry = node(ca, 1194) | {"ip-stack": value}
            results["openvpn-config-stack-" + label] = check_config(binary, json.dumps({"proxies": [entry]}))
        proxy, controller = available_ports(2, udp=True)
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [node(ca, 1194), node(ca, 1195, name="TCP", proto="tcp", udp=False, tfo=True, mptcp=True)],
        }
        with running_service(binary, json.dumps(config), proxy):
            wait_for_controller(controller)
            for label in ("VPN", "TCP"):
                view = request(controller, f"/proxies/{label}")["body"]
                results[f"openvpn-view-{label}"] = {
                    key: view.get(key) for key in ("type", "name", "udp", "uot", "tfo", "mptcp", "dialer-proxy")
                }
    return results


def profiles(cert, key):
    static = STATIC.hex()
    yield "udp", {}, "AES-128-GCM", ""
    yield "tcp-v1", {"proto": "tcp-client", "udp": False}, "AES-128-GCM", ""
    yield "ipv6", {"proto": "udp4", "ip-stack": {"mode": "mips"}}, "AES-256-GCM", ",cipher AES-256-GCM"
    yield "mutual", {"proto": "tcp4-client", "cert": cert, "key": key, "username": "", "password": ""}, "AES-128-GCM", ""
    yield "auth", {"tls-auth": static, "cipher": "AES-192-GCM"}, "AES-192-GCM", ""
    yield "auth-1", {"tls-auth": static, "key-direction": 1, "auth": "SHA-1", "cipher": "aes-cbc"}, "AES-128-CBC", ""
    yield "auth-0", {"tls-auth": static, "key-direction": "0", "auth": "SHA512", "cipher": "AES-256-CBC", "proto": "tcp"}, "AES-256-CBC", ""
    yield "crypt", {"tls-crypt": static, "auth": "sha384", "cipher": "AES-192-CBC"}, "AES-192-CBC", ""
    yield "crypt-v2", {"tls-crypt-v2": pem(V2, STATIC + WRAPPED), "cipher": "CHACHA20-POLY1305"}, "CHACHA20-POLY1305", ""
    yield "lzo", {"comp-lzo": "adaptive", "auth": "md5", "cipher": "AES-256-CBC"}, "AES-256-CBC", ""
    yield "negotiate", {
        "data-ciphers": ["aes-256-gcm", "aes-128-gcm"], "username": " user ", "password": " pass ",
        "peer-info": {"UV_Z": "end", "IV_VER": "fixture", "IV_PROTO": "ignored", "UV_A": "first"},
    }, "AES-128-GCM", ",data-ciphers CHACHA20-POLY1305:AES-128-GCM:AES-256-GCM"
    yield "fallback", {
        "data-ciphers": ["AES-256-GCM"], "data-ciphers-fallback": "CHACHA20-POLY1305",
    }, "CHACHA20-POLY1305", ",cipher AES-128-GCM"


def exercise_wire(binary, fixture, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        directory = Path(temp)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(directory, authority, "server", "extendedKeyUsage=serverAuth\n")
        client = issue_certificate(directory, authority, "client", "extendedKeyUsage=clientAuth\n")
        for name, options, cipher, pushed in profiles(*(p.read_text() for p in client)):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            if name == "mutual":
                ctx.load_verify_locations(authority[0])
                ctx.verify_mode = ssl.CERT_REQUIRED
                ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            v1 = name == "tcp-v1"
            remote = "2001:db8::2" if name == "ipv6" else "192.0.2.2"
            prefix = "ifconfig-ipv6 2001:db8::1/64 2001:db8::2" if name == "ipv6" else "ifconfig 192.0.2.1 255.255.255.0"
            push = "PUSH_REPLY," + prefix + ("" if v1 else ",peer-id 66051") + pushed
            with (
                openvpn_peer(fixture, ctx, options, cipher, push, v1, remote) as (port, view, records, _),
                udp_socket(timeout=3) as sender,
            ):
                proxy, = available_ports(1, udp=True)
                config = {
                    "ipv6": True, "mixed-port": proxy, "proxies": [node(authority[0].read_text(), port, **options)],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,VPN"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    label = f"openvpn-{name}-"
                    results[label + "tcp"] = [
                        stream_probe(proxy, remote, 8766, STREAM_PAYLOAD, greeting=b"connect-ip"),
                        stream_probe(proxy, remote, 8766, b"half-close", greeting=b"connect-ip", half_close=True),
                    ]
                    results[label + "handshake"] = view.copy()
                    address = socks_address(remote, 8767)
                    for payload in (b"tunnel", b"", bytes(1200)):
                        sender.sendto(b"\0\0\0" + address + payload, (LOOPBACK, proxy))
                        response, peer = sender.recvfrom(65535)
                        assert peer == (LOOPBACK, proxy)
                        assert response == b"\0\0\0" + address + b"echo" + payload
                    results[label + "udp"] = True
                    observed = collect(records)
                    results[label + "sources"] = {
                        "tcp": sorted({r["tcp-source"] for r in observed if "tcp-source" in r}),
                        "udp": sorted({r["udp-source"] for r in observed if "udp-source" in r}),
                        "sizes": sorted({r["payload-size"] for r in observed if "payload-size" in r}),
                    }
    return results


def exercise_routes(binary, reference, fixture, running_service, socks_address):
    remote = "192.0.2.2"
    host = "resolve.masque.invalid"
    push = "PUSH_REPLY,ifconfig 192.0.2.1 192.0.2.2,peer-id 66051"
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        directory = Path(temp)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(directory, authority, "server", "extendedKeyUsage=serverAuth\n")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        for proto, dialer, dns in (("udp", "socks5", "udp"), ("tcp", "http", "tcp"), ("tcp", "socks5", "udp")):
            label = f"openvpn-chain-{proto}-{dialer}-"
            options = {
                "proto": proto, "dialer-proxy": "Hop", "ip-version": "ipv4",
                "remote-dns-resolve": True, "dns": [f"{dns}://{remote}:15353"],
            }
            with (
                openvpn_peer(fixture, ctx, options, "AES-128-GCM", push, False, remote) as (port, view, records, _),
                udp_socket(timeout=3) as sender,
            ):
                first, api, proxy, controller = available_ports(4, udp=True)
                upstream = {
                    "mixed-port": first, "external-controller": f"{LOOPBACK}:{api}",
                    "secret": SECRET, "rules": ["MATCH,DIRECT"],
                }
                config = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                    "proxies": [
                        {"name": "First", "type": dialer, "server": LOOPBACK, "port": first, "udp": True},
                        node(authority[0].read_text(), port, **options),
                    ],
                    "proxy-groups": [{"name": "Hop", "type": "select", "proxies": ["First"]}],
                    "dns": {"enable": True, "nameserver": ["rcode://name_error"]},
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,VPN"],
                }
                with (
                    running_service(reference, json.dumps(upstream), first),
                    running_service(binary, json.dumps(config), proxy),
                ):
                    wait_for_controller(api)
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    results[label + "tcp"] = stream_probe(proxy, host, 8766, b"remote-dns", greeting=b"connect-ip")
                    sender.sendto(b"\0\0\0" + socks_address(host, 8767) + b"query", (LOOPBACK, proxy))
                    try:
                        results[label + "udp"] = sender.recvfrom(65535) == (
                            b"\0\0\0" + socks_address(remote, 8767) + b"echoquery", (LOOPBACK, proxy),
                        )
                    except TimeoutError:
                        results[label + "udp"] = False
                    results[label + "missing"] = rejects(proxy, "missing.masque.invalid", 8766)
                    results[label + "truncated"] = stream_probe(
                        proxy, "truncated.masque.invalid", 8766, b"fallback", greeting=b"connect-ip",
                    )

                    def seen(state):
                        return any(
                            entry["metadata"]["network"] == proto
                            and entry["metadata"]["destinationPort"] == str(port)
                            for entry in state["connections"] or []
                        )

                    wait_snapshot(api, seen)
                    results[label + "outer"] = proto
                    results[label + "dialer"] = request(controller, "/proxies/VPN")["body"]["dialer-proxy"]
                    queries = sorted({
                        (item["dns"], item["transport"], item["type"]) for item in collect(records) if "dns" in item
                    })
                    results[label + "queries"] = [list(item) for item in queries]
    return results


def exercise_edges(binary, fixture, running_service, socks_address):
    remote = "192.0.2.2"
    push = "PUSH_REPLY,ifconfig 192.0.2.1 255.255.255.0,peer-id 66051"
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        directory = Path(temp)
        authority = certificate_authority(directory)
        other = directory / "other"
        other.mkdir()
        wrong_ca = certificate_authority(other)[0].read_text()
        cert = issue_certificate(directory, authority, "server", "extendedKeyUsage=serverAuth\n")
        wrong = issue_certificate(directory, authority, "wrong", "extendedKeyUsage=clientAuth\n")
        for name, options, reply in (
            ("retry", {"tls-crypt": STATIC.hex()}, push),
            ("reorder", {"tls-auth": STATIC.hex()}, push),
            ("replay", {}, push),
            ("untrusted", {}, push),
            ("wrong-eku", {}, push),
            ("auth-failed", {}, "AUTH_FAILED,bad credentials"),
            ("no-ip", {}, "PUSH_REPLY,peer-id 66051"),
            ("bad-id", {}, push + ",peer-id 16777216"),
            ("no-common", {"data-ciphers": ["AES-128-GCM"]}, push + ",cipher AES-256-CBC"),
        ):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*(wrong if name == "wrong-eku" else cert))
            ca = wrong_ca if name == "untrusted" else authority[0].read_text()
            label = f"openvpn-edge-{name}-"
            with (
                openvpn_peer(fixture, ctx, options, "AES-128-GCM", reply, False, remote, name) as (port, view, _, _),
                udp_socket(timeout=3) as sender,
            ):
                proxy, = available_ports(1, udp=True)
                config = {
                    "mixed-port": proxy, "proxies": [node(ca, port, **options)],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,VPN"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    if name == "replay":
                        address = b"\0\0\0" + socks_address(remote, 8767)
                        for payload in (b"first", b"second", b"third"):
                            sender.sendto(address + payload, (LOOPBACK, proxy))
                            response, _ = sender.recvfrom(65535)
                            assert response == address + b"echo" + payload
                        results[label + "unique"] = True
                    else:
                        try:
                            ok = stream_probe(proxy, remote, 8766, b"edge", timeout=3, greeting=b"connect-ip")
                        except (ConnectionError, TimeoutError):
                            ok = False
                        results[label + "tcp"] = ok
                    results[label + "state"] = {k: view.get(k) for k in ("reset", "push", "dropped", "reordered")}
    return results


def exercise_compressed(binary, fixture, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        directory = Path(temp)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(directory, authority, "server", "extendedKeyUsage=serverAuth\n")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        remote = "192.0.2.2"
        push = "PUSH_REPLY,ifconfig 192.0.2.1 255.255.255.0,peer-id 66051"
        for mode, cipher in (("yes", "AES-128-GCM"), ("adaptive", "AES-256-CBC")):
            options = {"comp-lzo": mode, "cipher": cipher}
            with (
                openvpn_peer(fixture, ctx, options, cipher, push, False, remote, "compressed") as (port, _, _, _),
                udp_socket(timeout=3) as sender,
            ):
                proxy, = available_ports(1, udp=True)
                config = {
                    "mixed-port": proxy, "proxies": [node(authority[0].read_text(), port, **options)],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,VPN"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    address = b"\0\0\0" + socks_address(remote, 8767)
                    payload = b"compressed" + bytes(1024)
                    sender.sendto(address + payload, (LOOPBACK, proxy))
                    try:
                        results[f"openvpn-compressed-{mode}"] = sender.recvfrom(65535) == (
                            address + b"echo" + payload, (LOOPBACK, proxy),
                        )
                    except TimeoutError:
                        results[f"openvpn-compressed-{mode}"] = False
    return results


def exercise_rekey(binary, fixture, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temp, stream_origin() as ready:
        directory = Path(temp)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(directory, authority, "server", "extendedKeyUsage=serverAuth\n")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        remote = "192.0.2.2"
        push = "PUSH_REPLY,ifconfig 192.0.2.1 255.255.255.0,peer-id 66051,auth-token token-1,auth-token-user dG9rZW4tdXNlcg=="
        for name, options in (
            ("udp", {}), ("tcp", {"proto": "tcp", "tls-crypt": STATIC.hex(), "cipher": "AES-256-CBC"}),
            ("twice", {"proto": "tcp", "tls-auth": STATIC.hex()}),
            ("loss", {"tls-crypt": STATIC.hex()}),
            ("busy", {"cipher": "AES-192-GCM"}),
            ("cutoff", {"tran-window": 1}),
            ("timeout", {"tls-crypt": STATIC.hex()}),
            ("zero", {"tran-window": 0, "tls-auth": STATIC.hex(), "key-direction": 1}),
        ):
            cipher = options.get("cipher", "AES-128-GCM")
            with (
                openvpn_peer(fixture, ctx, options, cipher, push, False, remote, "rekey-" + name) as (port, view, _, events),
                udp_socket(timeout=3) as sender,
            ):
                proxy, = available_ports(1, udp=True)
                config = {
                    "mixed-port": proxy, "proxies": [node(authority[0].read_text(), port, **options)],
                    "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,VPN"],
                }
                with running_service(binary, json.dumps(config), proxy):
                    wait_for_stream(proxy, ready)
                    address = b"\0\0\0" + socks_address(remote, 8767)

                    def echo(payload):
                        sender.sendto(address + payload, (LOOPBACK, proxy))
                        return sender.recvfrom(65535)[0] == address + b"echo" + payload

                    case = f"openvpn-rekey-{name}-"
                    results[case + "first"] = echo(b"before")
                    # 首个回显到达后再换钥，避免零过渡窗口抢先淘汰尚在途中的首包。
                    started = time.monotonic()
                    events.start.set()
                    if name == "cutoff":
                        # 确认过渡期结束后，到达的报文仍在等待新密钥。
                        assert events.pending.wait(4)
                        time.sleep(1.15)
                        sender.sendto(address + b"wait", (LOOPBACK, proxy))
                        time.sleep(0.2)
                        results[case + "waiting"] = view["epochs"] == [0]
                        events.release.set()
                        assert events.done[0].wait(4)
                        results[case + "echo"] = sender.recvfrom(65535)[0] == address + b"echowait"
                        results[case + "epochs"] = view["epochs"]
                        continue
                    if name == "timeout":
                        # 对端只回送客户端已经使用的密钥。在切换期限前后取样。
                        assert events.done[0].wait(5)
                        for second in (2, 12, 22, 32, 42, 52, 58, 62):
                            time.sleep(max(0, started + second - time.monotonic()))
                            assert echo(f"sample-{second}".encode())
                        results[case + "epochs"] = view["epochs"]
                        continue
                    if name == "busy":
                        assert events.pending.wait(4)
                        results[case + "during"] = echo(b"during exchange")
                    results[case + "handshake"] = events.done[0].wait(5)
                    if events.done[0].is_set():
                        time.sleep(0.45)
                        results[case + "switch"] = echo(b"transition")
                        results[case + "last"] = echo(b"after")
                    if name == "twice":
                        events.start.set()
                        assert events.done[1].wait(5)
                        time.sleep(0.45)
                        results[case + "next"] = echo(b"second reset")
                        results[case + "final"] = echo(b"second promotion")
                        results[case + "credentials"] = view["credentials"]
                    if name == "loss":
                        results[case + "dropped"] = view.get("dropped")
                    for item in ("token", "soft", "epochs"):
                        results[case+item] = view.get(item)
    return results


def exercise_openvpn(binary, reference, masque_ip_fixture, running_service, check_config, socks_address):
    results = exercise_openvpn_config(binary, check_config, running_service)
    results.update(exercise_wire(binary, masque_ip_fixture, running_service, socks_address))
    results.update(exercise_routes(binary, reference, masque_ip_fixture, running_service, socks_address))
    results.update(exercise_compressed(binary, masque_ip_fixture, running_service, socks_address))
    results.update(exercise_rekey(binary, masque_ip_fixture, running_service, socks_address))
    results.update(exercise_edges(binary, masque_ip_fixture, running_service, socks_address))
    return results
