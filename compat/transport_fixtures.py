"""回环互通与性能测试共用的协议配置。"""

import base64

from sudoku_v2_fixtures import pairs as sudoku_v2_pairs


UUID = "5c5d62c4-7f4b-4b62-9a50-2b1f8a0a7c11"
PASSWORD = "backpressure-loopback-secret"
KEY128 = base64.b64encode(bytes(range(16))).decode()
KEY256 = base64.b64encode(bytes(range(32))).decode()


def protocols(certificate, key):
    """各协议的入站与出站字段，共用字段由调用方补齐。"""
    tls_in = {"certificate": certificate, "private-key": key}
    tls_out = {"skip-cert-verify": True, "sni": "lab.test"}
    web_tls = {"tls": True, "skip-cert-verify": True, "servername": "lab.test"}
    user = {"username": "u", "password": PASSWORD}
    ids = {"username": "u", "uuid": UUID}
    result = {}
    for name, cipher, secret in (
        ("ss", "aes-128-gcm", PASSWORD),
        ("ss-stream", "aes-128-ctr", PASSWORD),
        ("ss2022-aes-128", "2022-blake3-aes-128-gcm", KEY128),
        ("ss2022-aes-256", "2022-blake3-aes-256-gcm", KEY256),
        ("ss2022-chacha20", "2022-blake3-chacha20-poly1305", KEY256),
    ):
        fields = {"cipher": cipher, "password": secret}
        result[name] = {"type": "shadowsocks", **fields}, {"type": "ss", **fields}
    vmess = {"type": "vmess", "users": [ids | {"alterId": 0}]}
    vmess_out = {"type": "vmess", "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm"}
    websocket = {"network": "ws", "ws-opts": {"path": "/ws"}}
    grpc = {"network": "grpc", "grpc-opts": {"grpc-service-name": "g"}}
    result |= {
        "vmess": (vmess, vmess_out),
        "vmess-ws": (vmess | {"ws-path": "/ws"}, vmess_out | websocket),
        "vless-vision": (
            {"type": "vless", "users": [ids | {"flow": "xtls-rprx-vision"}], **tls_in},
            {"type": "vless", "uuid": UUID, "flow": "xtls-rprx-vision", **web_tls},
        ),
        "vless-grpc": (
            {"type": "vless", "users": [ids], "grpc-service-name": "g", **tls_in},
            {"type": "vless", "uuid": UUID, **web_tls, **grpc},
        ),
        "vless-xhttp": (
            {"type": "vless", "users": [ids], "xhttp-config": {"path": "/x"}, **tls_in},
            {"type": "vless", "uuid": UUID, "network": "xhttp", "alpn": ["h2"],
             "xhttp-opts": {"path": "/x"}, **web_tls},
        ),
        "trojan": (
            {"type": "trojan", "users": [user], **tls_in},
            {"type": "trojan", "password": PASSWORD, **tls_out},
        ),
        "trojan-ws": (
            {"type": "trojan", "users": [user], "ws-path": "/ws", **tls_in},
            {"type": "trojan", "password": PASSWORD, **tls_out, **websocket},
        ),
        "anytls": (
            {"type": "anytls", "users": {"u": PASSWORD}, **tls_in},
            {"type": "anytls", "password": PASSWORD, **tls_out},
        ),
        "snell": (
            {"type": "snell", "psk": PASSWORD, "version": 4},
            {"type": "snell", "psk": PASSWORD, "version": 4},
        ),
        "mieru": (
            {"type": "mieru", "transport": "TCP", "users": {"u": PASSWORD}},
            {"type": "mieru", "transport": "TCP", **user},
        ),
        "hysteria2": (
            {"type": "hysteria2", "users": {"u": PASSWORD}, **tls_in},
            {"type": "hysteria2", "password": PASSWORD, **tls_out},
        ),
        "tuic": (
            {"type": "tuic", "users": {UUID: PASSWORD}, **tls_in},
            {"type": "tuic", "uuid": UUID, "password": PASSWORD, "alpn": ["h3"], **tls_out},
        ),
        "trusttunnel": (
            {"type": "trusttunnel", "users": [user], **tls_in},
            {"type": "trusttunnel", **user, **tls_out},
        ),
        "http": ({"type": "http", "users": [user]}, {"type": "http", **user}),
        "socks": ({"type": "socks", "users": [user]}, {"type": "socks5", **user}),
    }
    return result


def shadowquic_pair(fallback_port=9):
    """只在回环上转发。正常认证的连接不会使用回退端口。"""
    user = {"username": "u", "password": PASSWORD}
    upstream = {"addr": f"127.0.0.1:{fallback_port}", "sni": "lab.test"}
    return (
        {"type": "shadowquic", "users": [user], "jls-upstream": upstream},
        {"type": "shadowquic", **user, "sni": upstream["sni"]},
    )


def naive_pairs(certificate, key, ca):
    result = {}
    user = {"username": "u", "password": PASSWORD}
    for protocol in ("http", "https", "quic"):
        tls = {} if protocol == "http" else {"certificate": certificate, "private-key": key}
        result["naive-" + protocol] = (
            {"type": "naive", "users": [user], "network": ["udp" if protocol == "quic" else "tcp"], **tls},
            {"type": "naive", "protocol": protocol, "ca": ca, "sni": "lab.test", **user},
        )
    return result


def transfer_protocols(certificate, key, *, ca="", fallback_port=9):
    """背压和吞吐测试额外比较 QUIC 拥塞控制和 XHTTP 收发模式。"""
    result = protocols(certificate, key)
    result["shadowquic"] = shadowquic_pair(fallback_port)
    result.update(sudoku_v2_pairs())
    result.update(naive_pairs(certificate, key, ca))
    inbound, outbound = result["vless-xhttp"]
    for mode in ("stream-up", "stream-one"):
        result[f"vless-xhttp-{mode}"] = (
            inbound | {"xhttp-config": inbound["xhttp-config"] | {"mode": mode}},
            outbound | {"xhttp-opts": outbound["xhttp-opts"] | {"mode": mode}},
        )
    for kind in ("tuic", "shadowquic"):
        for controller in ("cubic", "bbr", "new_reno"):
            result[f"{kind}-{controller}"] = tuple(
                options | {"congestion-controller": controller} for options in result[kind]
            )
    return result
