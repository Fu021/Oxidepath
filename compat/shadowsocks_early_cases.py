"""按传输记录长度区分 Shadowsocks 首包合并与单独发送目标地址。"""

import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory

from anytls_shadowtls_cases import OUTER_PASSWORD, SERVER_NAME, handshake_origin
from controller_cases import LOOPBACK
import jls_cases as jls
from reload_cases import available_ports
import restls_cases as restls
from shadowsocks_cases import StreamingOrigin, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, client_record_sizes, issue_certificate


class Greeting(StreamingOrigin):
    greeting = b"ready"


def plugins(tls12, tls13):
    dest = f"{LOOPBACK}:{tls13}"
    yield (
        "jls", {"jls-config": jls.BASE | {"dest": dest}},
        jls.client_options("ss", jls.USER | {"host": jls.HOST}),
    )
    for version in (1, 2, 3):
        target = tls12 if version == 1 else tls13
        listener = {
            "enable": True, "version": version, "password": OUTER_PASSWORD,
            "handshake": {"dest": f"{LOOPBACK}:{target}"},
        }
        if version == 3:
            listener["users"] = [{"name": "user", "password": OUTER_PASSWORD}]
        options = {"host": SERVER_NAME, "version": version, "password": OUTER_PASSWORD}
        yield (
            f"shadowtls-{version}", {"shadow-tls": listener},
            {"plugin": "shadow-tls", "plugin-opts": options},
        )
    for hint, target in (("tls13", tls13), ("tls12", tls12)):
        listener = restls.SERVER | {"dest": f"{LOOPBACK}:{target}", "restls-script": "181,1200"}
        options = restls.OPTIONS | {"restls-script": "32<1", "version-hint": hint}
        yield f"restls-{hint}", {"res-tls": listener}, restls.client_options("ss", options)


def first_size(name, sizes):
    if name == "shadowtls-1":
        # TLS 握手结束后，统计回显前送出的全部原始字节。
        return sizes[0]
    if name.startswith("restls-"):
        # 首条记录只发送地址的前 32 字节，下一条携带剩余地址及首包。
        overhead = 12 if name == "restls-tls13" else 20
        return sizes[sizes.index(32 + overhead) + 1]
    # 跳过 JLS 的认证记录或 TLS 1.3 的 Finished。
    return sizes[1]


def exercise_shadowsocks_early(binary, reference, running_service):
    results = {}
    with (
        TemporaryDirectory() as temp, stream_origin() as ready, stream_origin() as origin,
        stream_origin(handler=Greeting) as welcome,
    ):
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, SERVER_NAME, f"subjectAltName=DNS:{SERVER_NAME}\n")
        trust = {"SSL_CERT_FILE": str(ca[0])}
        with (
            handshake_origin(cert, key, ssl.TLSVersion.TLSv1_2) as tls12,
            handshake_origin(cert, key, ssl.TLSVersion.TLSv1_3) as tls13,
        ):
            for name, incoming, outgoing in plugins(tls12, tls13):
                host = ".".join(["x" * 55] * 3 + ["test"]) if name.startswith("restls-") else LOOPBACK
                for label, data, greeting in (
                    ("greeting", b"hello", Greeting.greeting), ("short", b"hello", b""), ("long", b"x" * 1024, b""),
                ):
                    port, mixed = available_ports(2, udp=True)
                    entry = restls.listener("ss", port) | jls.SS | incoming
                    server = {"mixed-port": mixed, "listeners": [entry], "rules": ["MATCH,DIRECT"]}
                    if host != LOOPBACK:
                        server["hosts"] = {host: LOOPBACK}
                    with (
                        running_service(reference, json.dumps(server), mixed),
                        client_record_sizes(port, raw_after_tls12=name == "shadowtls-1") as (gateway, sizes),
                    ):
                        wait_for_stream(mixed, ready)
                        proxy, = available_ports(1, udp=True)
                        node = {
                            "name": "Relay", "type": "ss", "server": LOOPBACK, "port": gateway,
                        } | jls.SS | outgoing
                        config = {
                            "mixed-port": proxy, "proxies": [node],
                            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                        }
                        with running_service(binary, json.dumps(config), proxy, environment=trust):
                            wait_for_stream(proxy, ready)
                            ok = stream_probe(
                                proxy, host, welcome if greeting else origin, data, timeout=3, greeting=greeting,
                            )
                            results[f"ss-early-{name}-{label}"] = {"echo": ok, "size": first_size(name, sizes)}
    return results
