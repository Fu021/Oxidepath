from contextlib import contextmanager
import json
from pathlib import Path
import sys
import tempfile
import time

from dns_cases import LOOPBACK, dns_query, dns_upstream
from doh_cases import http_upstream
from doq_cases import doq_upstream
from reload_cases import available_ports
from tls_fixtures import certificate_authority, issue_certificate
from vless_xhttp_h3_cases import forwarder
from vmess_cases import UUID


PASSWORD = "dns-fixture-" + "password"
NAME = "dns-relay.test"


@contextmanager
def udp_relays(reference, running_service, cert, key):
    socks, anytls, shadowsocks, trojan, vless, vmess, snell, hy2, tuic = available_ports(9, udp=True)
    keys = {"certificate": cert.read_text(), "private-key": key.read_text()}
    users = {"test": PASSWORD}
    tls_users = [{"username": "test", "password": PASSWORD}]
    uuid_users = [{"username": "test", "uuid": UUID}]
    cipher = {"cipher": "aes-128-gcm", "password": PASSWORD}
    snell_options = {"psk": PASSWORD, "version": 3}
    definitions = (
        (anytls, "anytls", {"users": users} | keys, {"password": PASSWORD, "sni": NAME}),
        (shadowsocks, "shadowsocks", cipher | {"udp": True}, cipher | {"type": "ss"}),
        (trojan, "trojan", {"users": tls_users} | keys, {"password": PASSWORD, "sni": NAME}),
        (vless, "vless", {"users": uuid_users, "allow-insecure": True}, {"uuid": UUID}),
        (vmess, "vmess", {"users": uuid_users}, {"uuid": UUID, "cipher": "aes-128-gcm", "alterId": 0}),
        (snell, "snell", snell_options | {"udp": True}, snell_options),
        (hy2, "hysteria2", {"users": users} | keys, {"password": PASSWORD, "sni": NAME, "udp-mtu": 600}),
        (tuic, "tuic", {"users": {UUID: PASSWORD}} | keys,
         {"uuid": UUID, "password": PASSWORD, "sni": NAME}),
    )
    listeners = [
        {"name": name, "type": name, "listen": LOOPBACK, "port": port, **inbound}
        for port, name, inbound, _ in definitions
    ]
    nodes = [
        {"name": name, "type": name, "server": LOOPBACK, "port": port, "udp": True, **outbound}
        for port, name, _, outbound in definitions
    ]
    nodes.extend((
        {"name": "socks5", "type": "socks5", "server": LOOPBACK, "port": socks, "udp": True},
        next(node for node in nodes if node["name"] == "shadowsocks") |
        {"name": "ss-uot", "udp-over-tcp": True, "udp-over-tcp-version": 2},
        next(node for node in nodes if node["name"] == "anytls") |
        {"name": "wrong-password", "password": "wrong"},
    ))
    config = {"socks-port": socks, "listeners": listeners, "ipv6": True, "rules": ["MATCH,DIRECT"]}
    with running_service(reference, json.dumps(config), socks) as directory:
        yield nodes, directory / "proxy.log"


def observe(binary, running_service, trust, nodes, relay_log, upstream, route, rules,
            port, *, warmup=False, sessions=None):
    mixed, listen = available_ports(2, udp=True)
    config = {
        "mixed-port": mixed,
        "ipv6": True,
        "dns": {
            "enable": True, "listen": f"{LOOPBACK}:{listen}", "nameserver": [upstream],
        },
        "proxies": nodes,
        "proxy-groups": [{"name": "DNS Route", "type": "select", "proxies": ["anytls"]}],
        "rules": rules,
    }
    start = relay_log.stat().st_size
    with running_service(binary, json.dumps(config), listen, environment=trust):
        if warmup:
            for attempt in range(3):
                answer = dns_query(listen, f"warmup-{attempt}.test.", "A", "tcp", timeout=8)
                if answer["flags"] == "8583":
                    break
            else:
                raise AssertionError(f"DNS transport did not reach upstream via {route}: {answer}")
        before = sessions() if sessions else None
        answers = [dns_query(listen, "forward.test.", "A", "tcp", timeout=8)]
        if warmup:
            answers.append(dns_query(listen, "cache.test.", "A", "tcp", timeout=8))
        after = sessions() if sessions else None
    with relay_log.open("rb") as log:
        log.seek(start)
        events = log.read().decode()
    result = {"answers": answers, "relayed": f":{port} match " in events}
    if sessions is not None:
        if warmup:
            result["reused"] = after - before < len(answers)
        else:
            result["new-connections"] = after - before
    return result


def observe_datagram(binary, running_service, trust, nodes, relay_log, plain, route):
    plain_port = plain.server_address[1]
    key = ("udp", "forward.test.", 1)
    before = plain.queries[key]
    offset = relay_log.stat().st_size
    started = time.monotonic()
    result = None
    try:
        result = observe(
            binary, running_service, trust, nodes, relay_log,
            f"{LOOPBACK}:{plain_port}#{route}", route, ["MATCH,REJECT"], plain_port,
        )
        return result
    finally:
        flags = result["answers"][0]["flags"] if result else None
        if flags != "8580" or not result["relayed"]:
            listener = "shadowsocks" if route == "ss-uot" else route
            with relay_log.open("rb") as log:
                startup = log.read(offset).decode(errors="replace")
                events = log.read().decode(errors="replace")
            ready = f"[{listener}] proxy listening" in startup
            matches = events.count(f":{plain_port} match ")
            print(
                f"dns-datagram-{route}: listener_logged_before_start={ready} "
                f"relay_matches={matches} upstream_queries={plain.queries[key] - before} "
                f"flags={flags} elapsed={time.monotonic() - started:.3f}s",
                file=sys.stderr,
            )


def socks5_dialers(binary, reference, running_service, trust, nodes, relay_log, plain):
    """区分首跳只转发了 TCP 控制连接、直接发送报文和两条路径都经首跳。"""
    last, = available_ports(1, udp=True)
    settings = {"socks-port": last, "rules": ["MATCH,DIRECT"]}
    port = plain.server_address[1]
    results = {}
    with running_service(reference, json.dumps(settings), last) as proxy:
        for via in (
            "shadowsocks", "socks5", "ss-uot", "vmess", "vless", "hysteria2", "tuic", "trojan", "anytls", "snell",
        ):
            routed = nodes + [{
                "name": "Last", "type": "socks5", "server": LOOPBACK,
                "port": last, "udp": True, "dialer-proxy": via,
            }]
            for kind in (("udp", "tcp") if via in ("shadowsocks", "socks5") else ("udp",)):
                start = relay_log.stat().st_size
                observed = observe(
                    binary, running_service, trust, routed, proxy / "proxy.log",
                    f"{kind}://{LOOPBACK}:{port}#Last", "Last", ["MATCH,REJECT"], port,
                )
                with relay_log.open("rb") as log:
                    log.seek(start)
                    events = [line for line in log.read().decode().splitlines() if f":{last} match " in line]
                results[f"dns-socks5-dialer-{kind}-{via}"] = observed | {
                    "first_tcp": any("[TCP]" in line for line in events),
                    "first_udp": any("[UDP]" in line for line in events),
                }
    return results


def exercise_dns_quic_routes(binary, reference, doq_fixture, h3_fixture, running_service):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary,
        tempfile.NamedTemporaryFile() as capture,
        dns_upstream() as plain,
        http_upstream() as http,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, authority, "dns-quic-relay",
            f"subjectAltName=DNS:{NAME},IP:{LOOPBACK},IP:::1\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        with (
            udp_relays(reference, running_service, cert, key) as (nodes, relay_log),
            doq_upstream(doq_fixture, plain.server_address[1], cert, key) as doq,
            doq_upstream(doq_fixture, plain.server_address[1], cert, key, "::1") as doq6,
            forwarder(h3_fixture, http.server_address[1], cert, key, capture=capture) as h3_port,
        ):
            doq_port = doq.server_address[1]
            doq6_port = doq6.server_address[1]
            for route in ("shadowsocks", "ss-uot", "trojan", "vless", "vmess", "snell", "hysteria2", "tuic"):
                results[f"dns-datagram-{route}"] = observe_datagram(
                    binary, running_service, trust, nodes, relay_log, plain, route,
                )

            results.update(socks5_dialers(binary, reference, running_service, trust, nodes, relay_log, plain))

            def h3_connections():
                return Path(capture.name).read_text().count("xhttp-h3-accept")

            for label, port, upstream, route, rules, sessions in (
                ("doq-anytls", doq_port, f"quic://{LOOPBACK}:{doq_port}#anytls", "anytls",
                 ["MATCH,REJECT"], lambda: doq.events()[0]),
                ("doq-socks5", doq_port, f"quic://{LOOPBACK}:{doq_port}#socks5", "socks5",
                 ["MATCH,REJECT"], lambda: doq.events()[0]),
                ("doq-rules", doq_port, f"quic://{LOOPBACK}:{doq_port}#RULES", "hysteria2",
                 [f"DST-PORT,{doq_port},hysteria2", "MATCH,REJECT"], lambda: doq.events()[0]),
                ("doq-ipv6", doq6_port, f"quic://[::1]:{doq6_port}#anytls", "anytls",
                 ["MATCH,REJECT"], lambda: doq6.events()[0]),
                ("h3-group", h3_port, f"https://{LOOPBACK}:{h3_port}/dns-query#h3=true&DNS%20Route",
                 "DNS Route", ["MATCH,REJECT"], h3_connections),
                ("h3-socks5", h3_port, f"https://{LOOPBACK}:{h3_port}/dns-query#h3=true&socks5",
                 "socks5", ["MATCH,REJECT"], h3_connections),
                ("h3-rules", h3_port, f"https://{LOOPBACK}:{h3_port}/dns-query#h3=true&RULES",
                 "vless", [f"DST-PORT,{h3_port},vless", "MATCH,REJECT"], h3_connections),
                ("h3-reject", h3_port, f"https://{LOOPBACK}:{h3_port}/dns-query#h3=true&REJECT",
                 "REJECT", ["MATCH,DIRECT"], h3_connections),
                ("doq-wrong-password", doq_port, f"quic://{LOOPBACK}:{doq_port}#wrong-password",
                 "wrong-password", ["MATCH,DIRECT"], lambda: doq.events()[0]),
            ):
                results[f"dns-quic-route-{label}"] = observe(
                    binary, running_service, trust, nodes, relay_log, upstream, route, rules,
                    port, warmup=route not in ("REJECT", "wrong-password"), sessions=sessions,
                )
    return results
