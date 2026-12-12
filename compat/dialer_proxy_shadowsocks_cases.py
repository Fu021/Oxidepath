from contextlib import contextmanager
import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory

from anytls_shadowtls_cases import OUTER_PASSWORD, SERVER_NAME, handshake_origin
from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from health_cases import health_relay
from http_outbound_cases import definition
from reload_cases import available_ports, wait_for_controller
from shadowsocks2022_cases import password
from shadowsocks_cases import PASSWORD, stream_origin, stream_probe, wait_for_stream
from shadowsocks_v2ray_plugin_cases import make_tls_context, v2ray_relay
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


@contextmanager
def ready_server(reference, running_service, config, mixed, ready, environment=None):
    # The reference binds its listeners before enabling non-internal traffic.
    # Check forwarding on a separate port without consuming a plugin request.
    with running_service(reference, json.dumps(config | {"mixed-port": mixed}), mixed, environment=environment):
        wait_for_stream(mixed, ready)
        yield


def exercise_dialer_proxy_shadowsocks(binary, reference, running_service, socks_address):
    results = {}
    for cipher, key in (("aes-128-gcm", PASSWORD), ("2022-blake3-aes-128-gcm", password(16, 1))):
        for plugin in ("", "http", "tls"):
            with (
                stream_origin() as origin, stream_origin() as ready, health_relay(LOOPBACK) as relay,
                udp_socket(timeout=3) as target, udp_socket(timeout=3) as client,
            ):
                upstream, proxy, controller, mixed = available_ports(4, udp=True)
                listener = {
                    "name": "Server", "type": "shadowsocks", "listen": LOOPBACK,
                    "port": upstream, "cipher": cipher, "password": key, "udp": False,
                }
                node = {
                    "name": "SS", "type": "ss", "server": "ss.dialer.test", "port": upstream,
                    "cipher": cipher, "password": key, "udp": True, "udp-over-tcp": True,
                    "dialer-proxy": "First",
                }
                if plugin:
                    listener["simple-obfs"] = {"enable": True, "mode": plugin}
                    node |= {"plugin": "obfs", "plugin-opts": {"mode": plugin}}
                config = {
                    "mixed-port": proxy, "secret": SECRET, "external-controller": f"{LOOPBACK}:{controller}",
                    "proxies": [definition(relay, "First"), node], "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,SS"],
                }
                server = {
                    "listeners": [listener], "hosts": {"remote.dialer.test": LOOPBACK},
                    "rules": ["MATCH,DIRECT"],
                }
                with (
                    ready_server(reference, running_service, server, mixed, ready),
                    running_service(binary, json.dumps(config), proxy),
                ):
                    wait_for_controller(controller)
                    wait_for_stream(proxy, ready)
                    tcp = stream_probe(proxy, "remote.dialer.test", origin, b"chained" * 300)
                    request_tcp = relay.requests.get(timeout=2) if tcp else None
                    address = socks_address(*target.getsockname())
                    peer = round_trip(client, proxy, target, address, address)
                    empty_peer = round_trip(client, proxy, target, address, address, payload=b"")
                    request_udp = relay.requests.get(timeout=2)
                    view = request(controller, "/proxies/SS")["body"]
                    connect = ("CONNECT", f"ss.dialer.test:{upstream}")
                    results[f"dialer-proxy-ss-{cipher}-{plugin or 'plain'}"] = {
                        "tcp": tcp, "tcp-via-dialer": request_tcp == connect,
                        "uot-same-session": peer == empty_peer, "uot-via-dialer": request_udp == connect,
                        "dialer": view.get("dialer-proxy"),
                    }
    return results


def exercise_dialer_proxy_ss_plugins(binary, reference, running_service, socks_address):
    results = {}
    with TemporaryDirectory() as temporary, stream_origin() as origin, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "dialer-plugin",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        tls = make_tls_context(certificate, key)
        for version, fingerprint in ((1, ""), (2, "chrome"), (3, "firefox")):
            tls_version = ssl.TLSVersion.TLSv1_2 if version == 1 else ssl.TLSVersion.TLSv1_3
            upstream, mixed = available_ports(2, udp=True)
            node = base_node(upstream) | {
                "plugin": "shadow-tls", "client-fingerprint": fingerprint,
                "plugin-opts": {"version": version, "host": SERVER_NAME, "password": OUTER_PASSWORD},
            }
            with handshake_origin(certificate, key, tls_version) as handshake:
                listener = {
                    "enable": True, "version": version, "password": OUTER_PASSWORD,
                    "handshake": {"dest": f"{LOOPBACK}:{handshake}"},
                }
                if version == 3:
                    listener["users"] = [{"name": "user", "password": OUTER_PASSWORD}]
                server = server_config(upstream, {"shadow-tls": listener})
                with ready_server(reference, running_service, server, mixed, ready, trust):
                    results[f"dialer-proxy-ss-shadowtls-{version}"] = exercise_plugin(
                        binary, running_service, socks_address, node, origin, ready, trust,
                    )
        upstream, mixed = available_ports(2, udp=True)
        with ready_server(reference, running_service, server_config(upstream, {}), mixed, ready):
            for label, mux, secured, fast in (
                ("ws-mux", True, False, False), ("wss", False, True, False), ("upgrade-fast", False, False, True),
            ):
                with v2ray_relay(
                    upstream, mux=mux, tls_context=tls if secured else None, fast_open_check=fast,
                ) as (port, _):
                    options = {"mode": "websocket", "host": SERVER_NAME, "mux": mux, "tls": secured}
                    if fast:
                        options |= {"v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True}
                    node = base_node(port) | {"plugin": "v2ray-plugin", "plugin-opts": options}
                    results[f"dialer-proxy-ss-v2ray-{label}"] = exercise_plugin(
                        binary, running_service, socks_address, node, origin, ready, trust,
                    )
    return results


def server_config(port, settings):
    return {
        "listeners": [{
            "name": "Server", "type": "shadowsocks", "listen": LOOPBACK, "port": port,
            "cipher": "aes-128-gcm", "password": PASSWORD, "udp": False,
        } | settings],
        "hosts": {"remote.dialer.test": LOOPBACK}, "rules": ["MATCH,DIRECT"],
    }


def base_node(port):
    return {
        "name": "SS", "type": "ss", "server": "ss.dialer.test", "port": port,
        "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True,
        "udp-over-tcp": True, "dialer-proxy": "First",
    }


def exercise_plugin(binary, running_service, socks_address, node, origin, ready, trust):
    with (
        health_relay(LOOPBACK) as relay,
        udp_socket(timeout=3) as target, udp_socket(timeout=3) as client,
    ):
        proxy, = available_ports(1, udp=True)
        config = {
            "mixed-port": proxy, "proxies": [definition(relay, "First"), node],
            "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,SS"],
        }
        with running_service(binary, json.dumps(config), proxy, environment=trust):
            wait_for_stream(proxy, ready)
            tcp = stream_probe(proxy, "remote.dialer.test", origin, b"wrapped" * 300)
            request_tcp = relay.requests.get(timeout=2) if tcp else None
            address = socks_address(*target.getsockname())
            peer = round_trip(client, proxy, target, address, address)
            empty_peer = round_trip(client, proxy, target, address, address, payload=b"")
            request_udp = relay.requests.get(timeout=2)
            connect = ("CONNECT", f"ss.dialer.test:{node['port']}")
            return {
                "tcp": tcp, "tcp-via-dialer": request_tcp == connect,
                "uot-same-session": peer == empty_peer, "uot-via-dialer": request_udp == connect,
            }


def exercise_dialer_proxy_ss_udp(binary, reference, running_service, socks_address):
    results = {}
    with stream_origin() as ready:
        for cipher, key in (
            ("aes-128-gcm", PASSWORD),
            ("2022-blake3-aes-128-gcm", password(16, 1)),
            ("2022-blake3-chacha8-poly1305", password(32, 1)),
        ):
            upstream, first, controller, proxy, mixed = available_ports(5, udp=True)
            server = server_config(upstream, {"cipher": cipher, "password": key, "udp": True})
            first_config = {
                "mixed-port": first, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET, "rules": ["MATCH,DIRECT"],
            }
            config = {
                "mixed-port": proxy,
                "proxies": [
                    {"name": "First", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True},
                    base_node(upstream) | {
                        "server": LOOPBACK, "cipher": cipher, "password": key, "udp-over-tcp": False,
                    },
                ],
                "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,SS"],
            }
            with (
                ready_server(reference, running_service, server, mixed, ready),
                running_service(reference, json.dumps(first_config), first),
                running_service(binary, json.dumps(config), proxy),
                udp_socket(timeout=3) as client, udp_socket(timeout=3) as target,
                udp_socket("::1", timeout=3) as target6,
            ):
                wait_for_controller(controller)
                wait_for_stream(first, ready)
                wait_for_stream(proxy, ready)
                address = socks_address(*target.getsockname())
                address6 = socks_address(*target6.getsockname()[:2])
                peer = round_trip(client, proxy, target, address, address)
                same = round_trip(client, proxy, target, address, address, payload=b"") == peer
                ipv6 = round_trip(client, proxy, target6, address6, address6)[0] == "::1"

                def relayed(state):
                    return any(
                        entry["metadata"]["network"] == "udp"
                        and entry["metadata"]["destinationPort"] == str(upstream)
                        for entry in state["connections"] or []
                    )

                wait_snapshot(controller, relayed)
                results[f"dialer-proxy-ss-native-udp-{cipher}"] = {
                    "ipv6": ipv6, "empty-reuses-association": same, "uses-dialer": True,
                }
    return results
