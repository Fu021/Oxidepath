import base64
from contextlib import ExitStack, contextmanager
import json
import socket
import socketserver
from urllib.parse import urlencode

from connection_cases import udp_chain, wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from group_cases import select, selector
from hysteria2_cases import rejects
from proxy_provider_cases import provider_view, wait_for_members
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from ssr_server import ssr_server
from udp_cases import round_trip, udp_socket


PASSWORD = "ssr-password"
TARGET = "target.ssr.invalid"
USERS = {1234: "aes-user-key", 5678: "chain-user-key"}


class GreetingOrigin(socketserver.BaseRequestHandler):
    greeting = b"ssr-greeting"

    def handle(self):
        self.request.settimeout(3)
        try:
            self.request.sendall(self.greeting)
            first = self.request.recv(1)
            if first == b"~":
                # Only return this probe after receiving EOF, so it distinguishes
                # a write-half close from the wrapper closing the entire stream.
                payload = bytearray(first)
                while chunk := self.request.recv(65536):
                    payload.extend(chunk)
                self.request.sendall(payload)
            elif first:
                self.request.sendall(first)
                while chunk := self.request.recv(65536):
                    self.request.sendall(chunk)
        except (ConnectionError, TimeoutError):
            pass


CUSTOM_BODY = "cdn.example.net#Accept: */*\\nX-Test: ssr"

# label, cipher, obfs, obfs-param, protocol, protocol-param
WORKING = (
    *((cipher, cipher, "plain", "", "origin", "") for cipher in (
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
        "chacha20", "chacha20-ietf", "xchacha20", "rc4-md5", "none", "dummy",
    )),
    ("http-simple", "aes-256-cfb", "http_simple", "example.com", "origin", ""),
    ("http-simple-body", "aes-128-ctr", "http_simple", CUSTOM_BODY, "origin", ""),
    ("http-post", "chacha20-ietf", "http_post", "", "origin", ""),
    ("random-head", "rc4-md5", "random_head", "", "origin", ""),
    ("tls-ticket", "aes-256-cfb", "tls1.2_ticket_auth", "example.com", "origin", ""),
    ("tls-fastauth", "aes-128-cfb", "tls1.2_ticket_fastauth", "", "origin", ""),
    ("auth-sha1-v4", "aes-128-ctr", "plain", "", "auth_sha1_v4", ""),
    ("auth-aes128-md5", "aes-128-ctr", "plain", "", "auth_aes128_md5", ""),
    ("auth-aes128-sha1", "aes-256-ctr", "plain", "", "auth_aes128_sha1", ""),
    ("auth-aes128-user", "aes-256-cfb", "plain", "", "auth_aes128_sha1", f"1234:{USERS[1234]}"),
    ("auth-chain-a", "chacha20-ietf", "plain", "", "auth_chain_a", ""),
    ("auth-chain-a-user", "xchacha20", "plain", "", "auth_chain_a", f"5678:{USERS[5678]}"),
    ("auth-chain-b", "aes-128-cfb", "plain", "", "auth_chain_b", ""),
    ("tls-chain-b", "aes-256-ctr", "tls1.2_ticket_auth", "cdn.example.org", "auth_chain_b", ""),
    ("http-aes128-none", "none", "http_simple", "", "auth_aes128_md5", ""),
    ("random-head-chain-a", "chacha20", "random_head", "", "auth_chain_a", ""),
    ("http-post-sha1-v4", "rc4-md5", "http_post", "", "auth_sha1_v4", ""),
)
# label, client options, server options
FAILING = (
    ("wrong-password", {"cipher": "aes-256-cfb", "protocol": "auth_aes128_md5", "password": "other"},
     {"cipher": "aes-256-cfb", "protocol": "auth_aes128_md5"}),
    ("wrong-user-key", {"cipher": "aes-128-ctr", "protocol": "auth_chain_a", "protocol-param": "5678:wrong"},
     {"cipher": "aes-128-ctr", "protocol": "auth_chain_a"}),
    ("protocol-mismatch", {"cipher": "aes-128-ctr", "protocol": "origin"},
     {"cipher": "aes-128-ctr", "protocol": "auth_sha1_v4"}),
    ("tls-wrong-password", {"cipher": "aes-128-ctr", "obfs": "tls1.2_ticket_auth", "password": "other"},
     {"cipher": "aes-128-ctr", "obfs": "tls1.2_ticket_auth"}),
)


def node(name, port, /, **options):
    return {
        "name": name, "type": "ssr", "server": LOOPBACK, "port": port, "password": PASSWORD,
        "cipher": "aes-256-cfb", "obfs": "plain", "protocol": "origin", "udp": True,
    } | options


def summary(server, port):
    """What the server observed of the client's handshakes, without per-run random values."""
    with server.lock:
        connections = [dict(record) for record in server.connections]
        packets = [dict(record) for record in server.packets]
    observed = {"errors": sorted({record["error"] for record in connections if record["error"] and not record["error"].startswith("ConnectionResetError:")})}
    http = [record["http"] for record in connections if "http" in record]
    if http:
        observed["http"] = {
            "methods": sorted({entry["method"] for entry in http}),
            "hosts": sorted({entry["host"].removesuffix(f":{port}") for entry in http}),
            "port": all(entry["host"].endswith(f":{port}") for entry in http),
            "headers": [list(names) for names in sorted({tuple(entry["headers"]) for entry in http})],
            "head-lengths-valid": all(0 < entry["head-length"] <= 110 for entry in http),
            "boundary": sorted({entry.get("boundary") for entry in http}, key=str),
        }
    heads = [record["random-head"] for record in connections if "random-head" in record]
    if heads:
        observed["random-head"] = {
            "checksum": all(entry["checksum"] for entry in heads),
            "lengths-in-range": all(4 <= entry["length"] < 100 for entry in heads),
        }
    tls = [record["tls"] for record in connections if "tls" in record]
    if tls:
        observed["tls"] = {
            "sni": sorted({entry["sni"] for entry in tls}),
            "tickets-in-range": all(entry["ticket"] % 16 == 0 and 128 <= entry["ticket"] <= 384 for entry in tls),
            "extensions": [list(kinds) for kinds in sorted({tuple(entry["extensions"]) for entry in tls})],
        }
    auth = [record["auth"] for record in connections if "auth" in record]
    if auth:
        observed["auth"] = {
            "uids": sorted({entry.get("uid") for entry in auth}, key=str),
            "overheads": sorted({entry["overhead"] for entry in auth if "overhead" in entry}),
        }
        if "connection-id" in auth[0]:
            ids = [entry["connection-id"] for entry in auth]
            observed["auth"] |= {
                "one-client-id": len({entry["client-id"] for entry in auth}) == 1,
                "connection-id-steps": sorted({after - before for before, after in zip(ids, ids[1:])}),
            }
    if packets:
        observed["packets"] = {
            "errors": sorted({record["error"] for record in packets if "error" in record}),
            "uids": sorted({record.get("uid") for record in packets if "error" not in record}, key=str),
        }
    return observed


def exercise_pairs(results, binary, running_service, socks_address):
    with ExitStack() as stack:
        servers = {}
        for label, cipher, obfs, _, protocol, _ in WORKING:
            servers[label] = stack.enter_context(ssr_server(
                cipher, PASSWORD, obfs=obfs, protocol=protocol, users=USERS, hosts={TARGET: LOOPBACK},
            ))
        for label, _, server_options in FAILING:
            options = {"obfs": "plain", "protocol": "origin"} | server_options
            servers[label] = stack.enter_context(ssr_server(
                options.pop("cipher"), PASSWORD, users=USERS, **options,
            ))
        labels = [label for label, *_ in WORKING] + [label for label, *_ in FAILING]
        origins = {
            label: stack.enter_context(stream_origin(handler=GreetingOrigin))
            for label, *_ in WORKING
        } | {label: stack.enter_context(stream_origin()) for label, *_ in FAILING}
        udp_origins = {label: stack.enter_context(udp_socket(timeout=3)) for label, *_ in WORKING}
        origin6 = stack.enter_context(stream_origin("::1"))
        udp6 = stack.enter_context(udp_socket("::1", timeout=3))
        ready = stack.enter_context(stream_origin())
        proxy, controller = available_ports(2)
        proxies = [
            node(label, servers[label][1], cipher=cipher, obfs=obfs, protocol=protocol,
                 **({"obfs-param": obfs_param} if obfs_param else {}),
                 **({"protocol-param": protocol_param} if protocol_param else {}))
            for label, cipher, obfs, obfs_param, protocol, protocol_param in WORKING
        ] + [node(label, servers[label][1], **client_options) for label, client_options, _ in FAILING]
        client = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": proxies,
            "rules": [
                f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                "IP-CIDR6,::1/128,aes-128-ctr,no-resolve",
                *(f"AND,((NETWORK,UDP),(DST-PORT,{udp_origins[label].getsockname()[1]})),{label}"
                  for label, *_ in WORKING),
                *(f"AND,((NETWORK,TCP),(DST-PORT,{origins[label]})),{label}" for label in labels),
                "MATCH,DIRECT",
            ],
        }
        with running_service(binary, json.dumps(client), proxy):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            view = request(controller, "/proxies/auth-chain-a")["body"]
            results["ssr-view"] = {
                field: view.get(field) for field in ("name", "type", "udp", "uot", "xudp", "tfo", "mptcp")
            }
            routes = {}
            for label, *_ in WORKING:
                greeting = GreetingOrigin.greeting
                origin, key = origins[label], f"ssr-{label}-"
                results[key + "tcp"] = [
                    stream_probe(proxy, LOOPBACK, origin, STREAM_PAYLOAD, greeting=greeting),
                    stream_probe(proxy, TARGET, origin, b"ssr-domain", greeting=greeting),
                    stream_probe(proxy, LOOPBACK, origin, b"~ssr-half-close", half_close=True, greeting=greeting),
                ]
                # 每个节点使用独立的源端口，避免复用第一个节点的 UDP 会话。
                sender = stack.enter_context(udp_socket(timeout=3))
                udp_origin = udp_origins[label]
                address = socks_address(*udp_origin.getsockname())
                try:
                    peer = round_trip(sender, proxy, udp_origin, address, address)
                    results[key + "udp"] = {
                        "same-session": round_trip(sender, proxy, udp_origin, address, address, b"again") == peer,
                        "empty": round_trip(sender, proxy, udp_origin, address, address, b"") == peer,
                        "large": round_trip(sender, proxy, udp_origin, address, address, bytes(1200)) == peer,
                    }
                except (TimeoutError, AssertionError):
                    results[key + "udp"] = False
                routes[label] = udp_chain(controller, sender)
                results[key + "wire"] = summary(*servers[label])
            results["ssr-udp-routes"] = routes
            results["ssr-tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"ssr-ipv6")
            sender = stack.enter_context(udp_socket(timeout=3))
            address6 = socks_address(*udp6.getsockname()[:2])
            try:
                results["ssr-udp-ipv6"] = bool(round_trip(sender, proxy, udp6, address6, address6, b"ipv6"))
            except (TimeoutError, AssertionError):
                results["ssr-udp-ipv6"] = False
            for label, *_ in FAILING:
                results[f"ssr-{label}-rejected"] = rejects(proxy, LOOPBACK, origins[label])
                results[f"ssr-{label}-wire"] = summary(*servers[label])


def exercise_ssr_config(binary, check_config):
    results = {}
    for label, options in (
        ("default", {}), ("cipher-none", {"cipher": "none"}), ("cipher-dummy", {"cipher": "dummy"}),
        ("cipher-upper", {"cipher": "AES-128-CTR"}), ("cipher-aead", {"cipher": "aes-128-gcm"}),
        ("cipher-aead-alias", {"cipher": "chacha20-ietf-poly1305"}), ("cipher-invalid", {"cipher": "des-cfb"}),
        ("cipher-missing", {"cipher": None}), ("obfs-missing", {"obfs": None}),
        ("obfs-invalid", {"obfs": "tls1.3_ticket_auth"}), ("obfs-fastauth", {"obfs": "tls1.2_ticket_fastauth"}),
        ("obfs-upper", {"obfs": "HTTP_SIMPLE"}), ("protocol-missing", {"protocol": None}),
        ("protocol-invalid", {"protocol": "auth_chain_c"}),
        ("protocol-param-invalid", {"protocol": "auth_aes128_md5", "protocol-param": "abc:key"}),
        ("password-empty", {"password": ""}), ("port-missing", {"port": None}),
        ("server-missing", {"server": None}), ("server-empty", {"server": ""}),
        ("password-missing", {"password": None}), ("password-numeric", {"password": 1234}),
        ("port-string", {"port": "443"}), ("port-zero", {"port": 0}),
        ("port-large", {"port": 65536}), ("port-negative", {"port": -1}),
        ("port-invalid", {"port": "invalid"}), ("udp-string", {"udp": "true"}),
    ):
        config = {"proxies": [{
            key: value for key, value in node("Check", 443, **options).items() if value is not None
        }]}
        results[f"ssr-config-{label}"] = check_config(binary, json.dumps(config))
    return results


def exercise_ssr(binary, reference, running_service, check_config, socks_address):
    results = exercise_ssr_config(binary, check_config)
    exercise_pairs(results, binary, running_service, socks_address)
    results.update(exercise_ssr_links(binary, running_service, socks_address))
    results.update(exercise_ssr_dialer(binary, reference, running_service, socks_address))
    return results


def exercise_ssr_links(binary, running_service, socks_address):
    def b64(value):
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")

    def link(port, name, password=PASSWORD):
        query = urlencode({
            "remarks": b64(name),
            "obfsparam": b64(CUSTOM_BODY),
            "protoparam": b64(f"1234:{USERS[1234]}"),
            "udpport": "0",
            "uot": "1",
        })
        return "ssr://" + b64(f"{LOOPBACK}:{port}:auth_aes128_sha1:aes-192-cfb:http_simple:{b64(password)}/?{query}")

    results = {}
    with (
        ssr_server("aes-192-cfb", PASSWORD, obfs="http_simple", protocol="auth_aes128_sha1",
                   users=USERS, hosts={TARGET: LOOPBACK}) as (server, upstream),
        stream_origin(handler=GreetingOrigin) as origin,
        stream_origin() as ready,
        ExitStack() as sessions,
        udp_socket(timeout=3) as target,
    ):
        proxy, controller = available_ports(2)
        files = {
            "plain.txt": "\n".join(("ssr://invalid", link(upstream, "SSR 测试"), link(upstream, "SSR 测试", "wrong"))),
            "encoded.txt": base64.b64encode((link(upstream, "Encoded SSR") + "\n").encode()).decode(),
        }
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-providers": {name: {"type": "file", "path": path}
                                for name, path in (("plain", "plain.txt"), ("encoded", "encoded.txt"))},
            "proxy-groups": [selector("Use", [], use=["plain", "encoded"])],
            "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,Use"],
        }
        with running_service(binary, json.dumps(config), proxy, files=files):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            wait_for_members(controller, "Use", ["SSR 测试", "SSR 测试-01", "Encoded SSR"])
            prefix = "ssr-link-"
            address = socks_address(*target.getsockname())
            for provider, name in (("plain", "SSR 测试"), ("encoded", "Encoded SSR")):
                results[prefix + provider + "-inventory"] = provider_view(controller, provider)["proxies"]
                assert select(controller, "Use", name)["status"] == 204
                results[prefix + provider + "-tcp"] = stream_probe(
                    proxy, TARGET, origin, b"ssr-link", greeting=GreetingOrigin.greeting,
                )
                sender = sessions.enter_context(udp_socket(timeout=3))
                results[prefix + provider + "-udp"] = bool(round_trip(sender, proxy, target, address, address))
                results[prefix + provider + "-udp-chain"] = udp_chain(controller, sender)
            observed = summary(server, upstream)
            results[prefix + "params"] = {
                "hosts": observed["http"]["hosts"], "headers": observed["http"]["headers"],
                "user": observed["auth"]["uids"],
            }
            assert select(controller, "Use", "SSR 测试-01")["status"] == 204
            results[prefix + "wrong-password"] = rejects(proxy, LOOPBACK, origin)
    return results


def exercise_ssr_dialer(binary, reference, running_service, socks_address):
    with (
        ssr_server("aes-256-cfb", PASSWORD, obfs="tls1.2_ticket_auth", protocol="auth_chain_b") as (_, upstream),
        stream_origin(handler=GreetingOrigin) as origin,
        stream_origin() as ready,
        udp_socket(timeout=3) as sender,
        udp_socket(timeout=3) as target,
        udp_socket("::1", timeout=3) as target6,
    ):
        first, controller, proxy = available_ports(3, udp=True)
        first_config = {
            "mixed-port": first, "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET, "rules": ["MATCH,DIRECT"],
        }
        config = {
            "mixed-port": proxy,
            "proxies": [
                {"name": "First", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True},
                node("SSR", upstream, obfs="tls1.2_ticket_auth", protocol="auth_chain_b",
                     **{"dialer-proxy": "First"}),
            ],
            "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,SSR"],
        }
        with (
            running_service(reference, json.dumps(first_config), first),
            running_service(binary, json.dumps(config), proxy),
        ):
            wait_for_controller(controller)
            wait_for_stream(first, ready)
            wait_for_stream(proxy, ready)
            with open_http_probe(proxy, origin) as (client, stream):
                greeting = stream.read(len(GreetingOrigin.greeting)) == GreetingOrigin.greeting
                client.sendall(b"ssr-dialer")
                echoed = stream.read(len(b"ssr-dialer")) == b"ssr-dialer"
                tcp = greeting and echoed
                wait_snapshot(controller, lambda state: relayed(state, upstream, "tcp"))
            address = socks_address(*target.getsockname())
            address6 = socks_address(*target6.getsockname()[:2])
            peer = round_trip(sender, proxy, target, address, address)
            empty = round_trip(sender, proxy, target, address, address, b"") == peer
            ipv6 = round_trip(sender, proxy, target6, address6, address6)[0] == "::1"
            wait_snapshot(controller, lambda state: relayed(state, upstream, "udp"))
    return {"ssr-dialer-socks5": {"tcp": tcp, "udp-empty": empty, "udp-ipv6": ipv6}}


def relayed(state, port, network):
    return any(
        entry["metadata"]["network"] == network and entry["metadata"]["destinationPort"] == str(port)
        for entry in state["connections"] or []
    )


@contextmanager
def open_http_probe(proxy, origin):
    with socket.create_connection((LOOPBACK, proxy), timeout=3) as client, client.makefile("rb") as stream:
        client.sendall(f"CONNECT {LOOPBACK}:{origin} HTTP/1.1\r\nHost: {LOOPBACK}:{origin}\r\n\r\n".encode())
        assert stream.readline().split()[1:2] == [b"200"]
        while stream.readline() not in (b"", b"\r\n"):
            pass
        yield client, stream
