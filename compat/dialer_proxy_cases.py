import json
from pathlib import Path
from queue import Empty
import socket
import ssl
from tempfile import TemporaryDirectory

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from health_cases import health_relay
from http_outbound_cases import definition
from outbound_cases import socks_upstream
from reload_cases import available_ports, wait_for_controller
from shadowsocks2022_cases import password
from shadowsocks_cases import PASSWORD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


def exercise_dialer_proxy(binary, running_service, check_config):
    results = {}

    def check(label, proxies, groups=()):
        config = {"proxies": proxies, "proxy-groups": list(groups)}
        results[f"dialer-proxy-config-{label}"] = check_config(binary, json.dumps(config))

    base = {"name": "First", "type": "http", "server": LOOPBACK, "port": 12345}
    second = base | {"name": "Second", "dialer-proxy": "First"}
    check("missing", [base | {"dialer-proxy": "Missing"}])
    check("self", [base | {"dialer-proxy": "First"}])
    check("cycle", [base | {"dialer-proxy": "Second"}, second])
    check("builtin", [base | {"dialer-proxy": "DIRECT"}])
    check("named", [base, second])
    check("group", [base, second | {"dialer-proxy": "Choose"}],
          [{"name": "Choose", "type": "select", "proxies": ["First"]}])
    check("group-option", [base],
          [{"name": "Choose", "type": "select", "proxies": ["First"], "dialer-proxy": "Missing"}])
    check("group-cycle", [base | {"dialer-proxy": "Choose"}],
          [{"name": "Choose", "type": "select", "proxies": ["First"]}])

    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "last-proxy", "subjectAltName=DNS:last.dialer.test\n",
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        results.update(exercise_tcp_chain(binary, running_service, authority[0], tls))
    return results


def exercise_tcp_chain(binary, running_service, ca, tls):
    results = {}
    with (
        health_relay(LOOPBACK) as first, health_relay(LOOPBACK) as middle,
        socks_upstream() as last, socks_upstream(tls_context=tls) as secure, stream_origin() as ready,
    ):
        proxy, controller = available_ports(2, udp=True)
        first_proxy = definition(first, "First")
        middle_proxy = definition(middle, "Middle", server="middle.dialer.test")
        middle_proxy["dialer-proxy"] = "Choose"
        last_proxy = {
            "name": "Last", "type": "socks5", "server": "last.dialer.test",
            "port": last.server_address[1], "dialer-proxy": "Middle",
        }
        secure_proxy = last_proxy | {
            "name": "Secure", "tls": True, "port": secure.server_address[1],
        }
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [first_proxy, middle_proxy, last_proxy, secure_proxy],
            "proxy-groups": [{"name": "Choose", "type": "select", "proxies": ["First", "REJECT"]}],
            "rules": [f"DST-PORT,{ready},DIRECT", "DOMAIN,secure.dialer.test,Secure", "MATCH,Last"],
        }
        with running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(ca)}):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            result = stream_probe(proxy, "payload.dialer.test", 12345, b"forwarded")
            first_request = first.requests.get(timeout=2) if result else None
            middle_request = middle.requests.get(timeout=2) if result else None
            last_request = last.requests.get(timeout=2) if result else None
            results["dialer-proxy-tcp-chain"] = {
                "payload": result,
                "first": first_request == ("CONNECT", f"middle.dialer.test:{middle.server_address[1]}"),
                "middle": middle_request == ("CONNECT", f"last.dialer.test:{last.server_address[1]}"),
                "last": list(last_request[2:]) if last_request else None,
                "controller-middle": request(controller, "/proxies/Middle")["body"].get("dialer-proxy"),
                "controller-last": request(controller, "/proxies/Last")["body"].get("dialer-proxy"),
            }
            forwarded = stream_probe(proxy, "secure.dialer.test", 12345, b"secured")
            if forwarded:
                first.requests.get(timeout=2)
                middle_target = middle.requests.get(timeout=2)
                secure_request = secure.requests.get(timeout=2)
            else:
                middle_target = secure_request = None
            results["dialer-proxy-tls-chain"] = {
                "forwarded": forwarded,
                "connect": middle_target == ("CONNECT", f"last.dialer.test:{secure.server_address[1]}"),
                "socks": list(secure_request[2:]) if secure_request else None,
            }
            status = request(controller, "/proxies/Choose", "PUT", value={"name": "REJECT"})["status"]
            try:
                forwarded = stream_probe(proxy, "payload.dialer.test", 12345, b"blocked", timeout=2)
            except (ConnectionError, TimeoutError):
                forwarded = False
            results["dialer-proxy-switch-group"] = {
                "status": status, "forwarded": forwarded,
                "entered-first-relay": not first.requests.empty(),
            }
            status = request(controller, "/proxies/Choose", "PUT", value={"name": "First"})["status"]
            results["dialer-proxy-restore-group"] = {
                "status": status,
                "forwarded": stream_probe(proxy, "payload.dialer.test", 12345, b"resumed"),
            }
    return results


def exercise_dialer_proxy_udp(binary, reference, running_service, socks_address):
    results = {}
    with udp_socket(timeout=2) as relay, socks_upstream(udp_relay=relay) as upstream, stream_origin() as ready:
        upstream.relay_address = LOOPBACK
        for label, rules in (("forward", ["MATCH,DIRECT"]), ("blocked", ["NETWORK,UDP,REJECT", "MATCH,DIRECT"])):
            first, controller, proxy, local_controller = available_ports(4, udp=True)
            first_config = {
                "mixed-port": first, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET, "rules": rules,
            }
            proxies = [
                {"name": "First", "type": "socks5", "server": LOOPBACK, "port": first, "udp": True},
                {
                    "name": "Last", "type": "socks5", "server": LOOPBACK,
                    "port": upstream.server_address[1], "udp": True, "dialer-proxy": "First",
                },
            ]
            config = {
                "mixed-port": proxy, "proxies": proxies, "secret": SECRET,
                "external-controller": f"{LOOPBACK}:{local_controller}",
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
            }
            with (
                running_service(reference, json.dumps(first_config), first),
                running_service(binary, json.dumps(config), proxy),
                udp_socket(timeout=2) as client,
            ):
                wait_for_controller(controller)
                wait_for_controller(local_controller)
                wait_for_stream(first, ready)
                wait_for_stream(proxy, ready)
                before = request(local_controller, "/connections")["body"]
                datagrams = []
                for host, payload in ((LOOPBACK, b"first"), ("::1", b""), (LOOPBACK, b"again")):
                    packet = b"\0\0\0" + socks_address(host, 12345) + payload
                    client.sendto(packet, (LOOPBACK, proxy))
                    try:
                        forwarded, peer = relay.recvfrom(65535)
                    except TimeoutError:
                        break
                    relay.sendto(forwarded, peer)
                    returned, source = client.recvfrom(65535)
                    datagrams.append(forwarded == returned == packet and source == (LOOPBACK, proxy))
                try:
                    upstream.requests.get(timeout=2)
                    upstream.associations.get(timeout=2)
                    associated = True
                except Empty:
                    associated = False
                first_udp = False
                if datagrams:
                    def udp_connections(snapshot):
                        return [
                            entry for entry in snapshot["connections"] or []
                            if entry["metadata"]["network"] == "udp"
                            and entry["metadata"]["destinationPort"] == str(relay.getsockname()[1])
                        ]
                    first_udp = bool(udp_connections(wait_snapshot(controller, udp_connections)))
                results[f"dialer-proxy-udp-{label}"] = {
                    "control-reached": associated, "datagrams": datagrams, "via-dialer": first_udp,
                }
                if datagrams and label == "forward":
                    results["dialer-proxy-udp-tracking"] = observe_udp_tracking(
                        local_controller, relay.getsockname()[1], before,
                    )
    return results


def observe_udp_tracking(controller, relay_port, before):
    def inner_udp(snapshot):
        return [
            entry for entry in snapshot["connections"] or []
            if entry["metadata"]["network"] == "udp" and entry["metadata"]["type"] == "Inner"
        ]

    body = wait_snapshot(controller, inner_udp)
    (entry,) = inner_udp(body)
    fields = entry["metadata"] | {
        "destinationPort": entry["metadata"]["destinationPort"] == str(relay_port),
    }
    status = request(controller, "/connections/" + entry["id"], "DELETE")["status"]
    wait_snapshot(controller, lambda state: not any(
        item["metadata"]["network"] == "udp" for item in state["connections"] or []
    ))
    return {
        "chains": entry["chains"], "metadata": fields,
        "upload": entry["upload"], "download": entry["download"], "close": status,
        "global-upload": body["uploadTotal"] - before["uploadTotal"],
        "global-download": body["downloadTotal"] - before["downloadTotal"],
    }


def exercise_dialer_proxy_metadata(binary, running_service):
    with (
        health_relay(LOOPBACK) as first, health_relay(LOOPBACK) as middle,
        socks_upstream() as last, stream_origin() as ready,
    ):
        proxy, controller = available_ports(2, udp=True)
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": [
                definition(first, "First"),
                definition(middle, "Middle", server="middle.dialer.test") | {"dialer-proxy": "Choose"},
                {
                    "name": "Last", "type": "socks5", "server": "last.dialer.test",
                    "port": last.server_address[1], "dialer-proxy": "Middle",
                },
            ],
            "proxy-groups": [{"name": "Choose", "type": "select", "proxies": ["First"]}],
            "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Last"],
        }
        with running_service(binary, json.dumps(config), proxy):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            before = request(controller, "/connections")["body"]
            with socket.create_connection((LOOPBACK, proxy), 3) as client, client.makefile("rb") as stream:
                client.sendall(
                    b"CONNECT payload.dialer.test:12345 HTTP/1.1\r\n"
                    b"Host: payload.dialer.test:12345\r\n\r\n"
                )
                assert stream.readline().split()[1:2] == [b"200"]
                while stream.readline() not in (b"", b"\r\n"):
                    pass
                client.sendall(b"metadata")
                assert stream.read(8) == b"metadata"

                def connections(state):
                    return [
                        entry for entry in state["connections"] or []
                        if entry["metadata"]["host"].endswith(".dialer.test")
                    ]

                body = wait_snapshot(controller, lambda state: len(connections(state)) == 3)
                entries = sorted(connections(body), key=lambda entry: entry["metadata"]["host"])
                metadata = []
                for entry in entries:
                    fields = entry["metadata"]
                    metadata.append({
                        "chains": entry["chains"], "providerChains": entry["providerChains"], "rule": entry["rule"],
                        "upload": entry["upload"], "download": entry["download"],
                        "metadata": {
                            key: value for key, value in fields.items()
                            if key not in ("destinationPort", "uid", "process", "processPath")
                        } | {
                            "sourcePort": fields["sourcePort"] if fields["type"] == "Inner"
                            else fields["sourcePort"] == str(client.getsockname()[1]),
                            "inboundPort": fields["inboundPort"] if fields["type"] == "Inner"
                            else fields["inboundPort"] == str(proxy),
                        },
                    })
                inner = next(entry for entry in entries if entry["metadata"]["host"] == "middle.dialer.test")
                closed = request(controller, "/connections/" + inner["id"], "DELETE")["status"]
                wait_snapshot(controller, lambda state: not connections(state))
                return {"dialer-proxy-tracking": {
                    "connections": metadata, "close": closed,
                    "global-upload": body["uploadTotal"] - before["uploadTotal"],
                    "global-download": body["downloadTotal"] - before["downloadTotal"],
                }}


def exercise_dialer_provider(binary, running_service):
    results = {}
    with health_relay() as first, health_relay() as second, socks_upstream() as last, stream_origin() as ready:
        subscribed = {"name": "Provided", "type": "socks5", "server": LOOPBACK, "port": last.server_address[1]}
        for label, vehicle, node_dialer, options in (
            ("node", "inline", "First", {}),
            ("provider", "inline", "Missing", {"dialer-proxy": "First"}),
            ("override", "file", "Missing", {"dialer-proxy": "First", "override": {"dialer-proxy": "Second"}}),
            ("override-empty", "file", "Second", {"dialer-proxy": "First", "override": {"dialer-proxy": ""}}),
            ("missing", "inline", "", {"dialer-proxy": "Missing"}),
        ):
            proxy, controller = available_ports(2, udp=True)
            payload = [subscribed | {"dialer-proxy": node_dialer}]
            provider = {"type": vehicle} | options
            files = None
            if vehicle == "file":
                provider["path"] = "nodes.yaml"
                files = {"nodes.yaml": json.dumps({"proxies": payload})}
            else:
                provider["payload"] = payload
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [definition(first, "First"), definition(second, "Second")],
                "proxy-providers": {"Nodes": provider},
                "proxy-groups": [{"name": "Choose", "type": "select", "use": ["Nodes"]}],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Choose"],
            }
            with running_service(binary, json.dumps(config), proxy, files=files):
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                try:
                    forwarded = stream_probe(proxy, "payload.dialer.test", 12345, b"provider", timeout=2)
                except (ConnectionError, TimeoutError):
                    forwarded = False
                listing = request(controller, "/providers/proxies/Nodes/Provided")
                results[f"dialer-proxy-provider-{label}"] = {
                    "forwarded": forwarded,
                    "dialer": listing["body"].get("dialer-proxy"),
                    "first": not first.requests.empty(),
                    "second": not second.requests.empty(),
                }
                for relay in (first, second):
                    while not relay.requests.empty():
                        relay.requests.get_nowait()
    return results


def exercise_dialer_proxy_shadowsocks(binary, reference, running_service, socks_address):
    results = {}
    for cipher, key in (("aes-128-gcm", PASSWORD), ("2022-blake3-aes-128-gcm", password(16, 1))):
        for plugin in ("", "http", "tls"):
            with (
                stream_origin() as origin, stream_origin() as ready, health_relay(LOOPBACK) as relay,
                udp_socket(timeout=3) as target, udp_socket(timeout=3) as client,
            ):
                upstream, proxy, controller = available_ports(3, udp=True)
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
                    "proxies": [definition(relay, "First"), node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,SS"],
                }
                server = {
                    "listeners": [listener], "hosts": {"remote.dialer.test": LOOPBACK},
                    "rules": ["MATCH,DIRECT"],
                }
                with (
                    running_service(reference, json.dumps(server), upstream),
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
