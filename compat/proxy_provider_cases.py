import base64
import hashlib
import json
from pathlib import Path
import ssl
import tempfile
from threading import Event
import time
from urllib.parse import quote

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from group_cases import group_view, select, selector
from http_inbound_cases import forward_relay
from http_outbound_cases import PREFACE, http_upstream
from hysteria2_cases import rejects
from hysteria2_handshake_cases import BASE, SNI, auth_capture, next_auth, start_connect
from outbound_cases import socks_upstream
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import requests_for, rule_origin, set_response
from shadowsocks_cases import CIPHERS, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import PASSWORD as TROJAN_PASSWORD, SERVER_NAME as TROJAN_NAME
from tuic_cases import UUID as TUIC_UUID
from udp_cases import round_trip, udp_socket
from vless_cases import UUID
from vless_xhttp_h3_cases import forwarder
from vless_xhttp_cases import HttpTap, PATH as XHTTP_PATH, SERVER_ENV
from vmess_cases import UUID as VMESS_UUID


PAYLOAD = b"oxidepath\x00\xff\r\n"


def proxy_definition(name, upstream, **options):
    return {
        "name": name, "type": "socks5", "server": LOOPBACK, "port": upstream.server_address[1],
    } | options


def proxy_file(*definitions):
    return f"proxies: {json.dumps(definitions, ensure_ascii=False)}\n"


def provider_view(port, name):
    response = request(port, f"/providers/proxies/{quote(name, safe='')}")
    assert response["status"] == 200, response
    provider = response["body"]
    return {
        **{field: provider[field] for field in ("name", "vehicleType", "type", "testUrl", "expectedStatus")},
        "proxies": [[entry["name"], entry["provider-name"], entry["type"]] for entry in provider["proxies"]],
        "updated": provider["updatedAt"] != "0001-01-01T00:00:00Z",
    }


def wait_for_members(controller, group, members):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        observed = group_view(controller, group)
        if observed["all"] == members:
            return observed["now"]
        time.sleep(0.03)
    raise AssertionError(f"Group {group!r} did not converge: {observed}")


def exercise_proxy_provider_links(binary, running_service, echo_origin, wait_for_forwarding):
    credentials = b"relay:fixture"
    encoded_auth = base64.b64encode(credentials).decode()
    auth_header = f"Basic {encoded_auth}"
    ss_cipher = CIPHERS[0]
    ss_credentials = f"{ss_cipher}:fixture"
    ss_auth = base64.urlsafe_b64encode(ss_credentials.encode()).decode().rstrip("=")
    legacy_ss = base64.b64encode(f"{ss_credentials}@{LOOPBACK}:31000".encode()).decode().rstrip("=")
    with (
        socks_upstream(tuple(credentials.split(b":", 1))) as socks,
        http_upstream() as http, echo_origin() as ready, rule_origin() as remote,
    ):
        proxy, controller = available_ports(2)
        socks_port, http_port, ready_port = (server.server_address[1] for server in (socks, http, ready))
        local = "\r\n".join([
            f"socks5://{encoded_auth}@{LOOPBACK}:{socks_port}#Linked%20SOCKS",
            f"SOCKS5H://{credentials.decode()}@{LOOPBACK}:{socks_port}#Linked%20SOCKS",
            f"ss://{ss_auth}@{LOOPBACK}:31001/?uot=1#SIP002",
            f"ss://{legacy_ss}#Legacy",
            f"ss://{ss_credentials}@{LOOPBACK}:31002#Clear",
            "anytls://any-password@127.0.0.1:31003/?insecure=1#Any%20TLS",
            "socks://127.0.0.1:31004",
            "not a valid link ",
        ]) + "\r\n"
        http_link = f"http://{encoded_auth}@{LOOPBACK}:{http_port}#Linked%20HTTP"
        remote_body = base64.b64encode((http_link + "\nhttps://127.0.0.1:31005#HTTPS\n").encode()).decode()
        refresh_body = base64.b64encode((http_link.replace("Linked", "Refreshed") + "\n").encode()).decode().rstrip("=")
        set_response(remote, "/links", remote_body, '"first"')
        settings = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-providers": {
                "local": {"type": "file", "path": "local.txt"},
                "remote": {"type": "http", "url": f"http://{LOOPBACK}:{remote.server_address[1]}/links",
                           "path": "remote.txt", "proxy": "DIRECT"},
            },
            "proxy-groups": [selector("Use", [], use=["local", "remote"])],
            "rules": [f"DST-PORT,{ready_port},DIRECT", "MATCH,Use"],
        }
        with running_service(binary, json.dumps(settings), proxy, files={"local.txt": local}) as directory:
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            result = {
                "proxy-provider-links-local": provider_view(controller, "local"),
                "proxy-provider-links-base64": provider_view(controller, "remote"),
                "proxy-provider-links-initial-cache": (directory / "remote.txt").read_text() == remote_body,
            }
            assert select(controller, "Use", "Linked SOCKS")["status"] == 204
            result["proxy-provider-links-socks-forward"] = stream_probe(proxy, "links.test", 443, PAYLOAD)
            result["proxy-provider-links-socks-auth"] = socks.requests.get(timeout=TIMEOUT)[1]
            assert select(controller, "Use", "Linked HTTP")["status"] == 204
            result["proxy-provider-links-http-forward"] = stream_probe(proxy, "links.test", 443, PAYLOAD, greeting=PREFACE)
            result["proxy-provider-links-http-auth"] = http.requests.get(timeout=TIMEOUT)["headers"].get(
                "Proxy-Authorization",
            ) == auth_header

            set_response(remote, "/links", refresh_body, '"second"')
            result["proxy-provider-links-refresh"] = request(controller, "/providers/proxies/remote", "PUT")
            result["proxy-provider-links-refreshed"] = provider_view(controller, "remote")
            set_response(remote, "/links", "garbage\n", '"bad"')
            result["proxy-provider-links-invalid-status"] = request(controller, "/providers/proxies/remote", "PUT")["status"]
            result["proxy-provider-links-retained-cache"] = (directory / "remote.txt").read_text() == refresh_body
            result["proxy-provider-links-retained-provider"] = provider_view(controller, "remote")
    return result


def exercise_trojan_provider_links(binary, reference, running_service, socks_address):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "trojan-link",
            f"subjectAltName=DNS:{TROJAN_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        for transport, parameters, upstream_options in (
            ("tcp", "alpn=h2,http%2F1.1", {}),
            ("ws", "path=%2Fsubscribe", {"ws-path": "/subscribe"}),
            ("httpupgrade", "path=%2Fsubscribe", {"ws-path": "/subscribe"}),
            ("grpc", "serviceName=%2Fcustom%2Ftunnel", {"grpc-service-name": "/custom/tunnel"}),
        ):
            upstream, proxy, controller = available_ports(3, udp=True)
            listener = {
                "name": "Trojan", "type": "trojan", "listen": LOOPBACK, "port": upstream,
                "users": [{"username": "fixture", "password": TROJAN_PASSWORD}],
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            } | upstream_options
            link = (
                f"trojan://{quote(TROJAN_PASSWORD, safe='')}@{LOOPBACK}:{upstream}"
                f"?allowInsecure=True&sni={TROJAN_NAME}&type={transport}&{parameters}#Trojan%20Link\n"
            )
            if transport != "tcp":
                link = base64.b64encode(link.encode()).decode()
            settings = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxy-providers": {"links": {"type": "file", "path": "trojan.txt"}},
                "proxy-groups": [selector("Use", [], use=["links"])],
                "rules": ["MATCH,Use"],
            }
            with (
                running_service(reference, json.dumps({"listeners": [listener], "rules": ["MATCH,DIRECT"]}), upstream),
                running_service(binary, json.dumps(settings), proxy, files={"trojan.txt": link}),
                udp_socket(timeout=TIMEOUT) as sender,
                udp_socket(timeout=TIMEOUT) as target,
            ):
                wait_for_controller(controller)
                wait_for_members(controller, "Use", ["Trojan Link"])
                wait_for_stream(proxy, origin)
                prefix = f"proxy-provider-trojan-link-{transport}"
                results[f"{prefix}-inventory"] = provider_view(controller, "links")["proxies"]
                results[f"{prefix}-tcp"] = stream_probe(proxy, LOOPBACK, origin, PAYLOAD)
                address = socks_address(*target.getsockname())
                peer = round_trip(sender, proxy, target, address, address)
                results[f"{prefix}-udp"] = round_trip(sender, proxy, target, address, address, b"") == peer
    return results


def exercise_hysteria2_provider_links(binary, reference, running_service, socks_address):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        sni = "hy2-link.test"
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "hy2-link",
            f"subjectAltName=DNS:{sni}\nextendedKeyUsage=serverAuth\n",
        )
        pem = certificate.read_text()
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        upstream, obfuscated, ipv6, ready, proxy, controller = available_ports(6, udp=True, dualstack=True)
        auth = "%66ixture%40user:pass%2fword"
        obfs_password = "salty+fixture"
        base_listener = {
            # Since v1.19.35 the link's user info is percent-decoded.
            "type": "hysteria2", "users": {"fixture": "fixture@user:pass/word"},
            "certificate": pem, "private-key": key.read_text(),
        }
        server = {
            "mixed-port": ready,
            "listeners": [
                base_listener | {"name": "Plain", "listen": LOOPBACK, "port": upstream},
                base_listener | {
                    "name": "Obfuscated", "listen": LOOPBACK, "port": obfuscated,
                    "obfs": "salamander", "obfs-password": obfs_password,
                },
                base_listener | {"name": "IPv6", "listen": "::1", "port": ipv6},
            ],
            "rules": ["MATCH,DIRECT"],
        }
        base_query = f"sni={sni}&alpn=h3&insecure=True&pinSHA256={pin}"
        plain = f"hysteria2://{auth}@{LOOPBACK}:{upstream}/?{base_query}"
        alias = (
            f"hy2://{auth}@{LOOPBACK}:{obfuscated}-{obfuscated},{obfuscated}/?{base_query}"
            f"&obfs=salamander&obfs-password={quote(obfs_password, safe='')}&up=10%20Mbps&down=12%20Mbps"
        )
        files = {
            "plain.txt": "\n".join([
                f"{plain}#Pinned%20Link",
                f"{plain.replace(pin, '0' * 64)}#Bad%20Pin",
                f"hy2://{auth}@{LOOPBACK}#Default%20Port",
                f"hysteria2://{auth}@[::1]:{ipv6}/?{base_query}#IPv6%20Link",
                f"hysteria2://{auth}@[::1]:{ipv6}-{ipv6},{ipv6}/?{base_query}#IPv6%20Hop",
                f"hy2://%zz@{LOOPBACK}:{upstream}/?{base_query}#Bad%20Escape",
            ]),
            "encoded.txt": base64.b64encode(f"{alias}#Salamander%20Link\n".encode()).decode(),
        }
        client = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-providers": {
                "plain": {"type": "file", "path": "plain.txt"},
                "encoded": {"type": "file", "path": "encoded.txt"},
            },
            "proxy-groups": [selector("Use", [], use=["plain", "encoded"])],
            "rules": ["MATCH,Use"],
        }
        with (
            running_service(reference, json.dumps(server), ready),
            running_service(binary, json.dumps(client), proxy, files=files),
        ):
            wait_for_controller(controller)
            wait_for_members(controller, "Use", [
                "Pinned Link", "Bad Pin", "Default Port", "IPv6 Link", "IPv6 Hop", "Salamander Link",
            ])
            prefix = "proxy-provider-hysteria2-link"
            for provider in ("plain", "encoded"):
                results[f"{prefix}-{provider}-inventory"] = provider_view(controller, provider)["proxies"]
            for label, name in (
                ("pinned", "Pinned Link"), ("ipv6", "IPv6 Link"), ("ipv6-hop", "IPv6 Hop"),
                ("salamander", "Salamander Link"),
            ):
                assert select(controller, "Use", name)["status"] == 204
                wait_for_stream(proxy, origin)
                results[f"{prefix}-{label}-tcp"] = stream_probe(proxy, LOOPBACK, origin, PAYLOAD)
                with udp_socket(timeout=TIMEOUT) as sender, udp_socket(timeout=TIMEOUT) as target:
                    address = socks_address(*target.getsockname())
                    peer = round_trip(sender, proxy, target, address, address)
                    results[f"{prefix}-{label}-udp"] = round_trip(sender, proxy, target, address, address, b"") == peer
            assert select(controller, "Use", "Bad Pin")["status"] == 204
            results[f"{prefix}-bad-pin"] = rejects(proxy, LOOPBACK, origin)
    return results


def exercise_vless_provider_links(binary, reference, running_service, socks_address):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        sni = "vless-link.test"
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-link",
            f"subjectAltName=DNS:{sni}\nextendedKeyUsage=serverAuth\n",
        )
        pem = certificate.read_text()
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        extra = {
            "xPaddingBytes": "64", "xPaddingObfsMode": True,
            "xPaddingPlacement": "header", "xPaddingHeader": "X-Pad",
            "sessionIDPlacement": "header", "sessionIDKey": "X-Flow-ID",
            "sessionIDTable": "Base62", "sessionIDLength": 20,
            "seqPlacement": "header", "seqKey": "X-Order",
            "uplinkDataPlacement": "header", "uplinkDataKey": "X-Blob",
            "uplinkChunkSize": 256, "uplinkHTTPMethod": "PUT",
            "scMaxEachPostBytes": 1024, "scMinPostsIntervalMs": 1,
            "xmux": {"maxConnections": 2, "hMaxRequestTimes": "8-16"},
        }
        layout = {
            "mode": "packet-up", "path": "/link", "host": sni, "x-padding-bytes": "64",
            "x-padding-obfs-mode": True, "x-padding-placement": "header", "x-padding-header": "X-Pad",
            "session-placement": "header", "session-key": "X-Flow-ID",
            "session-table": "Base62", "session-length": "20",
            "seq-placement": "header", "seq-key": "X-Order",
            "uplink-data-placement": "header", "uplink-data-key": "X-Blob",
            "uplink-chunk-size": 256, "uplink-http-method": "PUT",
        }
        for label, query, upstream_options, encoded in (
            ("tcp", "type=tcp&packetEncoding=none", {}, False),
            ("ws", "type=ws&path=%2Flink&host=vless-link.test&ed=2048", {"ws-path": "/link"}, True),
            ("upgrade", "type=httpupgrade&path=%2Flink&ed=1024", {"ws-path": "/link"}, False),
            ("grpc", "type=grpc&serviceName=%2Flink%2Ftunnel&packetEncoding=packet",
             {"grpc-service-name": "/link/tunnel"}, True),
            ("xhttp", "type=xhttp&path=%2Flink&host=vless-link.test&mode=stream-one", {
                "xhttp-config": {"mode": "auto", "path": "/link", "host": sni},
            }, True),
            ("xhttp-extra",
             f"type=xhttp&path=%2Flink&host={sni}&mode=packet-up&extra={quote(json.dumps(extra), safe='')}",
             {"xhttp-config": layout}, True),
        ):
            upstream, proxy, controller = available_ports(3, udp=True, dualstack=True)
            server = {
                "listeners": [{
                    "name": "VLESS", "type": "vless", "listen": LOOPBACK, "port": upstream,
                    "users": [{"username": "fixture", "uuid": UUID}],
                    "certificate": pem, "private-key": key.read_text(),
                } | upstream_options],
                "rules": ["MATCH,DIRECT"],
            }
            endpoint = f"{LOOPBACK}:{upstream}"
            if label == "tcp":
                endpoint = base64.b64encode(endpoint.encode()).decode()
            link = (
                f"vless://{UUID}@{endpoint}"
                f"?security=tls&sni={sni}&fp=chrome&alpn=h2,http%2F1.1&pcs={pin}"
                f"&encryption=none&{query}#VLESS%20Link\n"
            )
            if label == "upgrade":
                link += link.replace("ed=1024", "ed=invalid").replace("VLESS%20Link", "Invalid")
            if encoded:
                link = base64.b64encode(link.encode()).decode()
            client = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxy-providers": {"links": {"type": "file", "path": "vless.txt"}},
                "proxy-groups": [selector("Use", [], use=["links"])],
                "rules": ["MATCH,Use"],
            }
            with (
                running_service(reference, json.dumps(server), upstream),
                running_service(binary, json.dumps(client), proxy, files={"vless.txt": link}),
                udp_socket(timeout=TIMEOUT) as sender,
                udp_socket(timeout=TIMEOUT) as target,
            ):
                wait_for_controller(controller)
                wait_for_members(controller, "Use", ["VLESS Link"])
                wait_for_stream(proxy, origin)
                prefix = f"proxy-provider-vless-link-{label}"
                results[f"{prefix}-inventory"] = provider_view(controller, "links")["proxies"]
                results[f"{prefix}-tcp"] = stream_probe(proxy, LOOPBACK, origin, PAYLOAD)
                address = socks_address(*target.getsockname())
                peer = round_trip(sender, proxy, target, address, address)
                results[f"{prefix}-udp"] = round_trip(sender, proxy, target, address, address, PAYLOAD) == peer
    return results


def exercise_vmess_provider_links(binary, reference, running_service, socks_address):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as origin:
        directory = Path(temporary)
        sni = "vmess-link.test"
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vmess-link",
            f"subjectAltName=DNS:{sni}\nextendedKeyUsage=serverAuth\n",
        )
        pem = certificate.read_text()
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        for label, options, listener_options in (
            ("legacy", {"net": "tcp", "aid": "4", "scy": "chacha20-poly1305"}, {}),
            ("ws", {"net": "ws", "path": "/link?ed=2048&version=2", "host": sni}, {"ws-path": "/link"}),
            ("upgrade", {"net": "httpupgrade", "path": "/link?ed=1024"}, {"ws-path": "/link"}),
            ("grpc-aead", None, {"grpc-service-name": "/link/tunnel"}),
        ):
            upstream, proxy, controller = available_ports(3, udp=True, dualstack=True)
            server = {
                "listeners": [{
                    "name": "VMess", "type": "vmess", "listen": LOOPBACK, "port": upstream,
                    "users": [{
                        "username": "fixture", "uuid": VMESS_UUID, "alterId": 4 if label == "legacy" else 0,
                    }],
                    "certificate": pem, "private-key": key.read_text(),
                } | listener_options],
                "rules": ["MATCH,DIRECT"],
            }
            if options is None:
                link = (
                    f"vmess://{VMESS_UUID}@{LOOPBACK}:{upstream}"
                    f"?security=tls&sni={sni}&pcs={pin}&fp=chrome&alpn=h2"
                    "&type=grpc&serviceName=%2Flink%2Ftunnel&encryption=chacha20-poly1305"
                    "&packetEncoding=packet#Linked%20VMess\n"
                )
            else:
                document = {
                    "v": "2", "ps": "Linked VMess", "add": LOOPBACK, "port": str(upstream),
                    "id": VMESS_UUID, "tls": "tls", "sni": sni, "alpn": "http/1.1",
                } | options
                payload = base64.b64encode(json.dumps(document).encode()).decode().rstrip("=")
                link = f"vmess://{payload}\n"
            if label in ("ws", "grpc-aead"):
                link = base64.b64encode(link.encode()).decode()
            client = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxy-providers": {"links": {"type": "file", "path": "vmess.txt"}},
                "proxy-groups": [selector("Use", [], use=["links"])],
                "rules": ["MATCH,Use"],
            }
            with (
                running_service(reference, json.dumps(server), upstream),
                running_service(
                    binary, json.dumps(client), proxy, files={"vmess.txt": link},
                    environment={"SSL_CERT_FILE": str(authority[0])},
                ),
                udp_socket(timeout=TIMEOUT) as sender,
                udp_socket(timeout=TIMEOUT) as target,
            ):
                wait_for_controller(controller)
                wait_for_members(controller, "Use", ["Linked VMess"])
                wait_for_stream(proxy, origin)
                prefix = f"proxy-provider-vmess-link-{label}"
                results[f"{prefix}-inventory"] = provider_view(controller, "links")["proxies"]
                results[f"{prefix}-tcp"] = stream_probe(proxy, LOOPBACK, origin, PAYLOAD)
                address = socks_address(*target.getsockname())
                peer = round_trip(sender, proxy, target, address, address)
                results[f"{prefix}-udp"] = round_trip(sender, proxy, target, address, address, PAYLOAD) == peer
    return results


def exercise_xhttp_provider_download(binary, reference, running_service, socks_address):
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        forward_relay(HttpTap) as upload, forward_relay(HttpTap) as download,
    ):
        directory = Path(temporary)
        sni = "vless-split-link.test"
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "vless-split-link",
            f"subjectAltName=DNS:{sni}\nextendedKeyUsage=serverAuth\n",
        )
        upstream, proxy, controller = available_ports(3, udp=True)
        for relay in (upload, download):
            relay.upstream = upstream
            relay.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            relay.tls_context.load_cert_chain(certificate, key)
            relay.tls_context.set_alpn_protocols(["http/1.1"])
            relay.inspect = "x-split-test"
        extra = {
            "headers": {"X-Split-Test": "upload"}, "xPaddingBytes": "32",
            "scMinPostsIntervalMs": 1, "xmux": {"maxConnections": "2"},
            "downloadSettings": {
                "address": LOOPBACK, "port": download.server_address[1], "security": "tls",
                "tlsSettings": {"serverName": sni, "alpn": ["http/1.1"]},
                "xhttpSettings": {
                    "path": XHTTP_PATH, "host": "download.test", "headers": {"X-Split-Test": "download"},
                    "extra": {"xmux": {"maxConnections": 2}},
                },
            },
        }
        link = (
            f"vless://{UUID}@{LOOPBACK}:{upload.server_address[1]}"
            f"?security=tls&sni={sni}&alpn=http%2F1.1&type=xhttp&mode=stream-up"
            f"&path={quote(XHTTP_PATH, safe='')}&host=upload.test"
            f"&extra={quote(json.dumps(extra), safe='')}#Split%20Link\n"
        )
        server = {
            "listeners": [{
                "name": "VLESS", "type": "vless", "listen": LOOPBACK, "port": upstream,
                "users": [{"uuid": UUID}], "allow-insecure": True,
                "xhttp-config": {"mode": "auto", "path": XHTTP_PATH, "x-padding-bytes": "32"},
            }],
            "rules": ["MATCH,DIRECT"],
        }
        client = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-providers": {"links": {"type": "file", "path": "xhttp.txt"}},
            "proxy-groups": [selector("Use", [], use=["links"])],
            "rules": ["MATCH,Use"],
        }
        with (
            running_service(reference, json.dumps(server), upstream, environment=SERVER_ENV),
            running_service(
                binary, json.dumps(client), proxy, files={"xhttp.txt": link},
                environment={"SSL_CERT_FILE": str(authority[0])},
            ),
        ):
            wait_for_controller(controller)
            wait_for_members(controller, "Use", ["Split Link"])
            wait_for_stream(proxy, origin)
            result = {"proxy-provider-xhttp-download-tcp": stream_probe(proxy, LOOPBACK, origin, PAYLOAD)}
            result["proxy-provider-xhttp-download-wires"] = [
                [record[name] for name in ("method", "host", "header", "tls")]
                for record in (upload.requests.get(timeout=TIMEOUT), download.requests.get(timeout=TIMEOUT))
            ]
            with udp_socket(timeout=TIMEOUT) as sender, udp_socket(timeout=TIMEOUT) as target:
                address = socks_address(*target.getsockname())
                round_trip(sender, proxy, target, address, address)
            result["proxy-provider-xhttp-download-udp"] = True
    return result


def exercise_tuic_provider_links(binary, reference, running_service, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        udp_socket(timeout=TIMEOUT) as first, udp_socket("::1", timeout=TIMEOUT) as second,
    ):
        directory = Path(temporary)
        sni = "tuic-link.test"
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "tuic-link",
            f"subjectAltName=DNS:{sni},IP:{LOOPBACK}\nextendedKeyUsage=serverAuth\n",
        )
        password = "fixture@tunnel:pass/+"
        upstream, ready, proxy, controller = available_ports(4, udp=True, dualstack=True)
        server = {
            "mixed-port": ready,
            "listeners": [{
                "name": "TUIC", "type": "tuic", "listen": LOOPBACK, "port": upstream,
                "users": {TUIC_UUID: password},
                "certificate": certificate.read_text(), "private-key": key.read_text(),
            }],
            "rules": ["MATCH,DIRECT"],
        }
        client = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-providers": {"links": {"type": "file", "path": "tuic.txt"}},
            "proxy-groups": [selector("Use", [], use=["links"])],
            "rules": ["MATCH,Use"],
        }
        with running_service(reference, json.dumps(server), ready):
            for mode, options in (
                ("native", f"sni={sni}&congestion_control=bbr"),
                ("quic", "disable_sni=1&congestion_control=cubic"),
            ):
                link = (
                    f"tuic://{TUIC_UUID}:{quote(password, safe='')}@{LOOPBACK}:{upstream}/"
                    f"?udp_relay_mode={mode}&alpn=h3&{options}#TUIC%20Link\n"
                )
                if mode == "quic":
                    link = base64.b64encode(link.encode()).decode()
                with (
                    running_service(
                        binary, json.dumps(client), proxy, files={"tuic.txt": link},
                        environment={"SSL_CERT_FILE": str(authority[0])},
                    ),
                    udp_socket(timeout=TIMEOUT) as sender,
                ):
                    wait_for_controller(controller)
                    wait_for_members(controller, "Use", ["TUIC Link"])
                    wait_for_stream(proxy, origin)
                    prefix = f"proxy-provider-tuic-link-{mode}"
                    results[f"{prefix}-inventory"] = provider_view(controller, "links")["proxies"]
                    results[f"{prefix}-tcp"] = stream_probe(proxy, LOOPBACK, origin, PAYLOAD)
                    address = socks_address(*first.getsockname())
                    peer = round_trip(sender, proxy, first, address, address)
                    address6 = socks_address(*second.getsockname()[:2])
                    results[f"{prefix}-udp"] = (
                        round_trip(sender, proxy, second, address6, address6)[0] == "::1"
                        and round_trip(sender, proxy, first, address, address, PAYLOAD) == peer
                    )
    return results


def exercise_proxy_provider_overrides(binary, running_service, check_config):
    results = {}
    with socks_upstream() as upstream, rule_origin() as remote:
        proxy, controller = available_ports(2, udp=True)
        settings = {
            "udp": True,
            "additional-prefix": "[Test] ",
            "additional-suffix": " TCP",
            "proxy-name": [
                {"pattern": r"^east-(\d+)$", "target": "region-${1}"},
                {"pattern": r"^region-(\d+)$", "target": "Region $1"},
            ],
        }
        filtered = {
            "override": settings,
            "filter": "^east",
            "exclude-filter": "^east-98$",
            "exclude-type": "http",
        }
        url = f"http://{LOOPBACK}:{remote.server_address[1]}"
        east = proxy_definition("east-01", upstream, udp=False)
        inline = filtered | {
            "type": "inline", "payload": [
                east, proxy_definition("west-01", upstream), east,
                proxy_definition("east-98", upstream),
                proxy_definition("east-99", upstream, type="http"),
            ],
        }
        file = filtered | {"type": "file", "path": "override.yaml"}
        web = filtered | {
            "type": "http", "url": f"{url}/overrides", "path": "downloaded.yaml", "proxy": "DIRECT",
        }
        offline = filtered | {
            "type": "http", "url": f"{url}/absent", "path": "absent.yaml", "proxy": "DIRECT",
            "payload": [proxy_definition("east-04", upstream)],
        }
        flags = {
            "type": "inline",
            "payload": [proxy_definition(
                "Shadowsocks", upstream, type="ss", cipher="aes-128-gcm",
                password="test", udp=True, **{"udp-over-tcp": False},
            )],
            "override": {"udp": 0, "udp-over-tcp": 1},
        }
        for label, override in (
            ("null", None),
            ("bad-pattern", {"proxy-name": [{"pattern": "("}]}),
            ("invalid-flag", {"udp": "true"}),
            ("invalid-prefix", {"additional-prefix": True}),
        ):
            contents = {"proxy-providers": {"Inline": inline | {"override": override}}}
            results[f"proxy-provider-override-config-{label}"] = check_config(
                binary, json.dumps(contents),
            )
        set_response(remote, "/overrides", proxy_file(proxy_definition("east-03", upstream)), '"one"')
        set_response(remote, "/absent", "", status=503)
        contents = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET, "etag-support": True,
            "proxy-providers": {"Inline": inline, "File": file, "Web": web, "Offline": offline, "Flags": flags},
            "proxy-groups": [selector("Choice", [], use=["Inline", "File", "Web", "Offline"])],
            "rules": ["MATCH,Choice"],
        }
        files = {"override.yaml": proxy_file(proxy_definition("east-02", upstream))}

        def inventory(name):
            response = request(controller, f"/providers/proxies/{name}")
            assert response["status"] == 200, response
            return [
                [node["name"], node["udp"], node["uot"]]
                for node in response["body"]["proxies"]
            ]

        with running_service(binary, json.dumps(contents), proxy, files=files) as directory:
            wait_for_controller(controller)
            initial = [f"[Test] Region 0{index} TCP" for index in range(1, 5)]
            results["proxy-provider-override-selection"] = wait_for_members(controller, "Choice", initial)
            for name in contents["proxy-providers"]:
                results[f"proxy-provider-override-view-{name}"] = inventory(name)
            updated = proxy_file(proxy_definition("east-05", upstream))
            (directory / "override.yaml").write_text(updated)
            set_response(remote, "/overrides", proxy_file(proxy_definition("east-06", upstream)), '"two"')
            results["proxy-provider-override-http-refresh"] = request(
                controller, "/providers/proxies/Web", "PUT",
            )["status"]
            expected = [initial[0], "[Test] Region 05 TCP", "[Test] Region 06 TCP", initial[3]]
            wait_for_members(controller, "Choice", expected)
            results["proxy-provider-override-refreshed"] = group_view(controller, "Choice")["all"]
            results["proxy-provider-override-file-unmodified"] = (
                (directory / "override.yaml").read_text() == updated
            )
            results["proxy-provider-override-http-cache-original"] = (
                (directory / "downloaded.yaml").read_text() == proxy_file(proxy_definition("east-06", upstream))
            )
    return results


def socks5_udp_ok(sender, proxy, relay, address, payload):
    frame = b"\0\0\0" + address + payload
    sender.sendto(frame, (LOOPBACK, proxy))
    received, peer = relay.recvfrom(65535)
    assert received == frame, (received, frame)
    reply = b"\0\0\0" + address + b"ok:" + payload
    relay.sendto(reply, peer)
    got, _ = sender.recvfrom(65535)
    return got == reply


def exercise_proxy_provider_override_expr(binary, running_service, check_config, socks_address):
    results = {}
    base = {"name": "hk-01", "type": "socks5", "server": LOOPBACK, "port": 1080, "udp": False}
    for label, override in (
        ("null", {"override-expr": None}),
        ("single-string", {"override-expr": ".udp = true"}),
        ("valid-list", {"override-expr": [".udp = true", '.name = "[P] " + .name']}),
        ("syntax-error", {"override-expr": [".udp ="]}),
        ("empty-expr", {"override-expr": [""]}),
        ("del-root", {"override-expr": ["del(.)"]}),
        ("unknown-func", {"override-expr": [".name |= bogus()"]}),
        ("runtime-error-inline", {"override-expr": [".port += [1]"]}),
        ("multi-result-inline", {"override-expr": [".x = (.name, .type)"]}),
        ("filter-non-map-inline", {"override-expr": ["123"]}),
    ):
        cfg = {"proxy-providers": {"P": {"type": "inline", "payload": [base], "override": override}}}
        results[f"proxy-provider-override-expr-config-{label}"] = check_config(
            binary, json.dumps(cfg),
        )

    with (
        udp_socket(LOOPBACK, timeout=4) as relay,
        socks_upstream(udp_relay=relay) as upstream,
        rule_origin() as remote,
        stream_origin() as origin,
        udp_socket(timeout=4) as sender,
    ):
        port = upstream.server_address[1]
        proxy, controller = available_ports(2, udp=True)
        inline_provider = {
            "type": "inline",
            "payload": [
                {
                    "name": "hk-01", "type": "socks5", "server": LOOPBACK, "port": port - 1,
                    "udp": False, "username": "drop", "password": "drop",
                },
                proxy_definition("jp-02", upstream, type="http"),
            ],
            "override": {
                "udp": False,
                "additional-prefix": "[Raw] ",
                "override-expr": [
                    '.name |= sub("^\\[Raw\\] ([a-z]+)-(\\d+)$", "$1-$2")',
                    '(select(.type == "socks5") | .port) += 1 | (select(.type == "socks5") | .udp) = true',
                    '(select(.type == "socks5") | .name) = "[\\(.type)] \\(.name | upcase):\\(.port)"',
                    '(select(.type == "http") | .name) |= upcase',
                    "del(.username, .password)",
                    '. | with_entries(select(.key != "unused"))',
                ],
            },
        }
        file_provider = {
            "type": "file",
            "path": "expr.txt",
            "override": {
                "override-expr": [
                    '.name |= trim | .name |= sub("^node-", "Link-")',
                    ".udp = true",
                    f"(select(.port == {port - 1}) | .port) = {port}",
                ],
            },
        }
        http_provider = {
            "type": "http",
            "url": f"http://{LOOPBACK}:{remote.server_address[1]}/expr",
            "path": "http_expr.yaml",
            "proxy": "DIRECT",
            "override": {
                "override-expr": [
                    '.name = ((.name | split("-") | reverse | join("_")) // "fallback")',
                    '(select(["socks5", "ss"] | any_c(. == "socks5")) | .udp) = true',
                    "del(.extra)",
                ],
            },
        }
        set_response(
            remote, "/expr",
            proxy_file(proxy_definition("alpha-beta", upstream, udp=False, extra="remove-me")),
            '"v1"',
        )
        files = {"expr.txt": f"socks5://{LOOPBACK}:{port - 1}#%20node-link%20\n"}
        cfg = {
            "mixed-port": proxy,
            "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET,
            "proxy-providers": {"Inline": inline_provider, "File": file_provider, "Web": http_provider},
            "proxy-groups": [selector("Choice", [], use=["Inline", "File", "Web"])],
            "rules": ["MATCH,Choice"],
        }

        def inventory(name):
            response = request(controller, f"/providers/proxies/{name}")
            assert response["status"] == 200, response
            return [[node["name"], node["type"], node["udp"]] for node in response["body"]["proxies"]]

        with running_service(binary, json.dumps(cfg), proxy, files=files) as directory:
            wait_for_controller(controller)
            hk_name = f"[socks5] HK-01:{port}"
            expected_members = [hk_name, "JP-02", "Link-link", "beta_alpha"]
            results["proxy-provider-override-expr-members"] = wait_for_members(
                controller, "Choice", expected_members,
            ).replace(str(port), "PORT")
            results["proxy-provider-override-expr-view-Inline"] = [
                [node[0].replace(str(port), "PORT"), node[1], node[2]] for node in inventory("Inline")
            ]
            results["proxy-provider-override-expr-view-File"] = inventory("File")
            results["proxy-provider-override-expr-view-Web"] = inventory("Web")

            results["proxy-provider-override-expr-select-inline"] = request(
                controller, "/proxies/Choice", "PUT", value={"name": hk_name},
            )["status"]
            results["proxy-provider-override-expr-inline-tcp"] = stream_probe(proxy, LOOPBACK, origin, PAYLOAD)
            address = socks_address(LOOPBACK, 9999)
            results["proxy-provider-override-expr-inline-udp"] = socks5_udp_ok(
                sender, proxy, relay, address, PAYLOAD,
            )

            results["proxy-provider-override-expr-select-file"] = request(
                controller, "/proxies/Choice", "PUT", value={"name": "Link-link"},
            )["status"]
            results["proxy-provider-override-expr-file-tcp"] = stream_probe(proxy, LOOPBACK, origin, PAYLOAD)
            results["proxy-provider-override-expr-file-udp"] = socks5_udp_ok(
                sender, proxy, relay, address, PAYLOAD,
            )

            results["proxy-provider-override-expr-select-web"] = request(
                controller, "/proxies/Choice", "PUT", value={"name": "beta_alpha"},
            )["status"]
            results["proxy-provider-override-expr-web-tcp"] = stream_probe(proxy, LOOPBACK, origin, PAYLOAD)

            (directory / "expr.txt").write_text(
                "proxies:\n  - {name: broken, type: socks5, server: 127.0.0.1, port: [1, 2]}\n"
            )
            results["proxy-provider-override-expr-bad-refresh"] = request(
                controller, "/providers/proxies/File", "PUT",
            )["status"]
            results["proxy-provider-override-expr-kept-after-bad-refresh"] = inventory("File")
    return results


def exercise_proxy_provider_outbound_tls(binary, running_service):
    results = {}
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "provider-relay.test",
            "subjectAltName=DNS:provider-relay.test\nextendedKeyUsage=serverAuth\n",
        )

        attempted = Event()

        def record_sni(connection, name, _):
            connection.observed_server_name = name
            attempted.set()

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        context.set_servername_callback(record_sni)
        environment = {"SSL_CERT_FILE": str(authority[0])}
        with http_upstream(tls_context=context) as upstream:
            for label, node_options, overrides in (
                ("wrong-name", {}, {}),
                ("skip", {}, {"skip-cert-verify": True}),
                ("name", {"name-cert-verify": "wrong.test"}, {"name-cert-verify": "provider-relay.test"}),
                ("require-verification", {"skip-cert-verify": True}, {"skip-cert-verify": False}),
            ):
                proxy, controller = available_ports(2)
                node = proxy_definition("TLS Node", upstream, type="http", tls=True, sni="provider-sni.test")
                contents = {
                    "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                    "secret": SECRET,
                    "proxy-providers": {
                        "TLS": {"type": "inline", "payload": [node | node_options], "override": overrides},
                    },
                    "proxy-groups": [selector("Choice", [], use=["TLS"])],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Choice"],
                }
                attempted.clear()
                with running_service(binary, json.dumps(contents), proxy, environment=environment):
                    wait_for_controller(controller)
                    wait_for_members(controller, "Choice", ["TLS Node"])
                    wait_for_stream(proxy, ready)
                    try:
                        relayed = stream_probe(
                            proxy, "provider-target.test", 10045, PAYLOAD, greeting=PREFACE,
                        )
                    except ConnectionError:
                        relayed = False
                observed = None if upstream.requests.empty() else upstream.requests.get_nowait()
                results[f"proxy-provider-override-tls-{label}"] = {
                    "attempted": attempted.is_set(), "relayed": relayed,
                    "request": [observed["target"], observed["sni"]] if observed else None,
                }
    return results


def exercise_proxy_provider_bandwidth(binary, fixture, running_service, check_config):
    with tempfile.TemporaryDirectory() as temporary, auth_capture() as capture, stream_origin() as ready:
        directory = Path(temporary)
        certificate, key = issue_certificate(
            directory, certificate_authority(directory), "provider-bandwidth",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        with forwarder(fixture, capture.server_address[1], certificate, key) as upstream:
            proxy, = available_ports(1, udp=True)
            node = BASE | {"port": upstream, "password": "provider", "up": [1], "down": 5}
            provider = {"type": "inline", "payload": [node]}
            contents = {
                "mixed-port": proxy, "proxy-providers": {"Nodes": provider},
                "proxy-groups": [selector("Choice", [], use=["Nodes"])],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Choice"],
            }
            invalid = check_config(binary, json.dumps(contents))
            provider["override"] = {"up": 20, "down": "12 Mbps"}
            valid = check_config(binary, json.dumps(contents))
            with running_service(binary, json.dumps(contents), proxy):
                wait_for_stream(proxy, ready)
                with start_connect(proxy, "provider-target.invalid:443"):
                    path, rate, _ = next_auth(capture, "provider")
            return {
                "proxy-provider-override-bandwidth-invalid-node": invalid,
                "proxy-provider-override-bandwidth-config": valid,
                "proxy-provider-override-bandwidth-auth": [path, rate],
            }


def exercise_proxy_provider_subscription_info(binary, running_service):
    prefix = "proxy-provider-subscription-info"
    path = "/providers/proxies/Remote"
    results = {}
    with tempfile.TemporaryDirectory() as temporary, rule_origin() as remote:
        directory = Path(temporary)
        proxy, controller = available_ports(2)
        node = proxy_definition("Relay", remote, type="http")
        body = proxy_file(node)
        provider = {
            "type": "http", "url": f"http://{LOOPBACK}:{remote.server_address[1]}/nodes",
            "path": "nodes.yaml", "proxy": "DIRECT",
        }
        contents = json.dumps({
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET, "etag-support": True,
            "proxy-providers": {
                "Remote": provider,
                "Inline": {"type": "inline", "payload": [node]},
            },
            "proxy-groups": [selector("Choice", [], use=["Remote"])],
        })

        def respond(payload, etag=None, status=200, *, info=None):
            headers = {"Subscription-Userinfo": info} if info is not None else {}
            set_response(remote, "/nodes", payload, etag, status, headers=headers)

        def inspect():
            return request(controller, path)["body"].get("subscriptionInfo")

        respond(body, '"one"', info="UPLOAD = 7; Download=2.25e3; total=bad; Total=4000; expire=-3")
        with running_service(binary, contents, proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_members(controller, "Choice", ["Relay"])
            results[f"{prefix}-initial"] = inspect()
            providers = request(controller, "/providers/proxies")["body"]["providers"]
            results[f"{prefix}-list"] = providers["Remote"].get("subscriptionInfo")
            results[f"{prefix}-inline-absent"] = "subscriptionInfo" not in providers["Inline"]
            for label, payload, etag, status, info in (
                ("not-modified", body, '"one"', 200, "upload=12"),
                ("http-error", "", None, 503, "upload=24;download=-99"),
                ("absent-header", "", None, 503, None),
                ("empty-header", "", None, 503, ""),
                ("unknown-field", "", None, 503, "unknown=9"),
                ("invalid-contents", "proxies: nope\n", '"two"', 200, "upload=48;total=99"),
            ):
                respond(payload, etag, status, info=info)
                updated = request(controller, path, "PUT")
                results[f"{prefix}-{label}"] = [updated["status"], inspect()]
            results[f"{prefix}-cache"] = (directory / "nodes.yaml").read_text() == body
            results[f"{prefix}-not-modified-request"] = requests_for(remote, "/nodes")[1][1]
            results[f"{prefix}-retained-node"] = wait_for_members(controller, "Choice", ["Relay"])

        request_count = len(requests_for(remote, "/nodes"))
        respond("", status=503)
        with running_service(binary, contents, proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_members(controller, "Choice", ["Relay"])
            results[f"{prefix}-restart"] = inspect()
            results[f"{prefix}-restart-offline"] = len(requests_for(remote, "/nodes")) == request_count
        (directory / "nodes.yaml").unlink()
        respond(body)
        with running_service(binary, contents, proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_members(controller, "Choice", ["Relay"])
            results[f"{prefix}-restart-refetch"] = inspect()
    return results


def exercise_proxy_providers(
    binary, running_service, echo_origin, wait_for_forwarding, probe, open_local, socks_request, check_config,
):
    proxy, controller = available_ports(2)
    with socks_upstream() as initial, socks_upstream() as replacement, echo_origin() as ready, rule_origin() as remote:
        ready_port = ready.server_address[1]
        local = proxy_definition("Local", initial)
        alternate = proxy_definition("Alternate", replacement)
        newer = proxy_definition("New", replacement)
        inline = proxy_definition("Inline", initial)
        ignored = proxy_definition("Other", replacement)
        http = proxy_definition("Http", initial, type="http")
        url = f"http://{LOOPBACK}:{remote.server_address[1]}/active"
        set_response(remote, "/active", proxy_file(proxy_definition("Remote", initial)), '"one"')
        set_response(remote, "/unavailable", "", status=503)
        definitions = {
            "inline nodes": {
                "type": "inline", "payload": [ignored, inline, inline, http],
                "filter": "Inline|Http", "exclude-type": "HTTP",
                "health-check": {"enable": False, "url": "http://check.invalid/"},
            },
            "local": {"type": "file", "path": "proxies.yaml"},
            "remote": {
                "type": "http", "url": url, "path": "remote.yaml",
                "header": {"X-Rule-Fixture": ["subscription"]}, "proxy": "DIRECT",
            },
            "offline": {
                "type": "http", "url": url.replace("/active", "/unavailable"),
                "payload": [proxy_definition("Offline", initial)],
            },
        }
        groups = [
            selector("Use", ["REJECT"], use=["local", "inline nodes", "remote"], **{"default-selected": "Local"}),
            {"name": "Only", "type": "select", "use": ["local"]},
            {"name": "All", "type": "select", "include-all-providers": True, "disable-udp": True},
            {"name": "Absent", "type": "select", "use": ["offline"], "exclude-type": "socks5"},
            {"name": "Filtered", "type": "select", "use": ["local"], "filter": "^Alt"},
            {"name": "Ordered", "type": "select", "proxies": ["REJECT"], "use": ["local", "inline nodes"],
             "filter": "Inline`Alternate"},
            {"name": "Excluded", "type": "select", "proxies": ["DIRECT", "REJECT"],
             "use": ["local"], "exclude-filter": "Alt|DIRECT"},
        ]
        fixed = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\netag-support: true\n"
            f"rules: ['DST-PORT,{ready_port},DIRECT', 'MATCH,Use']\n"
        )

        def config(providers, selected_groups):
            return (
                f"proxy-providers: {json.dumps(providers)}\n"
                f"proxy-groups: {json.dumps(selected_groups)}\n"
            )

        contents = fixed + config(definitions, groups)
        results = {"proxy-provider-config": check_config(binary, contents)}
        for label, providers, selected_groups in (
            ("unknown", {}, [{"name": "Use", "type": "select", "use": ["missing"]}]),
            ("reserved", {"default": definitions["inline nodes"]}, []),
            ("collision", {"Use": definitions["inline nodes"]}, [selector("Use", ["DIRECT"])]),
            ("empty-inline", {"inline": {"type": "inline", "payload": []}}, []),
            ("outside", {"local": {"type": "file", "path": "../outside.yaml"}}, []),
            ("bad-regex", {"inline": definitions["inline nodes"] | {"filter": "("}}, []),
        ):
            results[f"proxy-provider-config-{label}"] = check_config(
                binary, config(providers, selected_groups)
            )

        with running_service(binary, contents, proxy, files={"proxies.yaml": proxy_file(local, alternate)}) as directory:
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            providers = request(controller, "/providers/proxies")["body"]["providers"]
            results["proxy-provider-catalog"] = sorted(providers)
            for name in definitions:
                results[f"proxy-provider-view-{name}"] = provider_view(controller, name)
            for name in ("Use", "Only", "All", "Absent", "Filtered", "Ordered", "Excluded"):
                results[f"proxy-provider-group-{name}"] = group_view(controller, name)
            detail = request(controller, "/providers/proxies/local/Local")
            results["proxy-provider-member-query"] = {
                "status": detail["status"],
                "provider": detail.get("body", {}).get("provider-name"),
                "named-proxy-status": request(controller, "/proxies/Local")["status"],
                "missing-status": request(controller, "/providers/proxies/local/Missing")["status"],
                "built-in-status": request(controller, "/providers/proxies/default/DIRECT")["status"],
                "group-explicit-status": request(controller, "/providers/proxies/Use/REJECT")["status"],
            }
            results["proxy-provider-query-missing"] = request(controller, "/providers/proxies/missing")
            results["proxy-provider-update-inline"] = request(controller, "/providers/proxies/inline%20nodes", "PUT")
            results["proxy-provider-update-compatible"] = request(controller, "/providers/proxies/Use", "PUT")
            results["proxy-provider-update-unauthorized"] = request(
                controller, "/providers/proxies/local", "PUT", headers={}
            )
            with open_local(proxy) as client, client.makefile("rb") as stream:
                socks_request(client, stream, 1, "provider-flow.test", 10041, b"start")
                assert stream.read(5) == b"start"
                initial.requests.get(timeout=TIMEOUT)
                active = wait_snapshot(controller, lambda snapshot: any(
                    entry["metadata"]["host"] == "provider-flow.test" for entry in snapshot["connections"] or []
                ))
                entry = next(
                    entry for entry in active["connections"] if entry["metadata"]["host"] == "provider-flow.test"
                )
                results["proxy-provider-chain"] = {
                    field: entry[field] for field in ("chains", "providerChains", "rule")
                }
                results["proxy-provider-select-alternate"] = select(controller, "Use", "Alternate")
                response = probe(proxy, "next.test", 10041, "socks5", "DIRECT")
                results["proxy-provider-select-route"] = (
                    response["payload"] == PAYLOAD.hex()
                    and replacement.requests.get(timeout=TIMEOUT)[-2:] == ("next.test", 10041)
                )
                path = directory / "proxies.yaml"
                path.write_text("proxies: [\n")
                failed = request(controller, "/providers/proxies/local", "PUT")
                results["proxy-provider-invalid-refresh"] = {
                    "status": failed["status"], "selected": group_view(controller, "Use")["now"],
                }
                path.write_text(proxy_file(newer))
                results["proxy-provider-file-auto"] = wait_for_members(controller, "Only", ["New"])
                observed = group_view(controller, "Use")
                results["proxy-provider-removed-selection"] = {"now": observed["now"], "all": observed["all"]}
                client.sendall(b"still")
                results["proxy-provider-refresh-keeps-tcp"] = stream.read(5) == b"still"

            results["proxy-provider-http-initial"] = (
                requests_for(remote, "/active") == [(["subscription"], None)]
                and (directory / "remote.yaml").read_text() == proxy_file(proxy_definition("Remote", initial))
            )
            response = request(controller, "/providers/proxies/remote", "PUT")
            results["proxy-provider-http-conditional"] = {
                "status": response["status"], "request": requests_for(remote, "/active")[-1][1],
            }
            set_response(remote, "/active", proxy_file(proxy_definition("Downloaded", replacement)), '"two"')
            response = request(controller, "/providers/proxies/remote", "PUT")
            results["proxy-provider-http-refresh"] = {
                "status": response["status"], "selected": select(controller, "Use", "Downloaded")["status"],
                "member": provider_view(controller, "remote")["proxies"],
            }
            before = (directory / "remote.yaml").read_bytes()
            set_response(remote, "/active", "proxies: []\n", '"bad"')
            failed = request(controller, "/providers/proxies/remote", "PUT")
            results["proxy-provider-http-invalid-refresh"] = {
                "status": failed["status"], "retained": (directory / "remote.yaml").read_bytes() == before,
                "now": group_view(controller, "Use")["now"],
            }
    return results


def exercise_proxy_provider_cache(
    binary, running_service, echo_origin, wait_for_forwarding, probe,
):
    proxy, controller = available_ports(2)
    with (
        socks_upstream() as first, socks_upstream() as second, echo_origin() as ready,
        rule_origin() as remote, tempfile.TemporaryDirectory() as temporary,
    ):
        first_node = proxy_definition("Before", first)
        next_node = proxy_definition("After", second)
        url = f"http://{LOOPBACK}:{remote.server_address[1]}/scheduled"
        first_document = proxy_file(first_node)
        next_document = proxy_file(next_node)
        set_response(remote, "/scheduled", first_document)
        contents = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\n"
            f"proxy-providers: {json.dumps({'periodic': {'type': 'http', 'url': url, 'interval': 1, 'path': 'periodic.yaml', 'proxy': 'DIRECT'}})}\n"
            "proxy-groups: [{name: Choice, type: select, use: [periodic]}]\n"
            f"rules: ['DST-PORT,{ready.server_address[1]},DIRECT', 'MATCH,Choice']\n"
        )
        directory = Path(temporary)
        with running_service(binary, contents, proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready.server_address[1])
            results = {"proxy-provider-cache-initial": group_view(controller, "Choice")["now"]}
            set_response(remote, "/scheduled", next_document)
            results["proxy-provider-periodic-update"] = wait_for_members(controller, "Choice", ["After"])
            results["proxy-provider-periodic-cache"] = (directory / "periodic.yaml").read_text() == next_document
            results["proxy-provider-periodic-route"] = (
                probe(proxy, "provider-periodic.test", 10043, "socks5", "DIRECT")["payload"] == PAYLOAD.hex()
                and second.requests.get(timeout=TIMEOUT)[-2:] == ("provider-periodic.test", 10043)
            )
        set_response(remote, "/scheduled", "", status=503)
        with running_service(binary, contents, proxy, directory=directory):
            wait_for_controller(controller)
            results["proxy-provider-offline-cache"] = {
                "now": group_view(controller, "Choice")["now"],
                "status": request(controller, "/providers/proxies/periodic", "PUT")["status"],
                "after": group_view(controller, "Choice")["now"],
            }
        return results


def exercise_proxy_provider_https(
    binary, running_service, echo_origin, wait_for_forwarding, probe,
):
    proxy, controller = available_ports(2)
    with tempfile.TemporaryDirectory() as temporary, http_upstream() as relay, echo_origin() as ready:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "proxy-provider",
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        with rule_origin(context) as origin:
            set_response(origin, "/nodes", proxy_file(proxy_definition("HTTPS Node", relay, type="http")))
            provider = {
                "type": "http", "url": f"https://{LOOPBACK}:{origin.server_address[1]}/nodes",
                "proxy": "DIRECT",
            }
            config = (
                f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
                f"secret: {json.dumps(SECRET)}\nproxy-providers: {json.dumps({'tls': provider})}\n"
                "proxy-groups: [{name: Egress, type: select, use: [tls]}]\n"
                f"rules: ['DST-PORT,{ready.server_address[1]},DIRECT', 'MATCH,Egress']\n"
            )
            with running_service(binary, config, proxy):
                wait_for_controller(controller)
                failed = request(controller, "/providers/proxies/tls", "PUT")
                rejected = {
                    "status": failed["status"],
                    "nodes": provider_view(controller, "tls")["proxies"],
                    "fallback": group_view(controller, "Egress")["now"],
                }
            with running_service(binary, config, proxy, environment={"SSL_CERT_FILE": str(authority[0])}):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready.server_address[1])
                wait_for_members(controller, "Egress", ["HTTPS Node"])
                response = probe(proxy, "provider-tls.test", 10045, "socks5", "DIRECT")
                accepted = {
                    "nodes": provider_view(controller, "tls")["proxies"],
                    "relayed": response["payload"] == (PREFACE + PAYLOAD).hex(),
                    "target": relay.requests.get(timeout=TIMEOUT)["target"],
                }
        return {
            "proxy-provider-https-untrusted": rejected,
            "proxy-provider-https-trusted": accepted,
        }
