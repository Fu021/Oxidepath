from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import queue
import socket
import socketserver
import ssl
import struct
import tempfile
import threading

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket, wait_for_udp


class SocksUpstream(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(TIMEOUT)
        header = self.rfile.read(2)
        if not header:
            return
        assert header[0] == 5, header
        methods = self.rfile.read(header[1])
        credentials = self.server.credentials
        if credentials is None:
            self.wfile.write(b"\x05\x00")
            authenticated = None
        else:
            self.wfile.write(b"\x05\x02")
            assert self.rfile.read(1) == b"\x01"
            username = self.rfile.read(self.rfile.read(1)[0])
            password = self.rfile.read(self.rfile.read(1)[0])
            authenticated = (username, password) == credentials
            self.wfile.write(b"\x01\x00" if authenticated else b"\x01\x01")
            if not authenticated:
                return
        version, command, reserved, address_type = self.rfile.read(4)
        assert (version, reserved) == (5, 0)
        if address_type == 3:
            host = self.rfile.read(self.rfile.read(1)[0]).decode()
        else:
            family, size = {1: (socket.AF_INET, 4), 4: (socket.AF_INET6, 16)}[address_type]
            host = socket.inet_ntop(family, self.rfile.read(size))
        port, = struct.unpack("!H", self.rfile.read(2))
        if command == 3:
            relay = self.server.udp_relay
            assert relay is not None
            if ":" in self.server.relay_address:
                relay_address = b"\x04" + socket.inet_pton(socket.AF_INET6, self.server.relay_address)
            else:
                relay_address = b"\x01" + socket.inet_aton(self.server.relay_address)
            relay_port = struct.pack("!H", relay.getsockname()[1])
            self.wfile.write(b"\x05\x00\x00" + relay_address + relay_port)
            self.server.requests.put((methods.hex(), authenticated, address_type, host, port))
            self.server.associations.put(self.connection)
            self.connection.settimeout(None)
            self.rfile.read()
            return
        assert command == 1
        reply = {
            1: b"\x01\x7f\x00\x00\x01",
            3: b"\x03\x0a" + b"bound.test",
            4: b"\x04" + socket.inet_pton(socket.AF_INET6, "::1"),
        }[address_type]
        self.wfile.write(b"\x05\x00\x00" + reply + b"\x00\x01")
        self.server.requests.put((methods.hex(), authenticated, address_type, host, port))
        while data := self.rfile.read1(65536):
            self.wfile.write(data)


@contextmanager
def socks_upstream(credentials=None, udp_relay=None, tls_context=None, *, host=LOOPBACK, port=0):
    class Server(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6 if ':' in host else socket.AF_INET

    with Server((host, port), SocksUpstream) as server:
        if tls_context is not None:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        server.daemon_threads = True
        server.requests = queue.Queue()
        server.associations = queue.Queue()
        server.credentials = credentials
        server.udp_relay = udp_relay
        server.relay_address = "0.0.0.0"
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def exercise_outbound(
    binary, running_service, echo_origin, wait_for_forwarding, probe, open_local,
    socks_request, socks_address, check_config,
):
    with (
        socks_upstream() as plain, socks_upstream((b"test-user", b"test-password")) as secured,
        echo_origin() as ready, udp_socket() as udp_origin, udp_socket() as udp_client,
    ):
        proxy, controller = available_ports(2, udp=True)
        definition = {"type": "socks5", "server": LOOPBACK, "port": plain.server_address[1]}
        proxies = [
            {"name": "Plain", **definition},
            {
                "name": "Secured", **definition, "port": secured.server_address[1],
                "username": "test-user", "password": "test-password", "udp": False,
            },
        ]
        ready_port = ready.server_address[1]
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nproxies: {json.dumps(proxies)}\n"
            f"hosts: {{'static.test': {LOOPBACK}}}\n"
            f"rules:\n  - DST-PORT,{ready_port},DIRECT\n"
            "  - DOMAIN,denied.test,REJECT\n  - DOMAIN-SUFFIX,login.invalid,Secured\n"
            "  - MATCH,Plain\n  - MATCH,DIRECT\n"
        )
        results = {
            "outbound-config": check_config(binary, config),
            "outbound-duplicate-name": check_config(
                binary, f"proxies: {json.dumps([proxies[0], proxies[0]])}\n",
            ),
            "outbound-reserved-name": check_config(
                binary, f"proxies: {json.dumps([proxies[0] | {'name': 'DIRECT'}])}\n",
            ),
        }
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            port = 10031
            for label, host, protocol, upstream in (
                ("ipv4", LOOPBACK, "socks5", plain), ("ipv6", "::1", "socks5", plain),
                ("domain", "upstream-only.invalid", "1.1", plain),
                ("hosts", "static.test", "socks5", plain),
                ("password", "auth.login.invalid", "socks5", secured),
            ):
                response = probe(proxy, host, port, protocol, "DIRECT")
                methods, auth, address_type, target, requested_port = upstream.requests.get(timeout=TIMEOUT)
                results[f"outbound-connect-{label}"] = {
                    "target": target, "type": address_type, "port": requested_port,
                    "method": methods, "authenticated": auth,
                    "echoed": response["payload"] == b"oxidepath\x00\xff\r\n".hex(),
                }
            results["outbound-rule-reject"] = (
                not probe(proxy, "denied.test", port, "socks5", "REJECT")["payload"]
                and plain.requests.empty() and secured.requests.empty()
            )
            udp_address = socks_address(LOOPBACK, udp_origin.getsockname()[1])
            wait_for_udp(udp_client, proxy, udp_origin, udp_address)
            results["outbound-udp-falls-through"] = plain.requests.empty()
            listing = request(controller, "/proxies")["body"]["proxies"]
            for name in ("Plain", "Secured"):
                view = request(controller, f"/proxies/{name}")["body"]
                results[f"outbound-inventory-{name.lower()}"] = {
                    **{key: view[key] for key in ("name", "type", "udp", "alive", "provider-name")},
                    "same-id": bool(view["id"]) and view["id"] == listing[name]["id"],
                }
            provider = request(controller, "/providers/proxies")["body"]["providers"]["default"]
            results["outbound-default-inventory"] = [item["name"] for item in provider["proxies"]]
            with open_local(proxy) as client, client.makefile("rb") as stream:
                socks_request(client, stream, 1, "tracked.invalid", port, b"hold")
                assert stream.read(4) == b"hold"
                snapshot = wait_snapshot(controller, lambda current: any(
                    entry["metadata"]["host"] == "tracked.invalid" for entry in current["connections"] or []
                ))
                entry = next(
                    entry for entry in snapshot["connections"]
                    if entry["metadata"]["host"] == "tracked.invalid"
                )
                results["outbound-connection"] = {
                    "chains": entry["chains"], "providerChains": entry["providerChains"],
                    "rule": entry["rule"], "remote": entry["metadata"]["remoteDestination"],
                    "destination": entry["metadata"]["destinationIP"],
                }
            results["outbound-reload"] = request(
                controller, "/configs", "PUT",
                value={"payload": config.replace("Plain", "Renamed")},
            )
            results["outbound-reloaded-inventory"] = [
                request(controller, f"/proxies/{name}")["status"] for name in ("Plain", "Renamed")
            ]
            results["outbound-reloaded-route"] = (
                probe(proxy, "upstream-only.invalid", port, "socks5", "DIRECT")["payload"]
                == b"oxidepath\x00\xff\r\n".hex()
            )
    return results


def exercise_outbound_tls(
    binary, running_service, echo_origin, wait_for_forwarding, probe, socks_address, check_config,
):
    with tempfile.TemporaryDirectory() as temporary, echo_origin() as ready, udp_socket() as relay:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "socks-server",
            "subjectAltName=IP:127.0.0.1,DNS:proxy.test\nextendedKeyUsage=serverAuth\n",
        )
        name_certificate, name_key = issue_certificate(
            directory, authority, "socks-server-name",
            "subjectAltName=DNS:proxy.test\nextendedKeyUsage=serverAuth\n",
        )
        client_certificate, client_key = issue_certificate(
            directory, authority, "socks-client", "extendedKeyUsage=clientAuth\n",
        )
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest()
        authority_fingerprint = hashlib.sha256(
            ssl.PEM_cert_to_DER_cert(authority[0].read_text())
        ).hexdigest()
        trusted = {"SSL_CERT_FILE": str(authority[0])}
        basic = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        basic.load_cert_chain(certificate, key)
        alternate_name = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        alternate_name.load_cert_chain(name_certificate, name_key)
        certificate_chain = directory / "server-chain.pem"
        certificate_chain.write_bytes(name_certificate.read_bytes() + authority[0].read_bytes())
        chain_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        chain_context.load_cert_chain(certificate_chain, name_key)
        mutual = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        mutual.load_cert_chain(certificate, key)
        mutual.load_verify_locations(cafile=authority[0])
        mutual.verify_mode = ssl.CERT_REQUIRED
        ready_port = ready.server_address[1]
        target = "tls-outbound.test"
        target_port = 10036
        results = {}

        def configuration(upstream, options):
            proxy, = available_ports(1, udp=True)
            definition = {
                "name": "TlsProxy", "type": "socks5", "server": LOOPBACK,
                "port": upstream.server_address[1], "tls": True,
            } | options
            contents = (
                f"mixed-port: {proxy}\nproxies: {json.dumps([definition])}\n"
                f"rules: ['DST-PORT,{ready_port},DIRECT', 'MATCH,TlsProxy']\n"
            )
            return contents, proxy

        with socks_upstream(tls_context=basic) as upstream:
            contents, _ = configuration(upstream, {"fingerprint": "not-a-fingerprint"})
            results["outbound-tls-invalid-fingerprint"] = check_config(binary, contents)
            contents, _ = configuration(upstream, {"certificate": "client.pem"})
            results["outbound-tls-missing-key"] = check_config(binary, contents)
            for label, options, environment in (
                ("untrusted", {}, {}),
                ("trusted", {}, trusted),
                ("skip", {"skip-cert-verify": True}, {}),
                ("pinned", {"fingerprint": ":".join(
                    fingerprint[index:index + 2].upper() for index in range(0, len(fingerprint), 2)
                )}, {}),
                ("wrong-pin", {"fingerprint": "00" * 32, "skip-cert-verify": True}, trusted),
            ):
                contents, proxy = configuration(upstream, options)
                with running_service(binary, contents, proxy, environment=environment):
                    wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                    response = probe(proxy, target, target_port, "socks5", "REJECT")
                results[f"outbound-tls-{label}"] = {
                    "echoed": response["payload"] == b"oxidepath\x00\xff\r\n".hex(),
                    "socks-request": not upstream.requests.empty(),
                }
                if not upstream.requests.empty():
                    upstream.requests.get_nowait()

        with socks_upstream(tls_context=alternate_name) as upstream:
            for label, options in (
                ("wrong-identity", {}),
                ("override-identity", {"name-cert-verify": "proxy.test"}),
            ):
                contents, proxy = configuration(upstream, options)
                with running_service(binary, contents, proxy, environment=trusted):
                    wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                    response = probe(proxy, target, target_port, "socks5", "REJECT")
                results[f"outbound-tls-{label}"] = bool(response["payload"])

        with socks_upstream(tls_context=chain_context) as upstream:
            for label, options in (
                ("pinned-authority", {"fingerprint": authority_fingerprint}),
                ("pinned-authority-wrong-identity", {
                    "fingerprint": authority_fingerprint, "name-cert-verify": "wrong.test",
                }),
            ):
                contents, proxy = configuration(upstream, options)
                with running_service(binary, contents, proxy):
                    wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                    response = probe(proxy, target, target_port, "socks5", "REJECT")
                results[f"outbound-tls-{label}"] = bool(response["payload"])

        with socks_upstream(udp_relay=relay, tls_context=mutual) as upstream, udp_socket() as client:
            contents, proxy = configuration(upstream, {})
            with running_service(binary, contents, proxy, environment=trusted):
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                response = probe(proxy, target, target_port, "socks5", "REJECT")
            results["outbound-tls-missing-client-cert"] = not bool(response["payload"])
            contents, proxy = configuration(upstream, {
                "udp": True, "certificate": client_certificate.name, "private-key": client_key.name,
            })
            files = {
                client_certificate.name: client_certificate.read_bytes(),
                client_key.name: client_key.read_bytes(),
            }
            with running_service(binary, contents, proxy, files=files, environment=trusted):
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                response = probe(proxy, target, target_port, "socks5", "REJECT")
                results["outbound-tls-mutual-tcp"] = bool(response["payload"])
                relay.settimeout(TIMEOUT)
                client.settimeout(TIMEOUT)
                packet = b"\x00\x00\x00" + socks_address(LOOPBACK, target_port) + b"tls-udp"
                client.sendto(packet, (LOOPBACK, proxy))
                forwarded, peer = relay.recvfrom(65535)
                relay.sendto(forwarded, peer)
                echoed, source = client.recvfrom(65535)
                results["outbound-tls-mutual-udp"] = (
                    forwarded == packet and echoed == packet and source == (LOOPBACK, proxy)
                )
            contents, proxy = configuration(upstream, {
                "certificate": client_certificate.read_text(), "private-key": client_key.read_text(),
            })
            with running_service(binary, contents, proxy, environment=trusted):
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                response = probe(proxy, target, target_port, "socks5", "REJECT")
                results["outbound-tls-mutual-inline"] = bool(response["payload"])
        return results


def exercise_outbound_udp(
    binary, running_service, echo_origin, wait_for_forwarding, socks_address, check_config,
):
    with (
        udp_socket() as relay, udp_socket() as client,
        udp_socket("127.0.0.2") as alternate_relay, udp_socket() as alternate_client,
        socks_upstream((b"test-user", b"test-password"), udp_relay=relay) as upstream,
        echo_origin() as ready,
    ):
        proxy, controller = available_ports(2, udp=True)
        client.settimeout(TIMEOUT)
        relay.settimeout(TIMEOUT)
        alternate_client.settimeout(TIMEOUT)
        alternate_relay.settimeout(TIMEOUT)
        ready_port = ready.server_address[1]
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\n"
            "proxies:\n"
            f"  - {{name: Relay, type: socks5, server: {LOOPBACK}, port: {upstream.server_address[1]}, "
            "udp: true, username: test-user, password: test-password}\n"
            "hosts: {'udp.alias.test': 127.0.0.1}\n"
            f"rules: ['DST-PORT,{ready_port},DIRECT', 'MATCH,Relay']\n"
        )
        results = {"outbound-udp-config": check_config(binary, config)}
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["outbound-udp-advertised"] = request(controller, "/proxies/Relay")["body"]["udp"]
            last_peer = None
            for label, host, address, port, payload in (
                ("ipv4", LOOPBACK, LOOPBACK, 10032, b"\xfffirst\x00"),
                ("domain", "udp.alias.test", LOOPBACK, 10033, b""),
                ("domain-cached", "udp.alias.test", LOOPBACK, 10033, b"cached host"),
                ("ipv6", "::1", "::1", 10034, b"third"),
            ):
                header = b"\x00\x00\x00"
                target = socks_address(address, port)
                client.sendto(header + socks_address(host, port) + payload, (LOOPBACK, proxy))
                forwarded, peer = relay.recvfrom(65535)
                assert forwarded == header + target + payload, forwarded.hex()
                relay.sendto(header + target + payload, peer)
                echoed, sender = client.recvfrom(65535)
                assert sender == (LOOPBACK, proxy)
                results[f"outbound-udp-{label}"] = {
                    "echoed": echoed == header + target + payload,
                    "shared-peer": last_peer is None or last_peer == peer,
                }
                last_peer = peer
            assert results.pop("outbound-udp-domain-cached") == {"echoed": True, "shared-peer": True}
            methods, auth, address_type, host, port = upstream.requests.get(timeout=TIMEOUT)
            results["outbound-udp-associate"] = {
                "method": methods, "authenticated": auth, "type": address_type,
                "target": host, "port": port, "single-association": upstream.requests.empty(),
            }
            def connections(snapshot, source):
                return [
                    entry for entry in snapshot["connections"] or []
                    if entry["metadata"]["sourcePort"] == str(source.getsockname()[1])
                ]

            snapshot = wait_snapshot(controller, lambda snapshot: connections(snapshot, client))
            entry = connections(snapshot, client)[0]
            results["outbound-udp-connection"] = {
                "chains": entry["chains"], "network": entry["metadata"]["network"],
                "remote": entry["metadata"]["remoteDestination"],
            }
            control = upstream.associations.get(timeout=TIMEOUT)
            control.shutdown(socket.SHUT_RDWR)
            wait_snapshot(controller, lambda snapshot: not connections(snapshot, client))
            results["outbound-udp-control-close"] = True

            upstream.udp_relay = alternate_relay
            upstream.relay_address = "127.0.0.2"
            datagram = b"\x00\x00\x00" + socks_address(LOOPBACK, 10032) + b"explicit address"
            alternate_client.sendto(datagram, (LOOPBACK, proxy))
            forwarded, peer = alternate_relay.recvfrom(65535)
            assert forwarded == datagram
            alternate_relay.sendto(forwarded, peer)
            echoed, _ = alternate_client.recvfrom(65535)
            snapshot = wait_snapshot(controller, lambda snapshot: connections(snapshot, alternate_client))
            entry = connections(snapshot, alternate_client)[0]
            results["outbound-udp-explicit-relay"] = {
                "echoed": echoed == datagram, "remote": entry["metadata"]["remoteDestination"],
            }
    return results
