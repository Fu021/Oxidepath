from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
import socket
import tempfile
import time

from anytls_cases import PASSWORD
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from dns_cases import FIXTURE, dns_query, dns_upstream, upstream_response
from proxy_provider_cases import proxy_file, wait_for_members
from reload_cases import available_ports, update, wait_for_controller
from remote_provider_cases import rule_origin, set_response
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


HOST = "anytls-daily.invalid"
RESPONSE = b"oxidepath daily client check\n"
RESTARTS = 10
REPLACEMENT_IP = "203.0.113.42"


def alternate_dns(packet, queries, transport):
    answers = FIXTURE | {("forward.test.", 1): (REPLACEMENT_IP, 120)}
    return upstream_response(packet, queries, transport, answers=answers)


def http_probe(proxy, origin, mode, socks_request):
    with closing(HTTPConnection(LOOPBACK, proxy, timeout=TIMEOUT)) as client:
        path = "/probe"
        if mode == "forward":
            path = f"http://{HOST}:{origin}{path}"
        elif mode == "connect":
            client.set_tunnel(HOST, origin, headers={"Host": f"{HOST}:{origin}"})
        else:
            client.connect()
            with client.sock.makefile("rb") as stream:
                reply = socks_request(client.sock, stream, 1, HOST, origin)
            if not reply.get("header", "").startswith("050000"):
                return False
        client.request("GET", path, headers={"Host": f"{HOST}:{origin}", "Connection": "close"})
        with client.getresponse() as reply:
            return reply.status == 200 and reply.read() == RESPONSE


def wait_for_forwarding(proxy, origin, socks_request, stage):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if http_probe(proxy, origin, "forward", socks_request):
                return
        except ConnectionError:
            pass
        time.sleep(0.02)
    raise AssertionError(f"{stage}: AnyTLS did not resume HTTP forwarding")


def upstream_config(port, certificate, private_key):
    return json.dumps({
        "listeners": [{
            "name": "Upstream", "type": "anytls", "listen": LOOPBACK, "port": port,
            "users": {"fixture": PASSWORD}, "certificate": certificate, "private-key": private_key,
        }],
        "hosts": {HOST: LOOPBACK},
        "rules": ["MATCH,DIRECT"],
    })


def subscription_node(port, name):
    return proxy_file({
        "type": "anytls", "name": name, "server": LOOPBACK, "port": port,
        "password": PASSWORD, "sni": "anytls.test", "udp": True,
    })


def exercise_linux_daily(
    binary, reference, running_service, socks_address, socks_request, *, restarts=RESTARTS,
    on_forwarding=None,
):
    with (
        tempfile.TemporaryDirectory() as temporary,
        rule_origin() as origin, rule_origin() as subscription,
        dns_upstream() as dns_first, dns_upstream(alternate_dns) as dns_second,
        udp_socket(timeout=TIMEOUT) as udp_origin, udp_socket(timeout=TIMEOUT) as udp_client,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "anytls-daily",
            "subjectAltName=DNS:anytls.test\nextendedKeyUsage=serverAuth\n",
        )
        primary, alternate, proxy, controller, dns_port = available_ports(5, udp=True)
        primary_config = upstream_config(primary, certificate.read_text(), key.read_text())
        alternate_config = upstream_config(alternate, certificate.read_text(), key.read_text())
        address = socks_address(*udp_origin.getsockname())
        set_response(origin, "/probe", RESPONSE)

        def client_config(nameserver):
            return json.dumps({
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "log-level": "debug",
                "proxy-providers": {
                    "daily": {
                        "type": "http", "url": f"http://{LOOPBACK}:{subscription.server_port}/active",
                        "path": "daily.yaml", "proxy": "DIRECT",
                    },
                },
                "proxy-groups": [{"name": "Use", "type": "select", "use": ["daily"]}],
                "rules": ["MATCH,Use"],
                "dns": {
                    "enable": True, "listen": f"{LOOPBACK}:{dns_port}", "ipv6": False,
                    "use-system-hosts": False,
                    "nameserver": [f"udp://{LOOPBACK}:{nameserver.server_address[1]}"],
                },
            })

        def verify_forwarding(stage, *, wait=False):
            if wait:
                wait_for_forwarding(proxy, origin.server_port, socks_request, stage)
            else:
                assert http_probe(proxy, origin.server_port, "forward", socks_request), stage
            for mode in ("connect", "socks"):
                assert http_probe(proxy, origin.server_port, mode, socks_request), (stage, mode)
            round_trip(udp_client, proxy, udp_origin, address, address, payload=stage.encode())

        def forwarded(stage):
            verify_forwarding(stage, wait=True)
            if on_forwarding is not None:
                on_forwarding(stage, verify_forwarding)

        def unavailable(mode):
            try:
                return not http_probe(proxy, origin.server_port, mode, socks_request)
            except ConnectionError:
                return True

        set_response(subscription, "/active", subscription_node(primary, "First"), '"first"')
        with (
            running_service(binary, client_config(dns_first), proxy, environment={
                "SSL_CERT_FILE": str(authority[0]),
            }),
            socket.create_connection((LOOPBACK, proxy), timeout=TIMEOUT) as control,
            control.makefile("rb") as stream,
        ):
            wait_for_controller(controller)
            reply = socks_request(control, stream, 3, *udp_client.getsockname())
            assert reply.get("header", "").startswith("050000"), reply
            with running_service(reference, primary_config, primary):
                assert wait_for_members(controller, "Use", ["First"]) == "First"
                assert dns_query(dns_port, "forward.test.", "A")["answers"][0][-1] == "203.0.113.7"
                forwarded("initial")

            for iteration in range(restarts):
                assert request(controller, "/version")["status"] == 200
                assert unavailable("forward"), iteration
                assert unavailable("socks"), iteration
                with running_service(reference, primary_config, primary):
                    forwarded(f"restart-{iteration + 1}")

            set_response(subscription, "/active", subscription_node(alternate, "Second"), '"second"')
            with running_service(reference, alternate_config, alternate):
                assert request(controller, "/providers/proxies/daily", "PUT")["status"] == 204
                assert wait_for_members(controller, "Use", ["Second"]) == "Second"
                forwarded("subscription-refresh")
                assert update(controller, payload=client_config(dns_second))["status"] == 204
                assert dns_query(dns_port, "forward.test.", "A")["answers"][0][-1] == REPLACEMENT_IP
                forwarded("dns-reload")

        return {
            "linux-daily-anytls-restarts": restarts,
            "linux-daily-subscription-and-dns-reload": True,
        }
