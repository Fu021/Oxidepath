from contextlib import closing
import json
import socket

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from health_cases import delay_query, health_origin, health_relay, wait_for
from http_outbound_cases import definition
from inbound_cases import connect_request, socks_auth
from reload_cases import available_ports, wait_for_controller
from udp_cases import udp_socket, wait_for_udp


def load_balance(name, members, **options):
    return {"name": name, "type": "load-balance", "proxies": members} | options


def observe_relay(relays, host, port):
    target = ("CONNECT", f"{host}:{port}")
    selected = []
    for name, relay in relays.items():
        while not relay.requests.empty():
            if relay.requests.get_nowait() == target:
                selected.append(name)
    assert len(selected) == 1, (target, selected)
    return selected[0]


def exercise_load_balance(
    binary, running_service, check_config, echo_origin, wait_for_forwarding, probe,
    open_local, socks_address, payload, reply,
):
    results = {}
    for label, options in (
        ("default", {}),
        ("empty-options", {"strategy": "", "hash-key": ""}),
        ("bad-strategy", {"strategy": "random"}),
        ("bad-key", {"hash-key": "source"}),
        ("round-robin-key", {"strategy": "round-robin", "hash-key": "in-user"}),
        ("hash-key", {"strategy": "consistent-hashing", "hash-key": "in-user"}),
        ("sticky-key", {"strategy": "sticky-sessions", "hash-key": "in-user"}),
    ):
        groups = [load_balance("Pool", ["DIRECT"], **options)]
        results[f"load-balance-config-{label}"] = check_config(
            binary, json.dumps({"proxy-groups": groups})
        )

    with (
        health_origin() as origin, health_relay(LOOPBACK) as first,
        health_relay(LOOPBACK) as second, echo_origin() as destination, echo_origin() as ready,
        udp_socket() as udp_origin, udp_socket() as balanced_udp_origin, udp_socket() as udp_client,
    ):
        for server in (origin, first, second):
            server.socket.listen(32)
        proxy, controller, authenticated = available_ports(3)
        target = destination.server_address[1]
        ready_port = ready.server_address[1]
        url = f"http://{LOOPBACK}:{origin.server_port}/load-balance"
        health = {"url": url, "expected-status": "204", "timeout": 500, "interval": 300}
        relays = {"First": first, "Second": second}
        members = list(relays)
        groups = [
            load_balance("Round", members, strategy="round-robin", **health),
            load_balance("Hash", members, **health),
            load_balance("Sticky", members, strategy="sticky-sessions", **health),
            load_balance("Account", members, **{"hash-key": "in-user"}, **health),
            load_balance("StickyAccount", members, strategy="sticky-sessions",
                         **{"hash-key": "in-user"}, **health),
            load_balance("NoUdp", members, **{"disable-udp": True}, **health),
            load_balance("Datagrams", ["DIRECT", "COMPATIBLE"], strategy="round-robin", **health),
            {"name": "Outer", "type": "select", "proxies": ["Round"]},
        ]
        config = {
            "mixed-port": proxy,
            "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET,
            "listeners": [{
                "name": "Login", "type": "socks", "listen": LOOPBACK, "port": authenticated,
                "users": [{"username": "operator", "password": "balance-pass"}],
            }],
            "proxies": [definition(relay, name) for name, relay in relays.items()],
            "proxy-groups": groups,
            "rules": [
                f"AND,((NETWORK,TCP),(DST-PORT,{ready_port})),DIRECT",
                f"AND,((NETWORK,UDP),(DST-PORT,{balanced_udp_origin.getsockname()[1]})),Datagrams",
                "NETWORK,UDP,NoUdp",
                "NETWORK,UDP,DIRECT",
                "AND,((IN-NAME,Login),(DOMAIN-SUFFIX,sticky-login.test)),StickyAccount",
                "IN-NAME,Login,Account",
                "DOMAIN-SUFFIX,hash.co.uk,Hash",
                "DOMAIN-SUFFIX,sticky.test,Sticky",
                "MATCH,Outer",
            ],
        }
        with running_service(binary, json.dumps(config), proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            for node in members:
                wait_for(
                    lambda: request(controller, f"/proxies/{node}")["body"]["extra"]
                    .get(url, {}).get("alive") is True,
                    f"load-balance health for {node}",
                )

            def view(name):
                return request(controller, f"/group/{name}")["body"]

            def forward(host, login=False):
                if login:
                    with closing(open_local(authenticated)) as client, client.makefile("rb") as stream:
                        assert socks_auth(client, stream, "balance-pass") == ["0502", "0100"]
                        assert connect_request(client, stream, socks_address(host, target)) == "05000001"
                        client.sendall(payload)
                        client.shutdown(socket.SHUT_WR)
                        response = stream.read().hex()
                else:
                    response = probe(proxy, host, target, "socks5", "DIRECT")["payload"]
                assert response == reply.hex(), (host, response)
                return observe_relay(relays, host, target)

            round_view = view("Round")
            results["load-balance-controller"] = {
                "type": round_view["type"], "members": round_view["all"],
                "udp": round_view["udp"], "now-present": "now" in round_view,
                "fixed-present": "fixed" in round_view,
                "expected": round_view["expectedStatus"], "url-matches": round_view["testUrl"] == url,
                "no-udp": view("NoUdp")["udp"],
            }
            results["load-balance-manual-selection"] = [
                request(controller, "/proxies/Round", "PUT", value={"name": "Second"})["status"],
                request(controller, "/proxies/Round", "DELETE")["status"],
            ]
            results["load-balance-round-robin"] = [forward("round.test") for _ in range(4)]
            results["load-balance-registrable-domain"] = len({
                forward(f"service-{index}.hash.co.uk") for index in range(12)
            }) == 1
            results["load-balance-sticky"] = all(
                forward(host) == forward(host) for host in ("one.sticky.test", "two.sticky.test")
            )
            results["load-balance-inbound-user"] = len({
                forward(f"target-{index}.test", login=True) for index in range(12)
            }) == 1
            results["load-balance-sticky-user"] = len({
                forward(f"target-{index}.sticky-login.test", login=True) for index in range(12)
            }) == 1
            address = socks_address(*udp_origin.getsockname())
            wait_for_udp(udp_client, proxy, udp_origin, address)
            results["load-balance-disable-udp-fallthrough"] = True

            balanced_address = socks_address(*balanced_udp_origin.getsockname())
            chosen = []
            with udp_socket() as first_client, udp_socket() as second_client:
                for client in (first_client, second_client):
                    wait_for_udp(client, proxy, balanced_udp_origin, balanced_address)
                    source = str(client.getsockname()[1])

                    def connection(snapshot):
                        return next((
                            entry for entry in snapshot["connections"] or []
                            if entry["metadata"]["network"] == "udp"
                            and entry["metadata"]["sourcePort"] == source
                        ), None)

                    chosen.append(connection(wait_snapshot(controller, connection))["chains"])
            results["load-balance-udp-round-robin"] = chosen

            first.enabled = False
            delay = request(controller, "/group/Round/delay" + delay_query(url, "204"))
            assert delay["status"] == 200, delay
            assert not request(controller, "/proxies/First")["body"]["extra"][url]["alive"]
            results["load-balance-health-skip"] = {
                "successful-probes": sorted(delay["body"]),
                "round": [forward("round.test") for _ in range(2)],
                "hash": forward("service.hash.co.uk"),
            }
            first.enabled = True
            delay = request(controller, "/group/Round/delay" + delay_query(url, "204"))
            assert delay["status"] == 200, delay
            results["load-balance-health-recovery"] = {
                "successful-probes": sorted(delay["body"]),
                "round": [forward("round.test") for _ in range(2)],
            }
    return results
