import json
from pathlib import Path
import socket
import tempfile
from urllib.parse import quote

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from outbound_cases import socks_upstream
from reload_cases import available_ports, update, wait_for_controller
from udp_cases import dropped, udp_socket, wait_for_udp


def selector(name, members, **options):
    return {"name": name, "type": "select", "proxies": members} | options


def group_config(groups):
    return f"proxy-groups: {json.dumps(groups, ensure_ascii=False)}\n"


def select(controller, group, choice, headers=None):
    return request(
        controller, f"/proxies/{quote(group, safe='')}", "PUT",
        headers=headers, value={"name": choice},
    )


def group_view(controller, group, prefix="proxies"):
    response = request(controller, f"/{prefix}/{quote(group, safe='')}")
    assert response["status"] == 200, response
    return {
        field: response["body"][field]
        for field in ("type", "name", "all", "now", "udp", "hidden", "icon", "testUrl", "emptyFallback")
    }


def chains_for(controller, client):
    source = str(client.getsockname()[1])

    def matches(entry):
        return str(entry["metadata"]["sourcePort"]) == source

    snapshot = wait_snapshot(controller, lambda current: any(
        matches(entry) for entry in current["connections"] or []
    ))
    entry = next(entry for entry in snapshot["connections"] if matches(entry))
    return {field: entry[field] for field in ("chains", "providerChains", "rule")}


def exercise_groups(
    binary, running_service, echo_origin, wait_for_forwarding, probe, open_local,
    socks_request, socks_address, check_config,
):
    results = {}
    for label, groups in (
        ("unknown-member", [selector("Outer", ["Missing"])]),
        ("no-members", [selector("Outer", [])]),
        ("duplicate-name", [selector("Outer", ["DIRECT"])] * 2),
        ("reserved-name", [selector("DIRECT", ["REJECT"])]),
        ("self-cycle", [selector("Outer", ["Outer"])]),
        ("nested-cycle", [selector("Outer", ["Inner"]), selector("Inner", ["Outer", "DIRECT"])]),
        ("implicit-global-member", [selector("Outer", ["GLOBAL"])]),
        ("group-fallback", [selector("Inner", ["DIRECT"]), selector(
            "Outer", ["DIRECT"], **{"empty-fallback": "Inner"},
        )]),
        ("unknown-fallback", [selector("Outer", ["DIRECT"], **{"empty-fallback": "Missing"})]),
        ("explicit-global", [selector("GLOBAL", ["DIRECT"])]),
        ("default-provider-name", [selector("default", ["DIRECT"])]),
        ("empty-name", [selector("", ["DIRECT"])]),
        ("invalid-type", [selector("Outer", ["DIRECT"], type="unknown")]),
    ):
        results[f"group-config-{label}"] = check_config(binary, group_config(groups))

    proxy, controller = available_ports(2)
    with (
        echo_origin() as ready, echo_origin() as origin, udp_socket() as udp_origin,
        udp_socket() as gated_origin, socks_upstream() as relay, tempfile.TemporaryDirectory() as directory,
    ):
        ready_port = ready.server_address[1]
        target = origin.server_address[1]
        udp_address = socks_address(LOOPBACK, udp_origin.getsockname()[1])
        gated_port = gated_origin.getsockname()[1]
        gated_address = socks_address(LOOPBACK, gated_port)
        outer = "上层"
        relay_proxy = {
            "type": "socks5", "name": "Relay", "server": LOOPBACK, "port": relay.server_address[1],
        }
        groups = [
            selector(outer, ["Inner", "DIRECT"]),
            selector(
                "Inner", ["REJECT", "Relay", "DIRECT"],
                hidden=True, icon="group-icon", **{"default-selected": "Relay"},
            ),
            selector("No UDP", ["DIRECT"], **{"disable-udp": True}),
            selector("Invalid default", ["DIRECT", "REJECT"], **{"default-selected": "Missing"}),
            selector("Include", ["REJECT"], **{"include-all-proxies": True}),
            selector("Fallback", ["Relay"], **{"exclude-type": "socks5", "empty-fallback": "REJECT"}),
        ]
        fixed = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nproxies: {json.dumps([relay_proxy])}\n"
            f"rules: ['DST-PORT,{ready_port},DIRECT', 'DST-PORT,{gated_port},No UDP',"
            f" 'MATCH,{outer}', 'MATCH,DIRECT']\n"
        )
        config = fixed + group_config(groups)
        without_storage = config + "profile: {store-selected: false}\n"
        results["group-config-valid"] = check_config(binary, config)
        with running_service(binary, config, proxy, directory=Path(directory)):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            for group in (outer, "Inner", "No UDP", "Invalid default", "Include", "Fallback", "GLOBAL"):
                results[f"group-view-{group}"] = group_view(controller, group)
            listing = request(controller, "/proxies")["body"]["proxies"]
            results["group-in-proxies"] = sorted(
                name for name, item in listing.items() if item["type"] == "Selector"
            )
            results["group-in-group-list"] = sorted(
                item["name"] for item in request(controller, "/group")["body"]["proxies"]
            )
            results["group-detail"] = group_view(controller, outer, prefix="group")
            results["group-non-group-detail"] = request(controller, "/group/DIRECT")
            providers = request(controller, "/providers/proxies")["body"]["providers"]
            results["group-provider-members"] = {
                name: [item["name"] for item in provider["proxies"]]
                for name, provider in providers.items()
            }
            results["group-update-unauthorized"] = select(controller, "Inner", "DIRECT", headers={})
            results["group-update-invalid-member"] = select(controller, "Inner", "Missing")
            results["group-update-invalid-body"] = request(controller, "/proxies/Inner", "PUT", value=[])
            results["group-delete"] = request(controller, "/proxies/Inner", "DELETE")
            with open_local(proxy) as client, client.makefile("rb") as stream:
                handshake = socks_request(client, stream, 1, LOOPBACK, target, b"before")
                assert handshake["header"] == "05000001", handshake
                assert stream.read(6) == b"before"
                results["group-tcp-via-socks"] = {
                    "chains": chains_for(controller, client),
                    "upstream-target-matches": relay.requests.get(timeout=TIMEOUT)[-2:] == (LOOPBACK, target),
                }
                with udp_socket() as udp:
                    wait_for_udp(udp, proxy, udp_origin, udp_address)
                    results["group-udp-member-unsupported"] = chains_for(controller, udp)
                with udp_socket() as udp:
                    wait_for_udp(udp, proxy, gated_origin, gated_address)
                    results["group-udp-disabled"] = chains_for(controller, udp)
                results["group-update-reject"] = select(controller, "Inner", "REJECT")
                client.sendall(b"after")
                results["group-switch-existing-stream"] = stream.read(5) == b"after"
                results["group-switch-rejected-tcp"] = not probe(
                    proxy, LOOPBACK, target, "socks5", "REJECT"
                )["payload"]
                with udp_socket() as udp:
                    results["group-switch-rejected-udp"] = dropped(udp, proxy, udp_origin, udp_address)

            results["group-update-direct"] = select(controller, "Inner", "DIRECT")
            results["group-switch-direct-tcp"] = probe(proxy, LOOPBACK, target, "socks5", "DIRECT")["payload"]
            with udp_socket() as udp:
                wait_for_udp(udp, proxy, udp_origin, udp_address)
                results["group-udp-via-nested"] = chains_for(controller, udp)
            results["group-global-select"] = select(controller, "GLOBAL", "REJECT")
            results["group-global-mode"] = request(controller, "/configs", "PATCH", value={"mode": "global"})
            results["group-global-bypasses-rule"] = not probe(
                proxy, LOOPBACK, ready_port, "socks5", "REJECT"
            )["payload"]
            results["group-reload-status"] = update(controller, payload=config)
            results["group-reload-selection"] = {
                name: group_view(controller, name)["now"] for name in ("Inner", "GLOBAL")
            }
            changed = fixed + group_config([
                group | {"proxies": ["REJECT", "Relay"]} if group["name"] == "Inner" else group
                for group in groups
            ])
            results["group-reload-missing-member"] = {
                "reload": update(controller, payload=changed)["status"],
                "now": group_view(controller, "Inner")["now"],
            }
        with running_service(binary, without_storage, proxy, directory=Path(directory)):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["group-storage-disabled-start"] = group_view(controller, "Inner")["now"]
            results["group-storage-disabled-set"] = select(controller, "Inner", "REJECT")
            results["group-storage-disabled-now"] = group_view(controller, "Inner")["now"]
            results["group-storage-disabled-reload"] = {
                "reload": update(controller, payload=without_storage)["status"],
                "now": group_view(controller, "Inner")["now"],
            }
        with running_service(binary, config, proxy, directory=Path(directory)):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["group-restart-selection"] = {
                name: group_view(controller, name)["now"] for name in ("Inner", "GLOBAL")
            }
    return results


def exercise_group_udp(
    binary, running_service, echo_origin, wait_for_forwarding, socks_address,
):
    proxy, controller = available_ports(2)
    with (
        udp_socket() as relay, udp_socket() as client, udp_socket() as new_client,
        socks_upstream(udp_relay=relay) as upstream, echo_origin() as ready,
    ):
        relay.settimeout(TIMEOUT)
        client.settimeout(TIMEOUT)
        new_client.settimeout(TIMEOUT)
        ready_port = ready.server_address[1]
        address = socks_address(LOOPBACK, 10047)
        proxy_config = {
            "name": "UDP Relay", "type": "socks5", "server": LOOPBACK,
            "port": upstream.server_address[1], "udp": True,
        }
        groups = [selector("Outer", ["Inner", "DIRECT"]), selector("Inner", ["UDP Relay", "REJECT"])]
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nproxies: {json.dumps([proxy_config])}\n"
            f"rules: ['DST-PORT,{ready_port},DIRECT', 'MATCH,Outer']\n"
            + group_config(groups)
        )
        with running_service(binary, config, proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results = {"group-udp-relay-advertised": group_view(controller, "Outer")["udp"]}

            def echo(datagram):
                client.sendto(datagram, (LOOPBACK, proxy))
                forwarded, peer = relay.recvfrom(65535)
                assert forwarded == datagram, forwarded.hex()
                relay.sendto(forwarded, peer)
                return client.recvfrom(65535)[0] == datagram

            datagram = b"\0\0\0" + address + b"first"
            results["group-udp-relay-first"] = echo(datagram)
            results["group-udp-relay-chains"] = chains_for(controller, client)
            results["group-udp-relay-association"] = {
                "target": list(upstream.requests.get(timeout=TIMEOUT)[-2:]),
                "one-association": upstream.requests.empty(),
            }
            results["group-udp-relay-select-reject"] = select(controller, "Inner", "REJECT")
            results["group-udp-relay-existing-session"] = echo(b"\0\0\0" + address + b"second")
            new_client.sendto(datagram, (LOOPBACK, proxy))
            relay.settimeout(0.35)
            try:
                relay.recvfrom(65535)
            except TimeoutError:
                results["group-udp-relay-new-session-rejected"] = True
            else:
                results["group-udp-relay-new-session-rejected"] = False
            control = upstream.associations.get(timeout=TIMEOUT)
            control.shutdown(socket.SHUT_RDWR)
            wait_snapshot(controller, lambda current: not any(
                str(entry["metadata"]["sourcePort"]) == str(client.getsockname()[1])
                for entry in current["connections"] or []
            ))
            results["group-udp-relay-control-close"] = True
    return results
