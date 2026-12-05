import json
import socket

from connection_cases import DOWN, UP, wait_snapshot
from controller_cases import LOOPBACK, SECRET, TIMEOUT
from dns_cases import dns_upstream, upstream_response
from geoip_cases import mmdb_data
from reload_cases import available_ports, wait_for_controller
from udp_cases import udp_socket


DESTINATION = "127.0.0.2"
DOMAIN = "resolve.asn.test"


def exercise_asn(
    binary, running_service, check_config, echo_origin, probe, wait_for_forwarding,
    socks_request, socks_address,
):
    results = {}
    records = {
        "127.0.0.1/32": {
            "autonomous_system_number": 64512,
            "autonomous_system_organization": "Fixture Source",
        },
        "127.0.0.2/32": {
            "autonomous_system_number": 64513,
            "autonomous_system_organization": "Fixture Target",
        },
        "::1/128": {"autonomous_system_number": 64514},
    }
    maxmind = {"ASN.mmdb": mmdb_data("GeoLite2-ASN", records)}

    def respond(packet, queries, protocol):
        return upstream_response(packet, queries, protocol, {(DOMAIN + ".", 1): (DESTINATION, 120)})

    with (
        dns_upstream(respond) as dns,
        echo_origin(DESTINATION) as target,
        echo_origin("::1") as target6,
        echo_origin() as ready,
        socket.socket() as tcp_origin,
        udp_socket(DESTINATION, timeout=TIMEOUT) as udp_origin,
    ):
        tcp_origin.bind((DESTINATION, 0))
        tcp_origin.listen()
        tcp_origin.settimeout(TIMEOUT)
        tcp_port = tcp_origin.getsockname()[1]
        udp_port = udp_origin.getsockname()[1]
        mixed, controller = available_ports(2, udp=True)
        config = {
            "mixed-port": mixed,
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "dns": {
                "enable": True, "use-system-hosts": False,
                "nameserver": [f"{LOOPBACK}:{dns.server_address[1]}"],
            },
            "rule-providers": {"asns": {
                "type": "inline", "behavior": "classical", "payload": ["IP-ASN,64513,no-resolve"],
            }},
        }
        ready_port = ready.server_address[1]
        target_port = target.server_address[1]

        def configuration(rules):
            return json.dumps(config | {"rules": [f"DST-PORT,{ready_port},DIRECT", *rules, "MATCH,DIRECT"]})

        def route(label, rule, host, port, policy, files=maxmind):
            with running_service(binary, configuration([rule]), mixed, files):
                wait_for_forwarding(mixed, "socks5", LOOPBACK, ready_port)
                results[f"asn-route-{label}"] = bool(probe(mixed, host, port, "socks5", policy)["payload"])

        for rule, label in (
            ("IP-ASN,64513,DIRECT", "valid"),
            ("IP-ASN,AS64513,DIRECT", "literal-prefix"),
            ("IP-ASN,064513,DIRECT", "literal-leading-zero"),
            ("IP-ASN,,DIRECT", "empty"),
        ):
            results[f"asn-config-{label}"] = check_config(binary, configuration([rule]), files=maxmind)

        for label, rule, host, port, policy in (
            ("ipv4", "IP-ASN,64513,REJECT", DESTINATION, target_port, "REJECT"),
            ("ipv6", "IP-ASN,64514,REJECT", "::1", target6.server_address[1], "REJECT"),
            ("source", "SRC-IP-ASN,64512,REJECT", DESTINATION, target_port, "REJECT"),
            ("src-parameter", "IP-ASN,64512,REJECT,src", DESTINATION, target_port, "REJECT"),
            ("resolved", "IP-ASN,64513,REJECT", DOMAIN, target_port, "REJECT"),
            ("no-resolve", "IP-ASN,64513,REJECT,no-resolve", DOMAIN, target_port, "DIRECT"),
            ("prefix", "IP-ASN,AS64513,REJECT", DESTINATION, target_port, "DIRECT"),
            ("leading-zero", "IP-ASN,064513,REJECT", DESTINATION, target_port, "DIRECT"),
            ("classical", "RULE-SET,asns,REJECT", DESTINATION, target_port, "REJECT"),
            ("classical-src", "RULE-SET,asns,REJECT,src", DESTINATION, target_port, "DIRECT"),
            ("logical", "AND,((IP-ASN,64513),(NETWORK,TCP)),REJECT", DESTINATION, target_port, "REJECT"),
        ):
            route(label, rule, host, port, policy)

        dbip = {"asn.mmdb": mmdb_data("DBIP-ASN-Lite (compat=GeoLite2-ASN)", records)}
        ipinfo = {"ASN.mmdb": mmdb_data("ipinfo generic_asn_free.mmdb", {
            "127.0.0.2/32": {"asn": "AS64513", "name": "Fixture Target"},
        })}
        route("dbip", "IP-ASN,64513,REJECT", DESTINATION, target_port, "REJECT", dbip)
        route("ipinfo", "IP-ASN,64513,REJECT", DESTINATION, target_port, "REJECT", ipinfo)
        route("missing-record", "IP-ASN,0,REJECT", DESTINATION, target_port, "REJECT", {
            "ASN.mmdb": mmdb_data("GeoLite2-ASN", {"127.0.0.1/32": records["127.0.0.1/32"]}),
        })

        def connection(port):
            state = wait_snapshot(controller, lambda state: any(
                item["metadata"]["destinationPort"] == str(port) and item["upload"] >= len(UP)
                for item in state["connections"] or []
            ))
            item = next(item for item in state["connections"]
                        if item["metadata"]["destinationPort"] == str(port))
            metadata = item["metadata"]
            return [item["rule"], item["rulePayload"], metadata["sourceIPASN"], metadata["destinationIPASN"]]

        for label, rules, files in (
            ("both", ["IP-ASN,64500,REJECT", "SRC-IP-ASN,64512,DIRECT"], maxmind),
            ("ipinfo", ["IP-ASN,64513,DIRECT"], ipinfo),
            ("swapped", ["RULE-SET,asns,REJECT,src"], maxmind),
        ):
            with running_service(binary, configuration(rules), mixed, files):
                wait_for_controller(controller)
                wait_for_forwarding(mixed, "socks5", LOOPBACK, ready_port)
                with socket.create_connection((LOOPBACK, mixed), timeout=TIMEOUT) as client:
                    with client.makefile("rb") as stream:
                        reply = socks_request(client, stream, 1, DESTINATION, tcp_port, UP)
                    assert reply["header"] == "05000001", reply
                    peer, _ = tcp_origin.accept()
                    with peer, peer.makefile("rb") as origin:
                        peer.settimeout(TIMEOUT)
                        assert origin.read(len(UP)) == UP
                        results[f"asn-controller-tcp-{label}"] = connection(tcp_port)

        with running_service(binary, configuration(["IP-ASN,64513,DIRECT"]), mixed, maxmind):
            wait_for_controller(controller)
            wait_for_forwarding(mixed, "socks5", LOOPBACK, ready_port)
            with udp_socket(timeout=TIMEOUT) as client:
                address = socks_address(DESTINATION, udp_port)
                client.sendto(b"\0\0\0" + address + UP, (LOOPBACK, mixed))
                data, peer = udp_origin.recvfrom(65535)
                assert data == UP
                udp_origin.sendto(DOWN, peer)
                assert client.recv(65535) == b"\0\0\0" + address + DOWN
                results["asn-controller-udp"] = connection(udp_port)
    return results
