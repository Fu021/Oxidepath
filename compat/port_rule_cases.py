import json

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller
from udp_cases import PAYLOAD, dropped, udp_socket, wait_for_udp


def exercise_port_rules(
    binary, running_service, check_config, echo_origin, wait_for_forwarding, probe, socks_address,
):
    results = {}
    for label, rule in (
        ("reversed-range", "DST-PORT,2048-1024,DIRECT"),
        ("bracketed-range", "DST-PORT,[1024-2048]/53,DIRECT"),
        ("wrapped-port", "DST-PORT,65537,DIRECT"),
        ("max-port", "DST-PORT,65535,DIRECT"),
        ("range-overflow", "SRC-PORT,80-65536,DIRECT"),
        ("list-overflow", "IN-PORT,443/65536,DIRECT"),
        ("uid-overflow", "UID,4294967296,DIRECT"),
        ("dscp-overflow", "DSCP,256,DIRECT"),
        ("wildcard", "DST-PORT,*,DIRECT"),
        ("empty-range", "SRC-PORT,//,DIRECT"),
        ("invalid-range", "IN-PORT,1-2-3,DIRECT"),
        ("range-limit", f"DST-PORT,{'/'.join(['53'] * 29)},DIRECT"),
        ("invalid-network", "NETWORK,ICMP,DIRECT"),
    ):
        results[f"port-rule-config-{label}"] = check_config(binary, json.dumps({"rules": [rule]}))

    with (
        echo_origin() as wanted, echo_origin() as excluded, echo_origin() as ready,
        udp_socket() as origin, udp_socket() as allowed_client, udp_socket() as denied_client,
    ):
        proxy, controller, alternate = available_ports(3, udp=True)
        target = wanted.server_address[1]
        excluded_port = excluded.server_address[1]
        ready_port = ready.server_address[1]
        source_port = allowed_client.getsockname()[1]
        udp_port = origin.getsockname()[1]
        config = {
            "mixed-port": proxy,
            "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET,
            "listeners": [{"name": "Other", "type": "mixed", "listen": LOOPBACK, "port": alternate}],
            "rule-providers": {
                "network-ports": {
                    "type": "inline",
                    "behavior": "classical",
                    "payload": [f"DST-PORT,{target}-{target - 1}/0"],
                }
            },
            "rules": [
                f"DST-PORT,{ready_port},DIRECT",
                f"AND,((NETWORK,tCp),(IN-PORT,{proxy}),(RULE-SET,network-ports)),DIRECT",
                f"AND,((NETWORK,UDP),(SRC-PORT,0/{source_port}),(DST-PORT,{udp_port})),DIRECT",
                "NETWORK,UDP,REJECT",
                "MATCH,REJECT",
            ],
        }
        with running_service(binary, json.dumps(config), proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["port-rule-destination-allowed"] = bool(
                probe(proxy, LOOPBACK, target, "socks5", "DIRECT")["payload"]
            )
            results["port-rule-destination-excluded"] = not probe(
                proxy, LOOPBACK, excluded_port, "socks5", "REJECT"
            )["payload"]
            results["port-rule-listener-excluded"] = not probe(
                alternate, LOOPBACK, target, "socks5", "REJECT"
            )["payload"]
            address = socks_address(LOOPBACK, udp_port)
            wait_for_udp(allowed_client, proxy, origin, address)
            results["port-rule-udp-source-allowed"] = True
            results["port-rule-udp-source-excluded"] = dropped(
                denied_client, proxy, origin, b"\0\0\0" + address + PAYLOAD
            )
            rules = request(controller, "/rules")["body"]["rules"]
            results["port-rule-network-display"] = [rules[3]["type"], rules[3]["payload"]]
    return results
