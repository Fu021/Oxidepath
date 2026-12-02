import json
import subprocess

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import rule_origin, set_response, wait_for_count
from rule_provider_cases import inventory


def mrs_fixtures(reference, directory):
    fixtures = {}
    for name, behavior, entries in (
        ("domains", "domain", "+.edge.test\nexact.test\nexact.test\n*.wild.test\n.only.test\n阻断.test\n"),
        ("networks", "ipcidr", "127.0.0.2/32\n127.0.0.3/32\n127.0.0.4/32\n::1/128\n"),
        ("replacement", "domain", "replacement.test\n"),
    ):
        source = directory / (name + ".txt")
        output = source.with_suffix(".mrs")
        source.write_text(entries, encoding="utf-8")
        subprocess.run(
            [reference, "convert-ruleset", behavior, "text", source, output],
            check=True, capture_output=True, timeout=TIMEOUT,
        )
        fixtures[name] = output.read_bytes()
    return fixtures


def exercise_mrs(binary, fixtures, running_service, echo_origin, wait_for_forwarding, probe):
    with rule_origin() as server, echo_origin() as origin, echo_origin() as ready:
        proxy, controller = available_ports(2)
        remote_port = server.server_address[1]
        remote = f"http://{LOOPBACK}:{remote_port}/rule.mrs"
        set_response(server, "/rule.mrs", fixtures["domains"], '"first"')
        hosts = (
            "Edge.test", "sub.edge.test", "exact.test", "sub.exact.test",
            "one.wild.test", "two.one.wild.test", "only.test", "sub.only.test",
            "阻断.test", "replacement.test",
        )
        providers = {
            "domains": {
                "type": "http", "behavior": "domain", "format": "mrs",
                "url": remote, "path": "./cached.mrs",
            },
            "networks": {
                "type": "file", "behavior": "ipcidr", "format": "mrs",
                "path": "./networks.mrs", "payload": ["127.0.0.1/32"],
            },
        }
        ready_port = ready.server_address[1]
        target_port = origin.server_address[1]
        config = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\n"
            f"hosts: {json.dumps(dict.fromkeys(hosts, LOOPBACK))}\n"
            f"rule-providers: {json.dumps(providers)}\n"
            f"rules:\n  - DST-PORT,{ready_port},DIRECT\n  - DST-PORT,{remote_port},DIRECT\n"
            "  - RULE-SET,domains,REJECT\n  - RULE-SET,networks,REJECT,no-resolve\n  - MATCH,DIRECT\n"
        )
        files = {"networks.mrs": fixtures["networks"]}
        with running_service(binary, config, proxy, files) as directory:
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            assert wait_for_count(controller, "domains", 6)
            assert wait_for_count(controller, "networks", 4)
            results = {"provider-mrs-inventory": inventory(controller)}
            results["provider-mrs-byte-identical-cache"] = (
                (directory / "cached.mrs").read_bytes() == fixtures["domains"]
            )
            results["provider-mrs-domain-matches"] = {
                host: bool(probe(proxy, host, target_port, "socks5", policy)["payload"])
                for host, policy in zip(hosts, (
                    "REJECT", "REJECT", "REJECT", "DIRECT", "REJECT",
                    "DIRECT", "DIRECT", "REJECT", "REJECT", "DIRECT",
                ), strict=True)
            }
            for address in ("127.0.0.2", "127.0.0.3", "127.0.0.4", "::1"):
                with echo_origin(address) as destination:
                    response = probe(proxy, address, destination.server_address[1], "socks5", "REJECT")
                    results[f"provider-mrs-cidr-{address}"] = (
                        not response["payload"] and not destination.contacted.is_set()
                    )
            with echo_origin("127.0.0.5") as destination:
                results["provider-mrs-cidr-outside-range"] = bool(
                    probe(proxy, "127.0.0.5", destination.server_address[1], "socks5", "DIRECT")[
                        "payload"
                    ]
                )
            set_response(server, "/rule.mrs", fixtures["networks"], '"mismatch"')
            results["provider-mrs-wrong-behavior"] = request(
                controller, "/providers/rules/domains", "PUT"
            )["status"]
            set_response(server, "/rule.mrs", b"invalid zstd", '"corrupt"')
            results["provider-mrs-corrupt-update"] = request(
                controller, "/providers/rules/domains", "PUT"
            )["status"]
            results["provider-mrs-corrupt-keeps-rules"] = not bool(
                probe(proxy, "exact.test", target_port, "socks5", "REJECT")["payload"]
            )
            results["provider-mrs-corrupt-keeps-cache"] = (
                (directory / "cached.mrs").read_bytes() == fixtures["domains"]
            )
            set_response(server, "/rule.mrs", fixtures["replacement"], '"replacement"')
            results["provider-mrs-replacement"] = request(
                controller, "/providers/rules/domains", "PUT"
            )
            results["provider-mrs-replacement-matches"] = (
                not probe(proxy, "replacement.test", target_port, "socks5", "REJECT")["payload"]
                and bool(probe(proxy, "exact.test", target_port, "socks5", "DIRECT")["payload"])
            )
    return results
