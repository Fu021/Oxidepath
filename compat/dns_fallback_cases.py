import json
from threading import Event

from dns_cases import (
    LOOPBACK, RECORD_TYPES, dns_config, dns_query, dns_upstream, read_name, upstream_response,
)


PRIMARY = {
    ("clean.test.", 1): ("192.0.2.8", 120),
    ("filtered.test.", 1): ("203.0.113.8", 120),
    ("filtered.test.", 28): ("2001:db8:1::8", 120),
    ("filtered-group.test.", 1): ("203.0.113.9", 120),
    ("mapped.test.", 28): ("::ffff:203.0.113.8", 120),
    ("alias.test.", 5): ("main-target.test.", 120),
    ("eager.test.", 1): ("192.0.2.8", 120),
    ("eager-filtered.test.", 1): ("203.0.113.8", 120),
}
BACKUP = {
    ("clean.test.", 1): ("198.51.100.8", 120),
    ("filtered.test.", 1): ("198.51.100.8", 120),
    ("filtered.test.", 28): ("2001:db8:2::8", 120),
    ("mapped.test.", 28): ("2001:db8:2::8", 120),
    ("child.backup.test.", 1): ("198.51.100.8", 120),
    ("policy.backup.test.", 1): ("198.51.100.8", 120),
    ("alias.test.", 5): ("backup-target.test.", 120),
    ("nxdomain.test.", 1): ("198.51.100.8", 120),
    ("servfail.test.", 1): ("198.51.100.8", 120),
    ("eager.test.", 1): ("198.51.100.8", 120),
    ("eager-filtered.test.", 1): ("198.51.100.8", 120),
    ("timeout.test.", 1): ("198.51.100.8", 120),
    ("dial.fallback.test.", 1): (LOOPBACK, 120),
}


def exercise_dns_fallback(binary, running_service, check_config, routing_probe):
    results = {}
    backup_started = Event()

    def primary_response(packet, queries, protocol):
        host, _ = read_name(packet, 12)
        if host == "eager.test.":
            assert backup_started.wait(2), "eager fallback did not query both upstreams"
        response = upstream_response(packet, queries, protocol, PRIMARY)
        if host == "timeout.test.":
            return None
        if host == "servfail.test.":
            return response[:2] + b"\x81\x82" + response[4:]
        return response

    def backup_response(packet, queries, protocol):
        host, _ = read_name(packet, 12)
        response = upstream_response(packet, queries, protocol, BACKUP)
        if host == "eager.test.":
            backup_started.set()
        if host == "refused.backup.test.":
            return response[:2] + b"\x81\x85" + response[4:]
        return response

    def policy_response(packet, queries, protocol):
        answers = {("policy.backup.test.", 1): ("192.0.2.9", 120)}
        return upstream_response(packet, queries, protocol, answers)

    with (
        dns_upstream(primary_response) as primary,
        dns_upstream(backup_response) as backup,
        dns_upstream(policy_response) as policy,
    ):
        backup_address = f"tcp://{LOOPBACK}:{backup.server_address[1]}"
        policy_address = f"udp://{LOOPBACK}:{policy.server_address[1]}"
        servers = (("primary", "udp", primary), ("fallback", "tcp", backup), ("policy", "udp", policy))
        filters = {
            "geoip": False,
            "ipcidr": ["203.0.113.15/24", "2001:db8:1::/48"],
            "domain": ["+.backup.test"],
        }

        def settings(options):
            return "".join(f"  {key}: {json.dumps(value)}\n" for key, value in options.items())

        def observe(port, host, kind, protocol="udp", *, timeout=8):
            query_type = RECORD_TYPES[kind]
            before = [server.queries[(wire, host, query_type)] for _, wire, server in servers]
            response = dns_query(port, host, kind, protocol=protocol, timeout=timeout)
            return {
                "response": response,
                "upstreams": [
                    name for (name, wire, server), count in zip(servers, before, strict=True)
                    if server.queries[(wire, host, query_type)] > count
                ],
            }

        options = {
            "fallback": [backup_address],
            "fallback-filter": filters,
            "fallback-lazy-query": True,
            "nameserver-policy": {"policy.backup.test": policy_address},
        }
        for name, override in (
            ("valid", {}),
            ("invalid-address", {"fallback": ["unknown://127.0.0.1"]}),
            ("invalid-cidr", {"fallback-filter": filters | {"ipcidr": ["not-a-cidr"]}}),
            ("invalid-domain", {"fallback-filter": filters | {"domain": ["bad..test"]}}),
            ("ignored-empty", {"fallback": [], "fallback-filter": filters | {"ipcidr": ["not-a-cidr"]}}),
        ):
            with dns_config(primary, True, settings=settings(options | override)) as (config, _):
                results[f"dns-fallback-config-{name}"] = check_config(binary, config)

        with dns_config(primary, True, settings=settings(options)) as (config, port):
            with running_service(binary, config, port):
                for name, host, kind in (
                    ("lazy-clean", "clean.test.", "A"),
                    ("lazy-ipv4", "filtered.test.", "A"),
                    ("lazy-ipv6", "filtered.test.", "AAAA"),
                    ("mapped-ipv4", "mapped.test.", "AAAA"),
                    ("domain-only", "child.backup.test.", "A"),
                    ("policy-first", "policy.backup.test.", "A"),
                    ("cname", "alias.test.", "CNAME"),
                    ("skip-https", "child.backup.test.", "HTTPS"),
                    ("primary-nxdomain", "nxdomain.test.", "A"),
                    ("primary-servfail", "servfail.test.", "A"),
                    ("fallback-nxdomain", "filtered-group.test.", "A"),
                    ("fallback-refused", "refused.backup.test.", "A"),
                ):
                    results[f"dns-fallback-{name}"] = observe(port, host, kind)
                cached = observe(port, "filtered.test.", "A")
                results["dns-fallback-cached"] = {
                    "answer": cached["response"]["answers"][0][-1],
                    "upstreams": cached["upstreams"],
                }
                results["dns-fallback-lazy-timeout"] = observe(port, "timeout.test.", "A")

        eager = {name: value for name, value in options.items() if name != "fallback-lazy-query"}
        with dns_config(primary, True, settings=settings(eager)) as (config, port):
            with running_service(binary, config, port):
                results["dns-fallback-eager-clean"] = observe(port, "eager.test.", "A", protocol="tcp")
                results["dns-fallback-eager-filtered"] = observe(port, "eager-filtered.test.", "A")
                results["dns-fallback-eager-timeout"] = observe(port, "timeout.test.", "A")

        with dns_config(primary, False, settings=settings(options)) as (config, _):
            connection = routing_probe(
                binary, "mixed-port", "1.1", "DIRECT", ["MATCH,DIRECT"], "dial.fallback.test", config,
            )
            results["dns-fallback-dial"] = {
                "connection": connection,
                "primary-queried": primary.queries[("udp", "dial.fallback.test.", 1)] > 0,
                "fallback-queried": backup.queries[("tcp", "dial.fallback.test.", 1)] > 0,
            }
    return results
