import json

from dns_cases import LOOPBACK, RECORD_TYPES, dns_config, dns_query, dns_upstream


def exercise_dns_policy(binary, running_service, check_config):
    results = {}
    with dns_upstream() as primary, dns_upstream() as exact, dns_upstream() as suffix:
        servers = (("primary", primary), ("exact", exact), ("suffix", suffix))
        endpoints = {
            label: f"udp://{LOOPBACK}:{server.server_address[1]}"
            for label, server in (("exact", exact), ("suffix", suffix))
        }
        policy = {
            "test": endpoints["exact"],
            "+.test": endpoints["suffix"],
            "FORWARD.test": [endpoints["exact"]],
            "cache.test,canonical.test": endpoints["exact"],
            "no-resolve.test": [],
            "*.wild.test": endpoints["exact"],
        }

        for name, rules in (
            ("valid", policy),
            ("empty-map", {}),
            ("null-map", None),
            ("invalid-domain", {"bad..test": endpoints["exact"]}),
            ("comma-whitespace", {"forward.test, canonical.test": endpoints["exact"]}),
            ("unknown-rule-set", {"rule-set:unknown": endpoints["exact"]}),
            ("non-string", {"forward.test": 42}),
            ("invalid-address", {"forward.test": [endpoints["exact"], "unknown://127.0.0.1"]}),
        ):
            settings = f"  nameserver-policy: {json.dumps(rules)}\n"
            with dns_config(primary, True, settings=settings) as (config, _):
                results[f"dns-policy-config-{name}"] = check_config(binary, config)

        settings = f"  nameserver-policy: {json.dumps(policy)}\n"
        with dns_config(primary, True, settings=settings) as (config, port):
            with running_service(binary, config, port):
                for name, host, kind in (
                    ("exact-a", "forward.test.", "A"),
                    ("exact-aaaa", "forward.test.", "AAAA"),
                    ("exact-cname", "forward.test.", "CNAME"),
                    ("comma-first", "cache.test.", "A"),
                    ("comma-second", "canonical.test.", "A"),
                    ("empty", "no-resolve.test.", "A"),
                    ("suffix", "dial.test.", "A"),
                    ("suffix-apex-overrides-earlier-exact", "test.", "A"),
                    ("wildcard", "one.wild.test.", "A"),
                    ("wildcard-depth", "two.one.wild.test.", "A"),
                    ("policy-nxdomain", "missing.test.", "A"),
                    ("unmatched", "outside.invalid.", "A"),
                ):
                    key = ("udp", host, RECORD_TYPES[kind])
                    previous = {label: server.queries[key] for label, server in servers}
                    response = dns_query(port, host, kind)
                    results[f"dns-policy-{name}"] = {
                        "response": response,
                        "upstreams": [
                            label for label, server in servers if server.queries[key] > previous[label]
                        ],
                    }
    return results
