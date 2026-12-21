import json
from ipaddress import ip_address, ip_network

from controller_cases import LOOPBACK, SECRET, request
from dns_cases import FIXTURE, dns_query, dns_upstream, upstream_response
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import wait_for_count


FAKE_NETWORKS = {"A": ip_network("198.18.0.0/16"), "AAAA": ip_network("fd00::/120")}


def observe_address(upstream, port, name, kind="A"):
    domain = name + "."
    key = ("udp", domain.lower(), 1 if kind == "A" else 28)
    before = upstream.queries[key]
    response = dns_query(port, domain, kind)
    addresses = [
        "fake-ip" if ip_address(record[-1]) in FAKE_NETWORKS[kind] else record[-1]
        for record in response["answers"]
    ]
    return [addresses, upstream.queries[key] > before, response["flags"]]


def exercise_fake_ip_rules(binary, running_service, check_config):
    answers = FIXTURE | {
        ("a12.regex.test.", 1): ("203.0.113.12", 120),
        ("node-2.deep.wild.test.", 1): ("203.0.113.13", 120),
        ("node-22.deep.wild.test.", 1): ("203.0.113.14", 120),
        ("classical.test.", 1): ("203.0.113.15", 120),
        ("live.test.", 1): ("203.0.113.16", 120),
        ("updated.test.", 1): ("203.0.113.17", 120),
        ("hosts.test.", 1): ("203.0.113.18", 120),
        ("exact.test.", 1): ("203.0.113.19", 120),
        ("mixed.filter.test.", 1): ("203.0.113.20", 120),
        ("node-3.deep.wild.test.", 1): ("203.0.113.21", 120),
        ("lower.regex.test.", 1): ("203.0.113.22", 120),
    }

    def respond(packet, queries, protocol):
        return upstream_response(packet, queries, protocol, answers)

    with dns_upstream(respond) as upstream:
        dns_port, controller = available_ports(2, udp=True)
        providers = {
            "Domain": {"type": "inline", "behavior": "domain", "payload": ["dial.test"]},
            "Classical": {
                "type": "inline", "behavior": "classical",
                "payload": ["DOMAIN-KEYWORD,classical", "IP-CIDR,0.0.0.0/0"],
            },
            "CIDR": {"type": "inline", "behavior": "ipcidr", "payload": ["0.0.0.0/0"]},
            "Live": {"type": "file", "behavior": "domain", "path": "./live.yaml"},
        }
        settings = {
            "enable": True, "ipv6": True, "use-system-hosts": False,
            "listen": f"{LOOPBACK}:{dns_port}", "enhanced-mode": "fake-ip",
            "nameserver": [f"{LOOPBACK}:{upstream.server_address[1]}"],
            "fake-ip-range6": "fd00::1/120", "fake-ip-filter-mode": "rule",
        }
        config = {
            "ipv6": True, "rule-providers": providers, "hosts": {"hosts.test": "192.0.2.18"},
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        }

        def configuration(filters):
            return json.dumps(config | {"dns": settings | {"fake-ip-filter": filters}})

        results = {
            f"dns-fake-ip-rule-config-{label}": check_config(binary, configuration([rule]))
            for label, rule in (
                ("valid", "MATCH,REAL-IP"),
                ("action", "MATCH,DIRECT"),
                ("missing-action", "DOMAIN,forward.test"),
                ("unknown-set", "RULE-SET,Missing,real-ip"),
                ("cidr-set", "RULE-SET,CIDR,real-ip"),
                ("ip-cidr", "IP-CIDR,127.0.0.1/32,real-ip"),
                ("invalid-regex", "DOMAIN-REGEX,[,real-ip"),
            )
        }

        rules = [
            "DOMAIN,forward.test,real-ip",
            "DOMAIN,exact.test,real-ip",
            r"DOMAIN-REGEX,(?-i)^lower\.regex\.test$,real-ip",
            "DOMAIN,prefer-fake.test,fake-ip",
            "DOMAIN-KEYWORD,prefer,real-ip",
            "DOMAIN-KEYWORD,canonical,real-ip",
            "DOMAIN-SUFFIX,filter.test,REAL-IP",
            r"DOMAIN-REGEX,^A[0-9]{1,2}\.regex\.test$,real-ip",
            "DOMAIN-WILDCARD,node-?*.wild.test,real-ip",
            "DOMAIN-WILDCARD,node-??.deep.wild.test,fake-ip",
            "RULE-SET,Domain,real-ip",
            "RULE-SET,Classical,real-ip",
            "RULE-SET,Live,real-ip",
        ]
        files = {"live.yaml": "payload:\n  - live.test\n"}
        with running_service(binary, configuration(rules), dns_port, files) as directory:
            wait_for_controller(controller)
            assert wait_for_count(controller, "Live", 1)
            for label, name, kind in (
                ("exact", "forward.test", "A"),
                ("ipv6-real", "forward.test", "AAAA"),
                ("ipv6-fake", "prefer-fake.test", "AAAA"),
                ("fake-over-real", "prefer-fake.test", "A"),
                ("keyword", "canonical.test", "A"),
                ("uppercase", "CANONICAL.test", "A"),
                ("mixed-exact", "ExAcT.Test", "A"),
                ("mixed-suffix", "Mixed.Filter.TEST", "A"),
                ("mixed-wildcard", "NODE-3.Deep.Wild.TEST", "A"),
                ("mixed-regex", "Lower.Regex.TEST", "A"),
                ("suffix", "real.filter.test", "A"),
                ("regex", "a12.regex.test", "A"),
                ("wildcard", "node-2.deep.wild.test", "A"),
                ("first-match", "node-22.deep.wild.test", "A"),
                ("domain-set", "dial.test", "A"),
                ("classical-set", "classical.test", "A"),
                ("unmatched", "missing.test", "A"),
                ("static-host", "hosts.test", "A"),
                ("file-before", "live.test", "A"),
            ):
                results[f"dns-fake-ip-rule-{label}"] = observe_address(upstream, dns_port, name, kind)
            (directory / "live.yaml").write_text("payload:\n  - updated.test\n", encoding="utf-8")
            results["dns-fake-ip-rule-file-refresh"] = request(
                controller, "/providers/rules/Live", "PUT",
            )["status"]
            results["dns-fake-ip-rule-file-added"] = observe_address(upstream, dns_port, "updated.test")
            results["dns-fake-ip-rule-file-removed"] = observe_address(upstream, dns_port, "live.test")
        for label, filters in (
            ("empty", []),
            ("match", ["MATCH,real-ip"]),
            ("wildcard-one", ["DOMAIN-WILDCARD,node-?.deep.wild.test,real-ip"]),
        ):
            with running_service(binary, configuration(filters), dns_port, files):
                name = "node-22.deep.wild.test" if label == "wildcard-one" else "forward.test"
                results[f"dns-fake-ip-rule-{label}"] = observe_address(upstream, dns_port, name)
    return results


def exercise_fake_ip_lists(binary, fixtures, running_service, check_config):
    answers = FIXTURE | {
        ("classical.test.", 1): ("203.0.113.21", 120),
        ("sub.edge.test.", 1): ("203.0.113.22", 120),
        ("live.test.", 1): ("203.0.113.23", 120),
        ("updated.test.", 1): ("203.0.113.24", 120),
    }

    def respond(packet, queries, protocol):
        return upstream_response(packet, queries, protocol, answers)

    with dns_upstream(respond) as upstream:
        dns_port, controller = available_ports(2, udp=True)
        providers = {
            "Domain": {"type": "inline", "behavior": "domain", "payload": ["dial.test", "dial-v6.test"]},
            "Classical": {
                "type": "inline", "behavior": "classical",
                "payload": ["DOMAIN,Classical.test", "IP-CIDR,0.0.0.0/0"],
            },
            "CIDR": {"type": "inline", "behavior": "ipcidr", "payload": ["0.0.0.0/0"]},
            "Mrs": {"type": "file", "behavior": "domain", "format": "mrs", "path": "./domains.mrs"},
            "Live": {"type": "file", "behavior": "domain", "path": "./live.yaml"},
        }
        config = {
            "ipv6": True, "rule-providers": providers,
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        }
        settings = {
            "enable": True, "ipv6": True, "use-system-hosts": False,
            "listen": f"{LOOPBACK}:{dns_port}", "enhanced-mode": "fake-ip",
            "nameserver": [f"{LOOPBACK}:{upstream.server_address[1]}"],
            "fake-ip-range6": "fd00::1/120",
        }

        def configuration(mode, filters):
            return json.dumps(config | {"dns": settings | {
                "fake-ip-filter-mode": mode, "fake-ip-filter": filters,
            }})

        results = {
            f"dns-fake-ip-list-config-{label}": check_config(binary, configuration("blacklist", [entry]))
            for label, entry in (
                ("mixed-case", "RuLe-SeT:Domain,Classical"),
                ("unknown", "rule-set:missing"),
                ("unknown-in-list", "rule-set:Domain,missing"),
                ("wrong-name-case", "rule-set:domain"),
                ("cidr", "rule-set:CIDR"),
                ("empty", "rule-set:"),
                ("trailing-comma", "rule-set:Domain,"),
            )
        }
        files = {"domains.mrs": fixtures["domains"], "live.yaml": "payload:\n  - live.test\n"}
        filters = ["RuLe-SeT:Domain,Classical", "rule-set:Mrs,Live", "+.filter.test"]

        for mode in ("blacklist", "whitelist"):
            with running_service(binary, configuration(mode, filters), dns_port, files) as directory:
                wait_for_controller(controller)
                assert wait_for_count(controller, "Live", 1)
                assert wait_for_count(controller, "Mrs", 6)
                for label, name, kind in (
                    ("domain", "dial.test", "A"),
                    ("domain-uppercase", "DIAL.TEST", "A"),
                    ("domain-ipv6", "dial-v6.test", "AAAA"),
                    ("classical", "classical.test", "A"),
                    ("classical-uppercase", "CLASSICAL.TEST", "A"),
                    ("mrs", "sub.edge.test", "A"),
                    ("literal", "real.filter.test", "A"),
                    ("unmatched", "forward.test", "A"),
                    ("before", "live.test", "A"),
                ):
                    results[f"dns-fake-ip-list-{mode}-{label}"] = observe_address(upstream, dns_port, name, kind)
                (directory / "live.yaml").write_text("payload:\n  - updated.test\n", encoding="utf-8")
                results[f"dns-fake-ip-list-{mode}-refresh"] = request(
                    controller, "/providers/rules/Live", "PUT",
                )["status"]
                results[f"dns-fake-ip-list-{mode}-removed"] = observe_address(upstream, dns_port, "live.test")
                results[f"dns-fake-ip-list-{mode}-added"] = observe_address(upstream, dns_port, "updated.test")
    return results
