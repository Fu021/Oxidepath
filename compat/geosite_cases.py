import json

from controller_cases import LOOPBACK, SECRET, request
from dns_cases import dns_query, dns_upstream, upstream_response
from dns_fake_ip_rule_cases import observe_address
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import wait_for_count


def varint(number):
    encoded = bytearray()
    while number >= 128:
        encoded.append((number & 127) | 128)
        number >>= 7
    return bytes(encoded) + bytes([number])


def field(tag, value):
    if isinstance(value, int):
        return varint(tag << 3) + varint(value)
    if isinstance(value, str):
        value = value.encode()
    return varint((tag << 3) | 2) + varint(len(value)) + value


def geosite_data():
    def group(name, entries):
        body = field(1, name)
        for kind, domain, attrs in entries:
            record = field(1, kind) + field(2, domain)
            for attribute in attrs:
                record += field(3, field(1, attribute) + field(2, 0))
            body += field(2, record)
        return field(1, body)

    return (
        group("CN", [(3, "fixture-cn.test", ())])
        + group("FIXTURE", [
            (0, "keyword-part", ()),
            (1, r"^rx[0-9]+\.geo\.test$", ()),
            (2, "suffix.geo.test", ("local",)),
            (3, "exact.geo.test", ("LOCAL", "extra")),
        ])
        + group("OTHER", [(3, "other.geo.test", ())])
    )


def exercise_geosite(binary, running_service, check_config, echo_origin, probe, wait_for_forwarding):
    results = {}
    domains = (
        "exact.geo.test", "EXACT.geo.test", "sub.exact.geo.test", "suffix.geo.test",
        "nested.suffix.geo.test", "rx12.geo.test", "RX12.geo.test",
        "with-keyword-part.test", "WITH-KEYWORD-PART.test", "other.geo.test", "unmatched.test",
    )
    files = {"geosite.dat": geosite_data()}
    ports = available_ports(3, udp=True)
    mixed, listen, controller = ports
    settings = {
        "enable": True, "listen": f"{LOOPBACK}:{listen}", "use-system-hosts": False,
    }
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
    }
    for label, rule in (
        ("valid", "GEOSITE,fixture,REJECT"),
        ("missing-group", "GEOSITE,missing,REJECT"),
        ("empty-group", "GEOSITE,@local,REJECT"),
        ("empty-attribute", "GEOSITE,fixture@,REJECT"),
        ("unknown-attribute", "GEOSITE,fixture@missing,REJECT"),
    ):
        results[f"geosite-config-{label}"] = check_config(
            binary, json.dumps(config | {"rules": [rule]}), files=files,
        )

    with echo_origin() as target:
        hosts = {domain.lower(): LOOPBACK for domain in domains}
        routes = config | {
            "hosts": hosts,
            "rule-providers": {
                "Regional": {
                    "type": "inline", "behavior": "classical", "payload": ["GEOSITE,OTHER"],
                },
                "Live": {"type": "file", "behavior": "classical", "path": "./live.yaml"},
            },
            "rules": [
                "AND,((GEOSITE,Fixture),(NETWORK,TCP)),REJECT",
                "RULE-SET,Regional,REJECT", "RULE-SET,Live,REJECT", "MATCH,DIRECT",
            ],
        }
        rule_files = files | {"live.yaml": "payload:\n  - GEOSITE,OTHER\n"}
        with running_service(binary, json.dumps(routes), mixed, rule_files) as directory:
            wait_for_controller(controller)
            assert wait_for_count(controller, "Live", 1)
            target_port = target.server_address[1]
            wait_for_forwarding(mixed, "socks5", LOOPBACK, target_port)
            for domain in (
                "exact.geo.test", "sub.exact.geo.test", "nested.suffix.geo.test",
                "rx12.geo.test", "with-keyword-part.test", "other.geo.test", "unmatched.test",
            ):
                policy = "DIRECT" if domain in ("sub.exact.geo.test", "unmatched.test") else "REJECT"
                observation = probe(mixed, domain, target_port, "socks5", policy)
                results[f"geosite-route-{domain}"] = bool(observation["payload"])
            (directory / "live.yaml").write_text("payload:\n  - GEOSITE,!FIXTURE\n", encoding="utf-8")
            results["geosite-provider-refresh"] = request(
                controller, "/providers/rules/Live", "PUT",
            )["status"]
            for host, policy in (("unmatched.test", "REJECT"), ("sub.exact.geo.test", "REJECT"), (LOOPBACK, "DIRECT")):
                observation = probe(mixed, host, target_port, "socks5", policy)
                results[f"geosite-provider-refreshed-{host}"] = bool(observation["payload"])

    answers = {(name.lower() + ".", 1): ("203.0.113.10", 120) for name in domains}

    def respond(packet, queries, protocol):
        return upstream_response(packet, queries, protocol, answers)

    with dns_upstream(respond) as primary, dns_upstream(respond) as selected:
        primary_address = f"{LOOPBACK}:{primary.server_address[1]}"
        selected_address = f"{LOOPBACK}:{selected.server_address[1]}"
        common = settings | {"nameserver": [primary_address]}
        dns = common | {"nameserver-policy": {"GeOsItE:Fixture,OTHER": selected_address}}
        with running_service(binary, json.dumps(config | {"dns": dns}), listen, files):
            for name in domains:
                key = ("udp", name.lower() + ".", 1)
                before = selected.queries[key]
                dns_query(listen, name + ".", "A")
                results[f"geosite-policy-{name}"] = selected.queries[key] > before

        dns = common | {
            "fallback": [selected_address], "fallback-lazy-query": True,
            "fallback-filter": {"geoip": False, "geosite": ["fixture@local"]},
        }
        with running_service(binary, json.dumps(config | {"dns": dns}), listen, files):
            for name in ("exact.geo.test", "nested.suffix.geo.test", "rx12.geo.test", "unmatched.test"):
                key = ("udp", name + ".", 1)
                before = (primary.queries[key], selected.queries[key])
                dns_query(listen, name + ".", "A")
                results[f"geosite-fallback-{name}"] = [
                    primary.queries[key] > before[0], selected.queries[key] > before[1],
                ]

        for mode, filters in (
            ("blacklist", ["GeOsItE:Fixture@local@extra,OTHER"]),
            ("whitelist", ["geosite:fixture@local"]),
            ("rule", ["GEOSITE,fixture@local,fake-ip", "GEOSITE,!other,real-ip"]),
        ):
            dns = common | {
                "enhanced-mode": "fake-ip", "fake-ip-filter-mode": mode, "fake-ip-filter": filters,
            }
            with running_service(binary, json.dumps(config | {"dns": dns}), listen, files):
                for name in ("exact.geo.test", "nested.suffix.geo.test", "rx12.geo.test", "other.geo.test"):
                    results[f"geosite-fake-ip-{mode}-{name}"] = observe_address(primary, listen, name)
    return results
