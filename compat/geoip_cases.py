import json
from ipaddress import ip_address, ip_network

from controller_cases import LOOPBACK, SECRET
from dns_cases import dns_query, dns_upstream, upstream_response
from geosite_cases import field, geosite_data
from reload_cases import available_ports, update, wait_for_controller


PRIMARY = {
    ("in-cn.test.", 1): ("203.0.113.10", 120),
    ("outside-cn.test.", 1): ("198.51.100.12", 120),
    ("lan.test.", 1): ("192.168.0.12", 120),
    ("shared.test.", 1): ("100.64.0.12", 120),
    ("ipv6-in-cn.test.", 28): ("2001:db8:1::12", 120),
    ("ipv6-outside-cn.test.", 28): ("2001:db8:2::12", 120),
    ("ipv6-lan.test.", 28): ("fc00::12", 120),
    ("mapped.test.", 28): ("::ffff:203.0.113.10", 120),
    ("resolve.test.", 1): (LOOPBACK, 120),
}


def geoip_data():
    def entry(name, networks, *, reverse=False):
        group = field(1, name)
        for network in map(ip_network, networks):
            group += field(2, field(1, network.network_address.packed) + field(2, network.prefixlen))
        return field(1, group + (field(3, 1) if reverse else b""))

    return (
        entry("CN", ["203.0.113.0/24", "127.0.0.1/32", "::1/128", "2001:db8:1::/48"])
        + entry("TEST", ["198.51.100.0/24"], reverse=True)
    )


def mmdb_data(database_type, records):
    def encode(value):
        if isinstance(value, dict):
            return bytes([0xE0 | len(value)]) + b"".join(
                encode(key) + encode(item) for key, item in value.items()
            )
        if isinstance(value, list):
            return bytes([len(value), 4]) + b"".join(map(encode, value))
        if isinstance(value, int):
            data = value.to_bytes((value.bit_length() + 7) // 8, "big")
            return bytes([0xC0 | len(data)]) + data
        data = value.encode("utf-8")
        if len(data) < 29:
            return bytes([0x40 | len(data)]) + data
        return bytes([0x40 | 29, len(data) - 29]) + data

    nodes = [[None, None]]
    networks = [(ip_network(prefix), record) for prefix, record in records.items()]
    ipv6 = any(network.version == 6 for network, _ in networks)
    width = 128 if ipv6 else 32
    for network, record in networks:
        address = int(network.network_address)
        prefix = network.prefixlen + (96 if ipv6 and network.version == 4 else 0)
        current = 0
        for bit in range(width - 1, width - 1 - prefix, -1):
            index = (address >> bit) & 1
            if bit == width - prefix:
                nodes[current][index] = encode(record)
            else:
                if nodes[current][index] is None:
                    nodes[current][index] = len(nodes)
                    nodes.append([None, None])
                current = nodes[current][index]

    tree = bytearray()
    data = bytearray()
    for node in nodes:
        for pointer in node:
            if pointer is None:
                pointer = len(nodes)
            elif isinstance(pointer, bytes):
                record = pointer
                pointer = len(nodes) + 16 + len(data)
                data.extend(record)
            tree.extend(pointer.to_bytes(3, "big"))
    metadata = encode({
        "binary_format_major_version": 2,
        "binary_format_minor_version": 0,
        "build_epoch": 0,
        "database_type": database_type,
        "description": {"en": "Oxidepath fixture"},
        "ip_version": 6 if ipv6 else 4,
        "languages": ["en"],
        "node_count": len(nodes),
        "record_size": 24,
    })
    return bytes(tree + bytes(16) + data) + b"\xab\xcd\xefMaxMind.com" + metadata


def exercise_geoip(binary, running_service, check_config, echo_origin, probe, wait_for_forwarding):
    results = {}
    dat = {"GeoIP.dat": geoip_data()}
    metadata = mmdb_data("Meta-geoip0", {
        "127.0.0.1/32": "cn",
        "203.0.113.0/24": ["cn", "test"],
        "198.51.100.0/24": ["us"],
    })
    databases = {
        "meta": {"geoip.metadb": metadata},
        "sing": {"geoip.db": mmdb_data("sing-geoip", {"203.0.113.0/24": "cn"})},
        "country": {"Country.mmdb": mmdb_data(
            "GeoIP2-Country", {"203.0.113.0/24": {"country": {"iso_code": "CN"}}},
        )},
    }

    def primary_response(packet, queries, transport):
        return upstream_response(packet, queries, transport, PRIMARY)

    def backup_response(packet, queries, transport):
        return upstream_response(packet, queries, transport, {
            (name, kind): ("192.0.2.12" if kind == 1 else "2001:db8:3::12", 120)
            for name, kind in PRIMARY
        })

    with (
        dns_upstream(primary_response) as primary,
        dns_upstream(backup_response) as backup,
        echo_origin() as target,
        echo_origin() as ready,
        echo_origin("::1") as ipv6_target,
    ):
        mixed, listen = available_ports(2, udp=True)
        settings = {
            "enable": True, "ipv6": True, "use-system-hosts": False,
            "nameserver": [f"{LOOPBACK}:{primary.server_address[1]}"],
        }
        route_config = {
            "mixed-port": mixed, "geodata-mode": True, "dns": settings,
            "rule-providers": {"regional": {
                "type": "inline", "behavior": "classical", "payload": ["GEOIP,CN,no-resolve"],
            }},
        }
        for label, rule, host, port, policy in (
            ("destination", "GEOIP,CN,REJECT", LOOPBACK, target.server_address[1], "REJECT"),
            ("ipv6", "GEOIP,cn,REJECT", "::1", ipv6_target.server_address[1], "REJECT"),
            ("source", "SRC-GEOIP,cN,REJECT", LOOPBACK, target.server_address[1], "REJECT"),
            ("src-parameter", "GEOIP,cn,REJECT,src", LOOPBACK, target.server_address[1], "REJECT"),
            ("inverted", "GEOIP,!CN,REJECT", LOOPBACK, target.server_address[1], "DIRECT"),
            ("reverse-field", "GEOIP,TEST,REJECT", LOOPBACK, target.server_address[1], "DIRECT"),
            ("resolved", "GEOIP,cn,REJECT", "resolve.test", target.server_address[1], "REJECT"),
            ("no-resolve", "GEOIP,cn,REJECT,no-resolve", "resolve.test", target.server_address[1], "DIRECT"),
            ("classical", "RULE-SET,regional,REJECT", LOOPBACK, target.server_address[1], "REJECT"),
            ("logical", "AND,((GEOIP,cn),(NETWORK,TCP)),REJECT", LOOPBACK, target.server_address[1], "REJECT"),
        ):
            rules = [f"DST-PORT,{ready.server_address[1]},DIRECT", rule, "MATCH,DIRECT"]
            config = json.dumps(route_config | {"rules": rules})
            with running_service(binary, config, mixed, dat):
                wait_for_forwarding(mixed, "socks5", LOOPBACK, ready.server_address[1])
                results[f"geoip-route-{label}"] = bool(probe(mixed, host, port, "socks5", policy)["payload"])

        for label, config, files in (
            ("dat-missing-country", {"geodata-mode": True, "rules": ["GEOIP,missing,DIRECT"]}, dat),
            ("mmdb-missing-country", {"rules": ["GEOIP,missing,DIRECT"]}, databases["meta"]),
            ("lan-without-database", {"rules": ["GEOIP,lan,DIRECT"]}, {}),
        ):
            results[f"geoip-config-{label}"] = check_config(binary, json.dumps(config), files=files)

        dns = settings | {
            "listen": f"{LOOPBACK}:{listen}",
            "fallback": [f"{LOOPBACK}:{backup.server_address[1]}"],
            "fallback-lazy-query": True,
        }

        def observe(label, files, filters, names, *, dat_mode=False):
            config = json.dumps({
                "geodata-mode": dat_mode, "dns": dns | {"fallback-filter": filters},
            })
            with running_service(binary, config, listen, files):
                for name, kind in names:
                    domain = name + "."
                    key = ("udp", domain, 1 if kind == "A" else 28)
                    before = backup.queries[key]
                    answers = dns_query(listen, domain, kind)["answers"]
                    results[f"geoip-fallback-{label}-{name}"] = [
                        [str(ip_address(record[-1])) for record in answers],
                        backup.queries[key] > before,
                    ]

        ipv4 = (("in-cn.test", "A"), ("outside-cn.test", "A"))
        lan = (("lan.test", "A"), ("shared.test", "A"), ("ipv6-lan.test", "AAAA"))
        observe("dat", dat, {}, ipv4 + lan + (
            ("ipv6-in-cn.test", "AAAA"), ("ipv6-outside-cn.test", "AAAA"), ("mapped.test", "AAAA"),
        ), dat_mode=True)
        observe("negated", dat, {"geoip-code": "!CN"}, ipv4, dat_mode=True)
        observe("lan-ipcidr", {}, {"geoip-code": "LAN", "ipcidr": ["192.168.0.0/16"]}, ipv4 + lan)
        for label, files in databases.items():
            observe(label, files, {}, ipv4)
        observe("meta-second-code", databases["meta"], {"geoip-code": "test"}, ipv4)
        observe("meta-negated-name", databases["meta"], {"geoip-code": "!CN"}, ipv4)
    return results


def exercise_geodata_reload(binary, running_service, echo_origin, probe, wait_for_forwarding):
    results = {}
    altered_ip = field(1, field(1, "CN") + field(2, field(1, ip_address("203.0.113.0").packed) + field(2, 24)))
    altered_site = (
        field(1, field(1, "CN") + field(2, field(1, 3) + field(2, "fixture-cn.test")))
        + field(1, field(1, "FIXTURE") + field(2, field(1, 3) + field(2, "other.test")))
        + field(1, field(1, "NEW") + field(2, field(1, 3) + field(2, "exact.geo.test")))
    )
    for label, filename, initial, altered, rule, host in (
        ("ip", "GeoIP.dat", geoip_data(), altered_ip, "GEOIP,CN,REJECT", LOOPBACK),
        ("site", "geosite.dat", geosite_data(), altered_site,
         "GEOSITE,FIXTURE,REJECT", "exact.geo.test"),
    ):
        proxy, controller = available_ports(2)
        with echo_origin() as target, echo_origin() as ready:
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET, "geodata-mode": True, "hosts": {"exact.geo.test": LOOPBACK},
                "rules": [f"DST-PORT,{ready.server_address[1]},DIRECT", rule, "MATCH,DIRECT"],
            }

            def forward(policy):
                return bool(probe(proxy, host, target.server_address[1], "socks5", policy)["payload"])

            with running_service(binary, json.dumps(config), proxy, {filename: initial}) as directory:
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready.server_address[1])
                results[f"geodata-reload-{label}-before"] = forward("REJECT")
                (directory / filename).write_bytes(altered)
                results[f"geodata-reload-{label}-status"] = update(
                    controller, payload=json.dumps(config),
                )["status"]
                results[f"geodata-reload-{label}-same-rule"] = forward("REJECT")
                if label == "site":
                    new_config = config | {"rules": [
                        f"DST-PORT,{ready.server_address[1]},DIRECT",
                        "GEOSITE,NEW,REJECT", "MATCH,DIRECT",
                    ]}
                    results["geodata-reload-site-new-status"] = update(
                        controller, payload=json.dumps(new_config),
                    )["status"]
                    results["geodata-reload-site-new-rule"] = forward("REJECT")

            with running_service(binary, json.dumps(config), proxy, {filename: altered}):
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready.server_address[1])
                results[f"geodata-reload-{label}-restart"] = forward("DIRECT")
    return results
