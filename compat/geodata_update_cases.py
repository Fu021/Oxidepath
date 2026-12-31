import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import threading
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from geoip_cases import geoip_data, mmdb_data
from geosite_cases import field, geosite_data
from reload_cases import available_ports, update, wait_for_controller
from remote_provider_cases import requests_for, rule_origin, set_response


LOG_LINE = re.compile(r'level=(\w+) msg=(".*"|\S+)$')
GO_TIME = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)? [+-]\d{4} [A-Za-z0-9+-]+$")


GEO_MESSAGES = (
    "[GEO]", "Can't find ", "Download Geo", "Download ASN", "Load GeoSite rule", "Load GeoIP rule",
    "Finished initial Geo", "Load MMDB file", "Load ASN file", "can't initial ",
)


def geo_log(directory):
    """GEO database update and load log lines. A well-formed Go time becomes
    `<time>` and the service directory `<dir>`."""
    lines = []
    for raw in (Path(directory) / "proxy.log").read_text(encoding="utf-8", errors="replace").splitlines():
        match = LOG_LINE.search(raw)
        if not match:
            continue
        message = json.loads(match[2]) if match[2].startswith('"') else match[2]
        if message.startswith(GEO_MESSAGES) or " invalid, remove and download" in message:
            # Go protobuf 在不同构建中可能在冒号后插入不换行空格。
            message = message.replace("proto:\u00a0cannot parse invalid wire-format data",
                                      "proto: cannot parse invalid wire-format data")
            message = GO_TIME.sub("<time>", message).replace(str(Path(directory).resolve()), "<dir>")
            lines.append(f"{match[1]} {message.replace(str(directory), '<dir>')}")
    return lines


def exercise_geodata_load_log(binary, running_service):
    """Load logs for attribute lists, the verified CN list, logical sub-rules,
    negated and source GEOIP rules, and a reload that reuses loaded lists."""
    mixed, controller = available_ports(2)
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "geodata-mode": True,
        "rules": [
            "GEOSITE,FIXTURE@local,REJECT", "GEOSITE,fixture@extra@local,REJECT",
            "GEOSITE,fixture@local@extra,REJECT", "GEOSITE,CN,REJECT",
            "AND,((GEOSITE,OTHER),(NETWORK,TCP)),REJECT", "GEOIP,!CN,DIRECT", "SRC-GEOIP,test,DIRECT",
            "GEOIP,lan,DIRECT", "MATCH,DIRECT",
        ],
    }
    files = {"GeoSite.dat": geosite_data(), "GeoIP.dat": geoip_data()}
    with running_service(binary, json.dumps(config), mixed, files) as directory:
        wait_for_controller(controller)
        start = geo_log(directory)
        status = update(controller, payload=json.dumps(config))["status"]
        return {"geodata-load-log": {"start": start, "reload": geo_log(directory)[len(start):], "status": status}}


def exercise_geodata_option_log(binary, running_service):
    """Load logs for GeoSite and GeoIP lists referenced by DNS and sniffer options,
    named after each option like `dns.nameserver-policy`."""
    files = {"GeoSite.dat": geosite_data(), "GeoIP.dat": geoip_data()}
    results = {}
    for label, dns in (
        ("lists", {
            "nameserver-policy": {"geosite:FIXTURE": f"{LOOPBACK}:2"},
            "proxy-server-nameserver": [f"{LOOPBACK}:3"],
            "proxy-server-nameserver-policy": {"geosite:cn": f"{LOOPBACK}:4"},
            "fallback": [f"{LOOPBACK}:5"], "fallback-filter": {"geosite": ["fixture"]},
            "enhanced-mode": "fake-ip", "fake-ip-filter": ["geosite:CN"],
        }),
        ("fake-ip-rules", {
            "enhanced-mode": "fake-ip", "fake-ip-filter-mode": "rule",
            "fake-ip-filter": ["GEOSITE,fixture,real-ip", "MATCH,fake-ip"],
        }),
    ):
        mixed, listen = available_ports(2)
        config = {
            "mixed-port": mixed, "geodata-mode": True,
            "dns": {"enable": True, "listen": f"{LOOPBACK}:{listen}", "nameserver": [f"{LOOPBACK}:1"], **dns},
            "sniffer": {"enable": True, "sniff": {"TLS": {"ports": [443]}},
                        "force-domain": ["geosite:fixture"], "skip-domain": ["geosite:cn"],
                        "skip-src-address": ["geoip:test"], "skip-dst-address": ["geoip:CN"]},
        }
        if label != "lists":
            config.pop("sniffer")
        with running_service(binary, json.dumps(config), mixed, files) as directory:
            time.sleep(0.5)
            lines = geo_log(directory)
            for raw in (Path(directory) / "proxy.log").read_text(encoding="utf-8").splitlines():
                if "fallback-filter.geosite with nameserver-policy" in raw:
                    lines.append("warning replace fallback-filter.geosite")
        results[f"geodata-option-log-{label}"] = sorted(lines)
    return results


def exercise_geodata_updates(binary, running_service, check_config, echo_origin, probe, wait_for_forwarding):
    new_site = field(1, field(1, "CN") + field(2, field(1, 3) + field(2, "replacement.geo.test")))
    new_site += field(1, field(1, "FIXTURE") + field(2, field(1, 3) + field(2, "replacement.geo.test")))
    new_dat = field(1, field(1, "CN") + field(2, field(1, b"\xcb\x00\x71\x00") + field(2, 24)))
    old_mmdb = mmdb_data("Meta-geoip0", {"127.0.0.1/32": "cn"})
    new_mmdb = mmdb_data("Meta-geoip0", {"127.0.0.1/32": "us"})

    def asn(number):
        return mmdb_data("GeoLite2-ASN", {"127.0.0.1/32": {"autonomous_system_number": number}})

    cases = (
        ("geosite", "GeoSite.dat", geosite_data(), new_site, "GEOSITE,FIXTURE,REJECT", "exact.geo.test"),
        ("geoip", "GeoIP.dat", geoip_data(), new_dat, "GEOIP,CN,REJECT", LOOPBACK),
        ("mmdb", "geoip.metadb", old_mmdb, new_mmdb, "GEOIP,CN,REJECT", LOOPBACK),
        ("asn", "ASN.mmdb", asn(64512), asn(64513), "IP-ASN,64512,REJECT", LOOPBACK),
    )
    results = {}
    with rule_origin() as origin, echo_origin() as ready, echo_origin() as target:
        base = f"http://{LOOPBACK}:{origin.server_address[1]}"
        urls = {name: base + "/" + name for name, *_ in cases}
        mixed, controller = available_ports(2)
        config = {
            "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "hosts": {"exact.geo.test": LOOPBACK}, "geox-url": urls,
        }
        ready_port = ready.server_address[1]

        def route(host, policy):
            return bool(probe(mixed, host, target.server_address[1], "socks5", policy)["payload"])

        def ready_service():
            wait_for_controller(controller)
            wait_for_forwarding(mixed, "socks5", LOOPBACK, ready_port)

        def refresh():
            return request(controller, "/configs/geo", "POST")["status"]

        with running_service(binary, json.dumps(config), mixed) as directory:
            ready_service()
            results["geodata-update-unused"] = [refresh(), len(origin.requests)]
            results["geodata-update-unused-log"] = geo_log(directory)

        for name, filename, initial, replacement, rule, host in cases:
            path = "/" + name
            label = "geodata-update-" + name
            contents = json.dumps(config | {"geodata-mode": name == "geoip", "rules": [
                f"DST-PORT,{ready_port},DIRECT", f"DST-PORT,{origin.server_address[1]},DIRECT",
                rule, "MATCH,DIRECT",
            ]})
            set_response(origin, path, initial)
            before = len(requests_for(origin, path))
            results[label + "-check"] = [
                check_config(binary, contents)["exit"], len(requests_for(origin, path)) - before,
            ]
            before = len(requests_for(origin, path))
            with running_service(binary, contents, mixed) as directory:
                ready_service()
                database = next(
                    (file for file in directory.iterdir() if file.name.lower() == filename.lower()),
                    directory / filename,
                )
                results[label + "-bootstrap"] = [
                    len(requests_for(origin, path)) - before,
                    database.is_file() and database.read_bytes() == initial,
                    route(host, "REJECT"),
                ]
                modified = database.stat().st_mtime_ns
                results[label + "-identical"] = [refresh(), database.stat().st_mtime_ns == modified]
                set_response(origin, path, b"invalid database")
                results[label + "-invalid"] = [refresh(), database.read_bytes() == initial, route(host, "REJECT")]
                set_response(origin, path, b"temporarily unavailable", status=503)
                results[label + "-unavailable"] = [refresh(), database.read_bytes() == initial]
                set_response(origin, path, replacement)
                gate = threading.Event(), threading.Event()
                with origin.lock:
                    origin.blocked[path] = gate
                response = []
                worker = threading.Thread(target=lambda: response.append(refresh()))
                worker.start()
                try:
                    assert gate[0].wait(timeout=TIMEOUT), name
                    results[label + "-concurrent"] = refresh()
                    results[label + "-serving-during-download"] = route(host, "REJECT")
                finally:
                    gate[1].set()
                    worker.join(timeout=TIMEOUT)
                    with origin.lock:
                        del origin.blocked[path]
                live_policy = "REJECT" if name in ("geosite", "geoip") else "DIRECT"
                results[label + "-replace"] = [response, database.read_bytes() == replacement, route(host, live_policy)]
                results[label + "-reload"] = [update(controller, payload=contents)["status"], route(host, "DIRECT")]
                results[label + "-log"] = geo_log(directory)

            set_response(origin, path, initial)
            before = len(requests_for(origin, path))
            results[label + "-repair"] = [
                check_config(binary, contents, files={filename: b"corrupt database"})["exit"],
                len(requests_for(origin, path)) - before,
            ]

        _, filename, initial, replacement, rule, _ = cases[0]
        old_file = time.time() - 7200
        set_response(origin, "/geosite", replacement)
        for auto, interval in ((False, 1), (True, 1), (True, 0)):
            contents = json.dumps(config | {
                "geo-auto-update": auto, "geo-update-interval": interval, "rules": [rule, "MATCH,DIRECT"],
            })
            before = len(requests_for(origin, "/geosite"))
            with TemporaryDirectory() as temporary:
                database = Path(temporary) / filename
                database.write_bytes(initial)
                os.utime(database, (old_file, old_file))
                with running_service(binary, contents, mixed, directory=temporary) as directory:
                    ready_service()
                    if auto and interval:
                        deadline = time.monotonic() + TIMEOUT
                        while database.read_bytes() != replacement and time.monotonic() < deadline:
                            time.sleep(0.02)
                    settings = request(controller, "/configs")["body"]
                    results[f"geodata-update-automatic-{auto}-{interval}"] = [
                        len(requests_for(origin, "/geosite")) - before,
                        database.read_bytes() == replacement,
                        settings.get("geo-auto-update"), settings.get("geo-update-interval"),
                        settings.get("geox-url") == urls,
                    ]
                    results[f"geodata-update-automatic-{auto}-{interval}-log"] = geo_log(directory)
    return results
