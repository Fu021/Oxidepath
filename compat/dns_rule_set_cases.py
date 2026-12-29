import json
import threading

from controller_cases import SECRET, TIMEOUT, request
from dns_cases import LOOPBACK, dns_config, dns_query, dns_upstream
from reload_cases import applied_configs, available_ports, wait_for_controller
from remote_provider_cases import rule_origin, set_response, wait_for_count


def exercise_loading(binary, running_service, primary, provider, remote, endpoint):
    """Query a name before and after the rule set that should select its upstream is loaded."""
    results = {}
    started, release = threading.Event(), threading.Event()
    set_response(remote, "/loading", "payload:\n  - cache.test\n")
    remote.blocked["/loading"] = started, release
    controller, = available_ports(1)
    settings = f"  nameserver-policy: {json.dumps({'rule-set:Loading': endpoint})}\n"
    with dns_config(primary, True, settings=settings) as (config, port):
        providers = {"Loading": {
            "type": "http", "behavior": "domain", "path": "./loading.yaml",
            "url": f"http://{LOOPBACK}:{remote.server_address[1]}/loading",
        }}
        config += (
            f"rule-providers: {json.dumps(providers)}\n"
            f"external-controller: '{LOOPBACK}:{controller}'\nsecret: {json.dumps(SECRET)}\n"
        )
        try:
            with running_service(binary, config, port):
                assert started.wait(TIMEOUT)
                key = ("udp", "cache.test.", 1)
                for label in ("before", "after"):
                    if label == "after":
                        release.set()
                        # 规则数可见时，初始化后的 DNS 缓存清理可能尚未完成。
                        applied_configs(controller)
                        assert wait_for_count(controller, "Loading", 1)
                    previous = primary.queries[key], provider.queries[key]
                    response = dns_query(port, "cache.test.", "A")
                    results[f"dns-rule-set-loading-{label}"] = {
                        "flags": response["flags"],
                        "upstreams": [
                            name for name, server, count in zip(("primary", "provider"), (primary, provider), previous)
                            if server.queries[key] > count
                        ],
                    }
        finally:
            release.set()
    return results


def exercise_dns_rule_sets(binary, fixtures, running_service, check_config):
    results = {}
    with (
        dns_upstream() as primary, dns_upstream() as direct, dns_upstream() as provider,
        rule_origin() as remote,
    ):
        set_response(remote, "/rules", "payload:\n  - initial.test\n")
        endpoints = {
            name: f"udp://{LOOPBACK}:{server.server_address[1]}"
            for name, server in (("direct", direct), ("provider", provider))
        }
        servers = (("primary", primary), ("direct", direct), ("provider", provider))
        providers = {
            "Domain": {
                "type": "inline", "behavior": "domain",
                "payload": ["direct-first.test", "provider-first.test", "from-domain.test"],
            },
            "Other": {"type": "inline", "behavior": "domain", "payload": ["from-other.test"]},
            "Mixed": {"type": "inline", "behavior": "domain", "payload": ["forward.test"]},
            "Classical": {
                "type": "inline", "behavior": "classical",
                "payload": ["DOMAIN-KEYWORD,keyword", "IP-CIDR,0.0.0.0/0"],
            },
            "CIDR": {"type": "inline", "behavior": "ipcidr", "payload": ["0.0.0.0/0"]},
            "File": {
                "type": "file", "behavior": "domain", "path": "./domains.yaml",
                "payload": ["before-update.test"],
            },
            "Mrs": {"type": "file", "behavior": "domain", "format": "mrs", "path": "./domains.mrs"},
            "Remote": {
                "type": "http", "behavior": "domain",
                "url": f"http://{LOOPBACK}:{remote.server_address[1]}/rules",
                "path": "./remote.yaml",
            },
            "Empty": {"type": "inline", "behavior": "domain", "payload": ["from-empty.rest.test"]},
            "Reload": {"type": "inline", "behavior": "domain", "payload": ["pre-reload.test"]},
        }
        for name, selector in (
            ("valid-mixed-case", "RuLe-SeT:Domain"),
            ("missing-in-list", "rule-set:Domain,missing"),
            ("missing-after-domain", "listed.test,rule-set:missing"),
            ("ipcidr", "rule-set:CIDR"),
        ):
            settings = f"  nameserver-policy: {json.dumps({selector: endpoints['provider']})}\n"
            with dns_config(primary, True, settings=settings) as (config, _):
                config += f"rule-providers: {json.dumps(providers)}\n"
                results[f"dns-rule-set-config-{name}"] = check_config(binary, config)

        policy = {
            "direct-first.test": endpoints["direct"],
            "rule-set:Domain,Other": [endpoints["provider"]],
            "provider-first.test": endpoints["direct"],
            "listed.test,rule-set:Mixed": endpoints["provider"],
            "rule-set:Classical": endpoints["provider"],
            "rule-set:File": endpoints["provider"],
            "rule-set:Mrs": endpoints["provider"],
            "rule-set:Remote,Reload": endpoints["provider"],
            "rule-set:Empty": [],
            "+.rest.test": endpoints["direct"],
        }
        controller, = available_ports(1)
        settings = f"  nameserver-policy: {json.dumps(policy)}\n"
        with dns_config(primary, True, settings=settings) as (config, port):
            config += (
                f"rule-providers: {json.dumps(providers)}\n"
                f"external-controller: '{LOOPBACK}:{controller}'\nsecret: {json.dumps(SECRET)}\n"
            )
            files = {
                "domains.yaml": "payload:\n  - before-update.test\n",
                "domains.mrs": fixtures["domains"],
            }
            with running_service(binary, config, port, files) as directory:
                wait_for_controller(controller)
                assert wait_for_count(controller, "Mrs", 6)
                assert wait_for_count(controller, "Remote", 1)

                def observe(domain):
                    key = ("udp", domain, 1)
                    previous = {name: server.queries[key] for name, server in servers}
                    response = dns_query(port, domain, "A")
                    return {
                        "flags": response["flags"],
                        "upstreams": [name for name, server in servers if server.queries[key] > previous[name]],
                    }

                for domain in (
                    "direct-first.test", "provider-first.test", "from-domain.test", "from-other.test",
                    "listed.test", "forward.test", "has-keyword.test", "before-update.test",
                    "sub.edge.test", "initial.test",
                    "from-empty.rest.test", "unmatched.test",
                ):
                    results[f"dns-rule-set-{domain}"] = observe(f"{domain}.")
                (directory / "domains.yaml").write_text("payload:\n  - after-update.test\n", encoding="utf-8")
                results["dns-rule-set-update"] = request(controller, "/providers/rules/File", "PUT")["status"]
                results["dns-rule-set-after-update-added"] = observe("after-update.test.")
                results["dns-rule-set-after-update-removed"] = observe("before-update.test.")
                set_response(remote, "/rules", "payload:\n  - replacement.test\n")
                results["dns-rule-set-remote-update"] = request(
                    controller, "/providers/rules/Remote", "PUT"
                )["status"]
                results["dns-rule-set-remote-added"] = observe("replacement.test.")
                results["dns-rule-set-remote-removed"] = observe("initial.test.")
                results["dns-rule-set-reload-before"] = observe("pre-reload.test.")
                changed = config.replace("pre-reload.test", "post-reload.test")
                results["dns-rule-set-reload"] = request(
                    controller, "/configs", "PUT", value={"payload": changed}
                )["status"]
                results["dns-rule-set-reload-removed"] = observe("pre-reload.test.")
                results["dns-rule-set-reload-added"] = observe("post-reload.test.")
        results.update(exercise_loading(binary, running_service, primary, provider, remote, endpoints["provider"]))
    return results
