import json
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller


PROVIDERS = """rule-providers:
  domains:
    type: inline
    behavior: domain
    payload: ['+.edge.test', 'Exact.test', 'Exact.test', 'bad/path']
  classical:
    type: inline
    behavior: classical
    payload: ['DOMAIN-KEYWORD,blocked', 'MATCH', 'RULE-SET,domains']
  networks:
    type: inline
    behavior: ipcidr
    payload: ['127.0.0.2/32', 'invalid', '::1/128']
  file:
    type: file
    behavior: domain
    path: './domains.yaml'
  text:
    type: file
    behavior: classical
    format: text
    path: './rules.txt'
    interval: 0
  fallback:
    type: file
    behavior: domain
    path: './absent.yaml'
    payload: ['fallback.test']
"""


def inventory(port):
    response = request(port, "/providers/rules")
    for provider in response["body"]["providers"].values():
        provider["updatedAt"] = "zero" if provider["updatedAt"].startswith("0001-") else "set"
    return response


def exercise_rule_providers(binary, running_service, echo_origin, wait_for_forwarding, probe, check_config):
    results = {
        "provider-missing-config": check_config(binary, "rules: ['RULE-SET,missing,REJECT']\n"),
        "provider-file-not-read-by-config-check": check_config(binary, PROVIDERS),
    }
    proxy, controller = available_ports(2)
    with echo_origin() as origin, echo_origin("127.0.0.2") as other, echo_origin() as ready:
        target = origin.server_address[1]
        ready_port = ready.server_address[1]
        hosts = [
            "Edge.test", "sub.edge.test", "Exact.test", "sub.exact.test",
            "classically-blocked.test", "file.test", "text.test", "fallback.test",
            "replacement.test", "watched.test",
        ]
        contents = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\n"
            f"hosts: {json.dumps({name: LOOPBACK for name in hosts})}\n"
            f"{PROVIDERS}rules:\n  - DST-PORT,{ready_port},DIRECT\n"
            + "".join(f"  - RULE-SET,{name},REJECT,no-resolve\n"
                      for name in ("domains", "classical", "networks", "file", "text", "fallback"))
            + "  - MATCH,DIRECT\n"
        )
        files = {
            "domains.yaml": "rules:\n  - file.test\n",
            "rules.txt": "# comment\n\n  // comment\r\n  DOMAIN,text.test  \r\n",
        }
        with running_service(binary, contents, proxy, files) as directory:
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["provider-inventory"] = inventory(controller)
            rules = request(controller, "/rules")["body"]["rules"]
            results["provider-rule-description"] = {
                field: rules[1][field] for field in ("type", "payload", "proxy", "size")
            }
            for host, policy in zip(hosts[:8], ("REJECT", "REJECT", "REJECT", "DIRECT", "REJECT",
                                               "REJECT", "REJECT", "REJECT")):
                origin.contacted.clear()
                response = probe(proxy, host, target, "socks5", policy)
                results[f"provider-route-{host.lower()}"] = {
                    "forwarded": bool(response["payload"]), "origin-contacted": origin.contacted.is_set(),
                }
            response = probe(proxy, "127.0.0.2", other.server_address[1], "socks5", "REJECT")
            results["provider-route-cidr"] = {
                "forwarded": bool(response["payload"]), "origin-contacted": other.contacted.is_set(),
            }
            results["provider-inline-update"] = request(controller, "/providers/rules/domains", "PUT")
            results["provider-unknown-update"] = request(controller, "/providers/rules/unknown", "PUT")
            missing = request(controller, "/providers/rules/fallback", "PUT")
            results["provider-file-update-missing"] = {
                "status": missing["status"], "has-message": bool(missing.get("body", {}).get("message")),
            }
            path = directory / "domains.yaml"
            path.write_text("payload:\n  - replacement.test\n  - extra.test\n", encoding="utf-8")
            results["provider-file-update"] = request(controller, "/providers/rules/file", "PUT")
            results["provider-file-update-count"] = inventory(controller)["body"]["providers"]["file"]["ruleCount"]
            results["provider-old-rule-removed"] = bool(probe(proxy, "file.test", target, "socks5", "DIRECT")["payload"])
            results["provider-new-rule-applied"] = not probe(
                proxy, "replacement.test", target, "socks5", "REJECT"
            )["payload"]
            replacement = directory / "replacement.yaml"
            replacement.write_text("payload:\n  - watched.test\n", encoding="utf-8")
            replacement.replace(path)
            deadline = time.monotonic() + TIMEOUT
            while inventory(controller)["body"]["providers"]["file"]["ruleCount"] != 1:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
            results["provider-file-watched"] = not probe(
                proxy, "watched.test", target, "socks5", "REJECT"
            )["payload"]
    with echo_origin() as origin, echo_origin() as ready:
        target = origin.server_address[1]
        ready_port = ready.server_address[1]
        proxy, controller = available_ports(2)
        contents = (
            f"mixed-port: {proxy}\nexternal-controller: '{LOOPBACK}:{controller}'\n"
            f"secret: {json.dumps(SECRET)}\nhosts: {{ 'resolved.test': '{LOOPBACK}' }}\n"
            "rule-providers:\n"
            "  resolved:\n    type: inline\n    behavior: ipcidr\n"
            "    payload: ['127.0.0.1/32']\n"
            "  transitive:\n    type: inline\n    behavior: classical\n"
            "    payload: ['RULE-SET,resolved']\n"
            f"rules:\n  - DST-PORT,{ready_port},DIRECT\n"
            "  - RULE-SET,transitive,REJECT\n  - MATCH,DIRECT\n"
        )
        with running_service(binary, contents, proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            response = probe(proxy, "resolved.test", target, "socks5", "REJECT")
            results["provider-classical-transitive"] = {
                "forwarded": bool(response["payload"]), "origin-contacted": origin.contacted.is_set(),
            }
    return results
