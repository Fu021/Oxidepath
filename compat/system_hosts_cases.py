import ipaddress
from pathlib import Path
import tempfile

from dns_cases import LOOPBACK, dns_config, dns_query, dns_upstream
from doq_cases import doq_upstream
from dot_cases import tls_upstream
from reload_cases import available_ports
from tls_fixtures import certificate_authority, issue_certificate


def system_host():
    entries = {}
    for line in Path("/etc/hosts").read_text(encoding="utf-8").splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) < 2:
            continue
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            continue
        for name in fields[1:]:
            key = name.rstrip(".").lower()
            if key != "localhost" and address.is_loopback and all(
                character.isascii() and (character.isalnum() or character in ".-")
                for character in key
            ):
                entries.setdefault(key, []).append(address)
    fixture_name = "oxidepath-system-host.test"
    if len(entries.get(fixture_name, ())) == 1:
        return fixture_name, entries[fixture_name][0]
    for name, addresses in entries.items():
        if len(addresses) == 1:
            return name, addresses[0]
    raise RuntimeError("system hosts fixture requires a non-localhost loopback alias in /etc/hosts")


def exercise_system_hosts(
    binary, doq_fixture, running_service, echo_origin, probe, wait_for_forwarding, reply,
):
    name, address = system_host()
    kind = "A" if address.version == 4 else "AAAA"
    record_type = 1 if address.version == 4 else 28
    results = {}
    with dns_upstream() as upstream:
        for label, option, hosts, extra, environment, query_kind in (
            ("default", "", "", "", {}, kind),
            ("enabled", "  use-system-hosts: true\n", "", "", {}, kind),
            ("disabled", "  use-system-hosts: false\n", "", "", {}, kind),
            ("use-hosts-disabled", "  use-system-hosts: true\n", "", "  use-hosts: false\n", {}, kind),
            ("environment-disabled", "  use-system-hosts: true\n", "", "", {"DISABLE_SYSTEM_HOSTS": "true"}, kind),
            ("override", "  use-system-hosts: true\n", f"hosts:\n  '{name}': 192.0.2.44\n", "", {}, "A"),
            ("cname", "  use-system-hosts: true\n", "", "", {}, "CNAME"),
            ("fake-ip", "  use-system-hosts: true\n", "", "  enhanced-mode: fake-ip\n", {}, kind),
        ):
            query = f"{name}."
            query_type = {"A": 1, "AAAA": 28, "CNAME": 5}[query_kind]
            with dns_config(upstream, True, hosts=hosts, settings=extra) as (config, port):
                config = config.replace("  use-system-hosts: false\n", option)
                before = upstream.queries[("udp", query, query_type)]
                with running_service(
                    binary, config, port,
                    environment={"DISABLE_SYSTEM_HOSTS": "false"} | environment,
                ):
                    response = dns_query(port, query, query_kind)
                expected_address = "192.0.2.44" if label == "override" else str(address)
                expected_type = 1 if label == "override" else record_type
                results[f"system-hosts-{label}"] = {
                    "rcode": int(response["flags"], 16) & 15,
                    "expected-answer": [query, expected_type, 1, 10, expected_address] in response["answers"],
                    "upstream-used": upstream.queries[("udp", query, query_type)] > before,
                }

        with echo_origin(str(address)) as origin:
            with dns_config(upstream, True) as (config, _):
                (proxy_port,) = available_ports(1)
                config = config.replace("  use-system-hosts: false\n", "")
                config = f"mixed-port: {proxy_port}\n{config}rules:\n  - MATCH,DIRECT\n"
                with running_service(binary, config, proxy_port, environment={"DISABLE_SYSTEM_HOSTS": "false"}):
                    wait_for_forwarding(proxy_port, "1.1", str(address), origin.server_address[1])
                    response = probe(proxy_port, name, origin.server_address[1], "1.1", "DIRECT")
                results["system-hosts-proxy-routing"] = {
                    "forwarded": response["payload"] == reply.hex(),
                }
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            authority = certificate_authority(directory)
            certificate, key = issue_certificate(
                directory, authority, "system-upstream",
                f"subjectAltName=DNS:{name},DNS:bootstrap-host.test\nextendedKeyUsage=serverAuth\n",
            )
            with (
                tls_upstream(certificate, key, str(address)) as dot,
                doq_upstream(doq_fixture, upstream.server_address[1], certificate, key, str(address)) as doq,
                echo_origin(str(address)) as ready,
            ):
                for label, server, transport, host, enabled, use_hosts, static in (
                    ("bootstrap-dot", dot, "tls", name, True, True, False),
                    ("bootstrap-doq", doq, "quic", name, True, True, False),
                    ("bootstrap-disabled", dot, "tls", name, False, True, False),
                    ("bootstrap-use-hosts-disabled", dot, "tls", name, True, False, False),
                    ("bootstrap-configured-host", dot, "tls", "bootstrap-host.test", False, True, True),
                ):
                    configured_hosts = f"hosts:\n  '{host}': '{address}'\n" if static else ""
                    settings = (
                        f"  use-hosts: {str(use_hosts).lower()}\n"
                        f"  default-nameserver: ['udp://{LOOPBACK}:{upstream.server_address[1]}']\n"
                    )
                    with dns_config(server, True, hosts=configured_hosts, settings=settings, transport=transport) as (config, port):
                        (proxy_port,) = available_ports(1)
                        numeric = f"{transport}://{LOOPBACK}:{server.server_address[1]}"
                        config = config.replace(numeric, f"{transport}://{host}:{server.server_address[1]}")
                        config = config.replace(
                            "  use-system-hosts: false", f"  use-system-hosts: {str(enabled).lower()}"
                        )
                        bootstrap_keys = [("udp", f"{host}.", query_type) for query_type in (1, 28)]
                        before = sum(upstream.queries[key] for key in bootstrap_keys)
                        with running_service(
                            binary, f"ipv6: true\nmixed-port: {proxy_port}\n" + config, proxy_port,
                            environment={"SSL_CERT_FILE": str(authority[0]), "DISABLE_SYSTEM_HOSTS": "false"},
                        ):
                            wait_for_forwarding(proxy_port, "1.1", str(address), ready.server_address[1])
                            response = dns_query(port, "forward.test.", "A", "tcp")
                        results[f"system-hosts-{label}"] = {
                            "resolved": bool(response["answers"]),
                            "bootstrap-used": sum(upstream.queries[key] for key in bootstrap_keys) > before,
                        }
    return results
