from contextlib import contextmanager
import json
from pathlib import Path
import select
import subprocess
import tempfile

from dns_cases import LOOPBACK, TIMEOUT, dns_config, dns_query, dns_upstream
from reload_cases import available_ports
from tls_fixtures import certificate_authority, issue_certificate


class DoqUpstream:
    def __init__(self, host, port, logs):
        self.server_address = (host, port)
        self._logs = logs

    def events(self):
        connects = 0
        query_ids = []
        for line in self._logs.read_text(encoding="utf-8").splitlines():
            if line == "doq-connect":
                connects += 1
            elif line.startswith("doq-query-id:"):
                query_ids.append(int(line.split(":", 1)[1]))
        return connects, query_ids


@contextmanager
def doq_upstream(fixture, backend_port, certificate, key, host=LOOPBACK, *options):
    bind = f"[{host}]:0" if ":" in host else f"{host}:0"
    with (
        tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as writer,
        subprocess.Popen(
            [str(fixture), bind, f"{LOOPBACK}:{backend_port}", str(certificate), str(key), *options],
            stdout=subprocess.PIPE,
            stderr=writer,
            text=True,
        ) as process,
    ):
        logs = Path(writer.name)
        try:
            if not select.select([process.stdout], [], [], TIMEOUT)[0]:
                raise TimeoutError("DoQ fixture did not open its UDP port")
            address = process.stdout.readline().strip()
            if not address:
                raise RuntimeError(f"DoQ fixture exited with {process.wait(timeout=TIMEOUT)}")
            port = int(address.rsplit(":", 1)[1])
            yield DoqUpstream(host, port, logs)
        except Exception as error:
            error.add_note(f"DoQ fixture output:\n{logs.read_text(encoding='utf-8')}")
            raise
        finally:
            process.terminate()
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=TIMEOUT)


def exercise_doq(
    binary, doq_fixture, running_service, check_config, echo_origin, wait_for_forwarding,
):
    results = {}
    for name, server, bootstrap in (
        ("ipv4-default-port", "quic://127.0.0.1", ["127.0.0.1"]),
        ("ipv6-default-port", "quic://[::1]", ["127.0.0.1"]),
        ("omitted-bootstrap", "quic://dial.test:8853", None),
        ("named-upstream", "quic://dial.test:8853", ["udp://127.0.0.1:5300"]),
        ("numeric-quic-bootstrap", "tls://dial.test:8853", ["quic://127.0.0.1:8853"]),
        ("named-quic-bootstrap", "tls://dial.test:8853", ["quic://bootstrap.test:8853"]),
        ("empty-bootstrap", "quic://dial.test:8853", []),
        ("empty-bootstrap-with-ip", "quic://127.0.0.1", []),
        ("skip-cert-verify", "quic://127.0.0.1:8853#skip-cert-verify=true", ["127.0.0.1"]),
        ("name-cert-verify", "quic://127.0.0.1:8853#name-cert-verify=dial.test", ["127.0.0.1"]),
        ("path-and-query", "quic://127.0.0.1:8853/ignored?transport=test", ["127.0.0.1"]),
        ("invalid-host", "quic://[invalid", ["127.0.0.1"]),
    ):
        config = {"dns": {"enable": True, "nameserver": [server]}}
        if bootstrap is not None:
            config["dns"]["default-nameserver"] = bootstrap
        results[f"doq-config-{name}"] = check_config(binary, json.dumps(config))

    with (
        tempfile.TemporaryDirectory() as temporary,
        dns_upstream() as backend,
        dns_upstream() as bootstrap,
        echo_origin() as ready,
    ):
        directory = Path(temporary)
        other = directory / "other-ca"
        other.mkdir()
        authority = certificate_authority(directory)
        other_authority = certificate_authority(other)
        certificate, key = issue_certificate(
            directory,
            authority,
            "doq",
            "subjectAltName=DNS:dial.test,DNS:dial-v6.test,IP:127.0.0.1,IP:::1\n"
            "extendedKeyUsage=serverAuth\n",
        )
        name_only_certificate, name_only_key = issue_certificate(
            directory,
            authority,
            "doq-name",
            "subjectAltName=DNS:dial.test\nextendedKeyUsage=serverAuth\n",
        )
        backend_port = backend.server_address[1]
        bootstrap_port = bootstrap.server_address[1]
        with (
            doq_upstream(doq_fixture, backend_port, certificate, key) as ipv4,
            doq_upstream(doq_fixture, backend_port, certificate, key, "::1") as ipv6,
            doq_upstream(doq_fixture, backend_port, name_only_certificate, name_only_key) as name_only,
            doq_upstream(doq_fixture, bootstrap_port, certificate, key) as boot_doq,
            doq_upstream(
                doq_fixture, backend_port, certificate, key, LOOPBACK, "close-after-first",
            ) as reconnect_server,
        ):
            plain_bootstrap = f"udp://{LOOPBACK}:{bootstrap_port}"
            quic_bootstrap = f"quic://{LOOPBACK}:{boot_doq.server_address[1]}"
            for name, upstream, host, fragment, trust, nameserver, protocol in (
                ("trusted-ip", ipv4, LOOPBACK, "", authority, plain_bootstrap, "udp"),
                (
                    "direct-with-url-options",
                    ipv4,
                    LOOPBACK,
                    "/ignored?transport=test#DIRECT&unknown=option&skip-cert-verify=%74rue",
                    other_authority,
                    plain_bootstrap,
                    "udp",
                ),
                ("trusted-ipv6", ipv6, "[::1]", "", authority, plain_bootstrap, "udp"),
                ("trusted-host", ipv4, "dial.test", "", authority, plain_bootstrap, "tcp"),
                ("trusted-ipv6-host", ipv6, "dial-v6.test", "", authority, plain_bootstrap, "udp"),
                ("quic-bootstrap", ipv4, "dial.test", "", authority, quic_bootstrap, "udp"),
                ("missing-host", ipv4, "missing.test", "", authority, plain_bootstrap, "udp"),
                ("wrong-host", ipv4, "resolve-rule.test", "", authority, plain_bootstrap, "udp"),
                ("untrusted", ipv4, LOOPBACK, "", other_authority, plain_bootstrap, "udp"),
                (
                    "skip-cert-verify",
                    ipv4,
                    LOOPBACK,
                    "#skip-cert-verify=true",
                    other_authority,
                    plain_bootstrap,
                    "udp",
                ),
                (
                    "skip-cert-verify-false",
                    ipv4,
                    LOOPBACK,
                    "#skip-cert-verify=false",
                    other_authority,
                    plain_bootstrap,
                    "udp",
                ),
                (
                    "name-cert-verify",
                    name_only,
                    LOOPBACK,
                    "#name-cert-verify=dial.test",
                    authority,
                    plain_bootstrap,
                    "udp",
                ),
                (
                    "name-cert-verify-mismatch",
                    name_only,
                    LOOPBACK,
                    "#name-cert-verify=other.test",
                    authority,
                    plain_bootstrap,
                    "udp",
                ),
                (
                    "name-cert-verify-precedence",
                    name_only,
                    LOOPBACK,
                    "#skip-cert-verify=true&name-cert-verify=other.test",
                    authority,
                    plain_bootstrap,
                    "udp",
                ),
            ):
                query_key = ("tcp", "forward.test.", 1)
                before_query = backend.queries[query_key]
                before_connects, before_ids = upstream.events()
                before_boot_connects, before_boot_ids = boot_doq.events()
                bootstrap_transport = "tcp" if nameserver == quic_bootstrap else "udp"
                bootstrap_key = (
                    bootstrap_transport,
                    f"{host}.",
                    28 if name == "trusted-ipv6-host" else 1,
                )
                before_bootstrap = bootstrap.queries[bootstrap_key]
                with dns_config(upstream, True, transport="quic") as (config, port):
                    proxy_port = next(value for value in available_ports(2) if value != port)
                    target = f"quic://{LOOPBACK}:{upstream.server_address[1]}"
                    replacement = f"quic://{host}:{upstream.server_address[1]}{fragment}"
                    config = config.replace(target, replacement)
                    config += f"  default-nameserver: ['{nameserver}']\n"
                    config = f"port: {proxy_port}\n{config}rules:\n  - MATCH,DIRECT\n"
                    environment = {"SSL_CERT_FILE": str(trust[0])}
                    with running_service(binary, config, proxy_port, environment=environment):
                        wait_for_forwarding(proxy_port, "1.1", LOOPBACK, ready.server_address[1])
                        response = dns_query(port, "forward.test.", "A", protocol, identifier=0x1357)
                        if name == "trusted-ip":
                            second = dns_query(port, "forward.test.", "AAAA", protocol, identifier=0x2468)
                            after_connects, after_ids = upstream.events()
                            results["doq-connection-reuse"] = {
                                "response": second,
                                "connects": after_connects - before_connects,
                                "wire-ids": after_ids[len(before_ids):],
                            }
                        elif name == "trusted-host":
                            mid_bootstrap = bootstrap.queries[bootstrap_key]
                            second = dns_query(port, "forward.test.", "AAAA", protocol, identifier=0x2468)
                            after_connects, after_ids = upstream.events()
                            results["doq-bootstrap-cache"] = {
                                "response": second,
                                "bootstrap-used-again": bootstrap.queries[bootstrap_key] > mid_bootstrap,
                                "connects": after_connects - before_connects,
                                "wire-ids": after_ids[len(before_ids):],
                            }
                after_connects, after_ids = upstream.events()
                entry = {
                    "response": response,
                    "upstream-used": backend.queries[query_key] > before_query,
                    "bootstrap-used": bootstrap.queries[bootstrap_key] > before_bootstrap,
                    "wire-ids-zero": all(query_id == 0 for query_id in after_ids[len(before_ids):]),
                }
                if name == "quic-bootstrap":
                    boot_connects, boot_ids = boot_doq.events()
                    entry["quic-bootstrap-connects"] = boot_connects - before_boot_connects
                    entry["quic-bootstrap-ids-zero"] = (
                        bool(boot_ids[len(before_boot_ids):])
                        and all(query_id == 0 for query_id in boot_ids[len(before_boot_ids):])
                    )
                results[f"doq-{name}"] = entry

            before_connects, before_ids = reconnect_server.events()
            with dns_config(reconnect_server, True, transport="quic") as (config, port):
                proxy_port = next(value for value in available_ports(2) if value != port)
                config += f"  default-nameserver: ['{plain_bootstrap}']\n"
                config = f"port: {proxy_port}\n{config}rules:\n  - MATCH,DIRECT\n"
                environment = {"SSL_CERT_FILE": str(authority[0])}
                with running_service(binary, config, proxy_port, environment=environment):
                    wait_for_forwarding(proxy_port, "1.1", LOOPBACK, ready.server_address[1])
                    first = dns_query(port, "forward.test.", "A", "udp", identifier=0x1111)
                    second = dns_query(port, "canonical.test.", "A", "udp", identifier=0x2222)
            after_connects, after_ids = reconnect_server.events()
            results["doq-reconnect"] = {
                "first": first,
                "second": second,
                "reconnected": after_connects - before_connects >= 2,
                "wire-ids": after_ids[len(before_ids):],
            }
    return results
