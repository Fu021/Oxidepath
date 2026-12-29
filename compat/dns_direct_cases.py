import json
from functools import partial
import time

from controller_cases import request
from dns_cases import LOOPBACK, TIMEOUT, dns_config, dns_query, dns_upstream, upstream_response
from dns_upstream_route_cases import DnsConnectRelay
from http_inbound_cases import forward_relay
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import round_trip, udp_socket


DOMAIN = "direct-dns.test"
PRIMARY_ADDRESS = "127.0.0.2"
QUERY = ("udp", f"{DOMAIN}.", 1)


def answer(address):
    answers = {(f"{DOMAIN}.", 1): (address, 120)} if address else {}
    return partial(upstream_response, answers=answers)


def url(server):
    return f"udp://{LOOPBACK}:{server.server_address[1]}"


def exercise_dns_direct(binary, running_service, check_config, echo_origin, probe, wait_for_forwarding, socks_address, reply):
    results = {}
    for name, upstream in (
        ("empty", []),
        ("system", ["system"]),
        ("system-url", ["system://"]),
        ("invalid", ["invalid://127.0.0.1"]),
    ):
        config = {"dns": {"enable": True, "direct-nameserver": upstream}}
        results[f"dns-direct-config-{name}"] = check_config(binary, json.dumps(config))

    with (
        dns_upstream(answer(PRIMARY_ADDRESS)) as primary,
        dns_upstream(answer(LOOPBACK)) as direct,
        dns_upstream(answer(LOOPBACK)) as policy,
        dns_upstream(answer(None)) as missing,
        echo_origin() as origin,
        echo_origin() as ready,
        udp_socket(timeout=TIMEOUT) as datagram_origin,
    ):
        servers = {"primary": primary, "direct": direct, "policy": policy, "missing": missing}
        for label, upstream, use_policy, follow, rule, hosts in (
            ("separate", direct, False, False, "MATCH,DIRECT", ""),
            ("ignore-policy", direct, True, False, "MATCH,DIRECT", ""),
            ("follow-policy", missing, True, True, "MATCH,DIRECT", ""),
            ("unmatched-policy", direct, False, True, "MATCH,DIRECT", ""),
            ("cidr-before-direct", direct, False, False, f"IP-CIDR,{PRIMARY_ADDRESS}/32,DIRECT", ""),
            ("hosts", missing, False, False, "MATCH,DIRECT", f"hosts: {{'{DOMAIN}': '{LOOPBACK}'}}\n"),
            ("no-fallback", missing, True, False, "MATCH,DIRECT", ""),
            ("disabled", None, True, True, "MATCH,DIRECT", ""),
        ):
            before = {name: server.queries[QUERY] for name, server in servers.items()}
            dns = f"  direct-nameserver-follow-policy: {str(follow).lower()}\n"
            if upstream is not None:
                dns += f"  direct-nameserver: ['{url(upstream)}']\n"
            if use_policy:
                dns += f"  nameserver-policy: {{'{DOMAIN}': '{url(policy)}'}}\n"
            with dns_config(primary, False, hosts=hosts, settings=dns) as (config, dns_port):
                proxy_port, controller_port = available_ports(2)
                target_port = origin.server_address[1]
                ready_port = ready.server_address[1]
                datagram_port = datagram_origin.getsockname()[1]
                options = {
                    "mixed-port": proxy_port,
                    "external-controller": f"{LOOPBACK}:{controller_port}",
                    "rules": [f"DST-PORT,{ready_port},DIRECT", f"DST-PORT,{datagram_port},DIRECT", rule, "MATCH,REJECT"],
                }
                config += "".join(f"{name}: {json.dumps(value)}\n" for name, value in options.items())
                with running_service(binary, config, proxy_port):
                    wait_for_forwarding(proxy_port, "1.1", LOOPBACK, ready_port)
                    if label == "separate":
                        dns_reply = dns_query(dns_port, f"{DOMAIN}.", "A")
                    result = probe(
                        proxy_port, DOMAIN, target_port, "1.1", "REJECT" if label == "no-fallback" else "DIRECT",
                    )
                    observed = {"tcp": result["payload"] == reply.hex()}
                    if label == "separate":
                        observed["listener"] = dns_reply["answers"][0][-1]
                        address = socks_address(LOOPBACK, datagram_port)
                        domain = socks_address(DOMAIN, datagram_port)
                        with udp_socket(timeout=TIMEOUT) as client, udp_socket(timeout=TIMEOUT) as reused:
                            round_trip(client, proxy_port, datagram_origin, domain, address)
                            round_trip(reused, proxy_port, datagram_origin, address, address)
                            round_trip(reused, proxy_port, datagram_origin, domain, address)
                        observed["udp"] = True
                        observed["cached"] = direct.queries[QUERY] - before["direct"] == 1
                        observed["flush"] = request(controller_port, "/cache/dns/flush", "POST")["status"]
                        deadline = time.monotonic() + TIMEOUT
                        while True:
                            result = probe(proxy_port, DOMAIN, target_port, "1.1", "DIRECT")
                            if direct.queries[QUERY] - before["direct"] >= 2 or time.monotonic() >= deadline:
                                break
                            time.sleep(0.02)
                        observed["forwarded-after-flush"] = result["payload"] == reply.hex()
            observed["upstreams"] = {
                name: server.queries[QUERY] - before[name] for name, server in servers.items()
            }
            results[f"dns-direct-{label}"] = observed

        with dns_upstream(answer(LOOPBACK)) as proxy_dns:
            before = {name: server.queries[QUERY] for name, server in servers.items()}
            relay_port, proxy_port = available_ports(2)
            proxy = {"name": "Relay", "type": "http", "server": DOMAIN, "port": relay_port}
            settings = f"  direct-nameserver: ['{url(direct)}']\n  proxy-server-nameserver: ['{url(proxy_dns)}']\n"
            with dns_config(primary, False, settings=settings) as (config, _):
                config += (
                    f"mixed-port: {proxy_port}\nproxies: {json.dumps([proxy])}\n"
                    f"rules: ['DST-PORT,{ready.server_address[1]},DIRECT', 'MATCH,Relay']\n"
                )
                relay_config = f"mixed-port: {relay_port}\nrules: ['MATCH,DIRECT']\n"
                with running_service(binary, relay_config, relay_port), running_service(binary, config, proxy_port):
                    wait_for_forwarding(relay_port, "1.1", LOOPBACK, ready.server_address[1])
                    wait_for_forwarding(proxy_port, "1.1", LOOPBACK, ready.server_address[1])
                    result = probe(proxy_port, LOOPBACK, origin.server_address[1], "1.1", "DIRECT")
                results["dns-direct-proxy-resolver"] = {
                    "tcp": result["payload"] == reply.hex(),
                    "proxy-dns": proxy_dns.queries[QUERY],
                    "upstreams": {name: server.queries[QUERY] - before[name] for name, server in servers.items()},
                }
    results.update(dialer_cases(binary, running_service, socks_address))
    return results


def dialer_cases(binary, running_service, socks_address):
    # 三个上游都让节点可达，按实际查询次数区分，避免靠拨号超时判断。前置 HTTP 代理另记收到的主机名。
    results = {}
    relay_port, = available_ports(1)
    relay_config = f"mixed-port: {relay_port}\nrules: ['MATCH,DIRECT']\n"
    with (
        dns_upstream(answer(LOOPBACK)) as primary,
        dns_upstream(answer(LOOPBACK)) as direct,
        dns_upstream(answer(LOOPBACK)) as node,
        stream_origin() as ready_port,
        stream_origin() as origin_port,
        udp_socket(timeout=TIMEOUT) as datagram,
        forward_relay(DnsConnectRelay) as front,
        running_service(binary, relay_config, relay_port),
    ):
        wait_for_stream(relay_port, ready_port)
        servers = {"primary": primary, "direct": direct, "proxy": node}
        for label, via in (
            ("tcp-direct", "DIRECT"), ("tcp-group", "Line"), ("tcp-named", "Named"),
            ("tcp-hosts", "Line"), ("tcp-remote", "Remote"),
            ("udp-direct", "DIRECT"), ("udp-group", "Line"), ("udp-named", "Named"),
        ):
            udp = label.startswith("udp-")
            proxy_port, = available_ports(1)
            proxies = [
                {"name": "Relay", "type": "socks5" if udp else "http", "server": DOMAIN,
                 "port": relay_port, "dialer-proxy": via, "udp": True},
                {"name": "Named", "type": "direct"},
                {"name": "Remote", "type": "http", "server": LOOPBACK, "port": front.server_address[1]},
            ]
            hosts = f"hosts: {{'{DOMAIN}': '{LOOPBACK}'}}\n" if label == "tcp-hosts" else ""
            settings = f"  proxy-server-nameserver: ['{url(node)}']\n"
            if label != "tcp-direct":
                settings += f"  direct-nameserver: ['{url(direct)}']\n"
            before = {name: server.queries[QUERY] for name, server in servers.items()}
            with dns_config(primary, False, hosts=hosts, settings=settings) as (config, _):
                config += (
                    f"mixed-port: {proxy_port}\nproxies: {json.dumps(proxies)}\n"
                    "proxy-groups: [{name: Line, type: select, proxies: [DIRECT]}]\n"
                    f"rules: ['DST-PORT,{ready_port},DIRECT', 'MATCH,Relay']\n"
                )
                with running_service(binary, config, proxy_port):
                    wait_for_stream(proxy_port, ready_port)
                    if udp:
                        address = socks_address(LOOPBACK, datagram.getsockname()[1])
                        with udp_socket(timeout=TIMEOUT) as client:
                            round_trip(client, proxy_port, datagram, address, address)
                        forwarded = True
                    else:
                        forwarded = stream_probe(proxy_port, LOOPBACK, origin_port, b"node")
            observed = {name: server.queries[QUERY] - before[name] for name, server in servers.items()}
            observed["forwarded"] = forwarded
            if via == "Remote":
                observed["connect"] = list(front.requests.get(timeout=TIMEOUT))
            results[f"dns-direct-dialer-{label}"] = observed
    return results
