from concurrent.futures import ThreadPoolExecutor, wait
import json
from pathlib import Path
import socketserver
import tempfile
import threading
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from dns_cases import dns_config, dns_query, dns_upstream, upstream_response
from http_inbound_cases import ForwardHttpRelay, forward_relay
from reload_cases import available_ports, update, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe


def first_answer(port, name, kind="A"):
    answers = dns_query(port, name, kind)["answers"]
    return answers[0][-1] if answers else None


def fakeip_config(
    proxy,
    controller,
    dns_port,
    upstream_port,
    ready_port,
    *,
    store_fake_ip=True,
    ipv4_range="198.18.0.1/29",
    ipv6_range="fd00::1/125",
    enhanced_mode="fake-ip",
    dns_enable=True,
    ipv6=True,
    extra_rules=(),
    extra_dns=None,
    proxies=None,
):
    config = {
        "mixed-port": proxy,
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "ipv6": ipv6,
        "log-level": "debug",
        "profile": {"store-selected": False, "store-fake-ip": store_fake_ip},
        "hosts": {
            "route.test": LOOPBACK,
            "beta.test": LOOPBACK,
        },
        "rules": [
            f"DST-PORT,{ready_port},DIRECT",
            *extra_rules,
            "DOMAIN,route.test,DIRECT",
            "MATCH,REJECT",
        ],
    }
    if proxies:
        config["proxies"] = proxies
    if dns_enable:
        dns = {
            "enable": True,
            "listen": f"{LOOPBACK}:{dns_port}",
            "ipv6": ipv6,
            "use-hosts": False,
            "use-system-hosts": False,
            "enhanced-mode": enhanced_mode,
            "nameserver": [f"udp://{LOOPBACK}:{upstream_port}"],
            "fake-ip-filter": [],
            "fake-ip-ttl": 7,
        }
        if ipv4_range is not None:
            dns["fake-ip-range"] = ipv4_range
        if ipv6_range is not None:
            dns["fake-ip-range6"] = ipv6_range
        if extra_dns:
            dns.update(extra_dns)
        config["dns"] = dns
    else:
        config["dns"] = {"enable": False}
    return json.dumps(config)


def probe_origin(proxy, address, target, origin, probe_fn, policy):
    origin.contacted.clear()
    observed = probe_fn(proxy, address, target, "socks5", policy)
    observed["origin-contacted"] = origin.contacted.is_set()
    return observed


def exercise_fakeip_persistence(
    binary, running_service, echo_origin, wait_for_forwarding, probe_fn, upstream
):
    results = {}
    with echo_origin() as origin, echo_origin() as ready, tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        ready_port = ready.server_address[1]
        target = origin.server_address[1]
        proxy, controller, dns_port = available_ports(3, udp=True)
        cfg = lambda **kwargs: fakeip_config(
            proxy, controller, dns_port, upstream.server_address[1], ready_port, **kwargs
        )

        with running_service(binary, cfg(store_fake_ip=True), proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["fakeip-persist-run1"] = {
                "route-v4": first_answer(dns_port, "route.test.", "A"),
                "route-v6": first_answer(dns_port, "route.test.", "AAAA"),
                "beta-v4": first_answer(dns_port, "beta.test.", "A"),
                "beta-v6": first_answer(dns_port, "beta.test.", "AAAA"),
            }

        with running_service(binary, cfg(store_fake_ip=True), proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["fakeip-persist-route-allowed"] = probe_origin(
                proxy, "198.18.0.4", target, origin, probe_fn, "DIRECT"
            )
            results["fakeip-persist-route-rejected"] = probe_origin(
                proxy, "198.18.0.5", target, origin, probe_fn, "REJECT"
            )
            results["fakeip-persist-route-unmapped"] = probe_origin(
                proxy, "198.18.0.6", target, origin, probe_fn, "REJECT"
            )
            results["fakeip-persist-run2-wrap"] = {
                "route-v4": first_answer(dns_port, "route.test.", "A"),
                "route-v6": first_answer(dns_port, "route.test.", "AAAA"),
                "gamma-v4": first_answer(dns_port, "gamma.test.", "A"),
                "gamma-v6": first_answer(dns_port, "gamma.test.", "AAAA"),
                "delta-v4": first_answer(dns_port, "delta.test.", "A"),
                "delta-v6": first_answer(dns_port, "delta.test.", "AAAA"),
            }

        with running_service(binary, cfg(store_fake_ip=True), proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["fakeip-persist-run3-cycle"] = {
                "delta-v4": first_answer(dns_port, "delta.test.", "A"),
                "delta-v6": first_answer(dns_port, "delta.test.", "AAAA"),
                "epsilon-v4": first_answer(dns_port, "epsilon.test.", "A"),
                "epsilon-v6": first_answer(dns_port, "epsilon.test.", "AAAA"),
                "gamma-v4": first_answer(dns_port, "gamma.test.", "A"),
                "gamma-v6": first_answer(dns_port, "gamma.test.", "AAAA"),
            }

        with running_service(binary, cfg(store_fake_ip=False), proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["fakeip-persist-disabled"] = {
                "fresh-v4": first_answer(dns_port, "fresh.test.", "A"),
                "fresh-v6": first_answer(dns_port, "fresh.test.", "AAAA"),
            }

        with running_service(
            binary,
            cfg(store_fake_ip=True, ipv4_range="198.19.0.1/29", ipv6_range="fd00::1/125"),
            proxy,
            directory=directory,
        ):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["fakeip-persist-v4-range-change"] = {
                "v4-new": first_answer(dns_port, "v4-new.test.", "A"),
                "v6-delta": first_answer(dns_port, "delta.test.", "AAAA"),
                "v6-next": first_answer(dns_port, "v6-next.test.", "AAAA"),
            }
    return results


def exercise_fakeip_reload(binary, running_service, echo_origin, wait_for_forwarding, upstream):
    results = {}
    with echo_origin() as ready:
        ready_port = ready.server_address[1]
        proxy, controller, dns_port = available_ports(3, udp=True)
        cfg = lambda **kwargs: fakeip_config(
            proxy,
            controller,
            dns_port,
            upstream.server_address[1],
            ready_port,
            ipv6=False,
            ipv6_range="",
            **kwargs,
        )

        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            with running_service(binary, cfg(store_fake_ip=True), proxy, directory=directory):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                assert first_answer(dns_port, "route.test.", "A") == "198.18.0.4"

            with running_service(binary, cfg(store_fake_ip=True), proxy, directory=directory):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                assert update(controller, payload=cfg(store_fake_ip=True))["status"] == 204
                results["fakeip-reload-keep"] = {
                    "route": first_answer(dns_port, "route.test.", "A"),
                    "beta": first_answer(dns_port, "beta.test.", "A"),
                }
                assert update(controller, payload=cfg(store_fake_ip=False))["status"] == 204
                results["fakeip-reload-disable"] = {
                    "route": first_answer(dns_port, "route.test.", "A"),
                }

        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            with running_service(binary, cfg(store_fake_ip=True), proxy, directory=directory):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                assert first_answer(dns_port, "route.test.", "A") == "198.18.0.4"

            with running_service(binary, cfg(store_fake_ip=False), proxy, directory=directory):
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                assert first_answer(dns_port, "mem.test.", "A") == "198.18.0.4"
                assert update(controller, payload=cfg(store_fake_ip=True))["status"] == 204
                results["fakeip-reload-enable"] = {
                    "route": first_answer(dns_port, "route.test.", "A"),
                    "gamma": first_answer(dns_port, "gamma.test.", "A"),
                }
                assert (
                    update(
                        controller,
                        payload=cfg(store_fake_ip=True, ipv4_range="198.19.0.1/29"),
                    )["status"]
                    == 204
                )
                results["fakeip-reload-range-change"] = {
                    "fresh": first_answer(dns_port, "range-reload.test.", "A"),
                }
    return results


def exercise_fakeip_flush(
    binary, running_service, echo_origin, wait_for_forwarding, probe_fn, upstream
):
    results = {}
    with echo_origin() as origin, echo_origin() as ready, tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        ready_port = ready.server_address[1]
        target = origin.server_address[1]
        proxy, controller, dns_port = available_ports(3, udp=True)
        cfg = lambda **kwargs: fakeip_config(
            proxy, controller, dns_port, upstream.server_address[1], ready_port, **kwargs
        )

        with running_service(binary, cfg(store_fake_ip=True), proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["cache-fakeip-flush-unauthorized"] = request(
                controller, "/cache/fakeip/flush", "POST", headers={"Authorization": "Bearer wrong"}
            )
            results["cache-fakeip-flush-method"] = request(
                controller, "/cache/fakeip/flush", "GET"
            )["status"]

            assert first_answer(dns_port, "route.test.", "A") == "198.18.0.4"
            assert first_answer(dns_port, "route.test.", "AAAA") == "fd00::4"
            assert first_answer(dns_port, "beta.test.", "A") == "198.18.0.5"
            assert first_answer(dns_port, "beta.test.", "AAAA") == "fd00::5"

            before = probe_origin(proxy, "198.18.0.4", target, origin, probe_fn, "DIRECT")
            dns_flush_response = request(controller, "/cache/dns/flush", "POST")
            time.sleep(0.05)
            after_dns_flush = probe_origin(proxy, "198.18.0.4", target, origin, probe_fn, "DIRECT")
            flush_response = request(controller, "/cache/fakeip/flush", "POST")
            after_rejected = probe_origin(proxy, "198.18.0.4", target, origin, probe_fn, "REJECT")
            results["cache-fakeip-flush-active"] = {
                "before-contacted": before["origin-contacted"],
                "dns-flush": dns_flush_response,
                "after-dns-flush-contacted": after_dns_flush["origin-contacted"],
                "flush": flush_response,
                "after-rejected": after_rejected,
                "reallocated-v4": first_answer(dns_port, "after-flush.test.", "A"),
                "reallocated-v6": first_answer(dns_port, "after-flush.test.", "AAAA"),
            }
            assert request(controller, "/cache/fakeip/flush", "POST")["status"] == 204

        with running_service(binary, cfg(store_fake_ip=True), proxy, directory=directory):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            results["cache-fakeip-flush-persisted"] = {
                "v4": first_answer(dns_port, "post-restart.test.", "A"),
                "v6": first_answer(dns_port, "post-restart.test.", "AAAA"),
            }

        with running_service(binary, cfg(store_fake_ip=False), proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
            assert first_answer(dns_port, "route.test.", "A") == "198.18.0.4"
            assert first_answer(dns_port, "route.test.", "AAAA") == "fd00::4"
            memory_flush = request(controller, "/cache/fakeip/flush", "POST")
            results["cache-fakeip-flush-memory"] = {
                "flush": memory_flush,
                "after-rejected": probe_origin(
                    proxy, "198.18.0.4", target, origin, probe_fn, "REJECT"
                ),
                "reallocated-v4": first_answer(dns_port, "mem-after.test.", "A"),
                "reallocated-v6": first_answer(dns_port, "mem-after.test.", "AAAA"),
            }

        with running_service(
            binary, cfg(store_fake_ip=False, enhanced_mode="redir-host"), proxy
        ):
            wait_for_controller(controller)
            results["cache-fakeip-flush-redir-host"] = request(
                controller, "/cache/fakeip/flush", "POST"
            )

        with running_service(binary, cfg(store_fake_ip=False, dns_enable=False), proxy):
            wait_for_controller(controller)
            results["cache-fakeip-flush-dns-disabled"] = request(
                controller, "/cache/fakeip/flush", "POST"
            )
            results["cache-dns-flush-dns-disabled"] = request(
                controller, "/cache/dns/flush", "POST"
            )
    return results


def flush_with_query_in_flight(binary, running_service):
    """清缓存时阻塞第一次上游查询，检查之后的同名查询及最后缓存的地址。"""
    name = "in-flight.test."
    started, release = threading.Event(), threading.Event()

    def respond(packet, queries, protocol):
        first = not started.is_set()
        address = "203.0.113.1" if first else "203.0.113.2"
        response = upstream_response(packet, queries, protocol, {(name, 1): (address, 60)})
        if first:
            started.set()
            release.wait(TIMEOUT)
        return response

    controller, = available_ports(1)
    with (
        dns_upstream(respond, udp_server=socketserver.ThreadingUDPServer) as primary,
        dns_config(primary, True) as (config, port),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        config += f"external-controller: '{LOOPBACK}:{controller}'\nsecret: {json.dumps(SECRET)}\n"
        with running_service(binary, config, port):
            wait_for_controller(controller)
            try:
                first = pool.submit(first_answer, port, name)
                assert started.wait(TIMEOUT)
                status = request(controller, "/cache/dns/flush", "POST")["status"]
                second = pool.submit(first_answer, port, name)
                # 固定版的第二个请求会等第一个，给新查询留出应答窗口后就放行。
                wait([second], timeout=0.5)
            finally:
                release.set()
            addresses = [first.result(), second.result(), first_answer(port, name)]
            return {"status": status, "addresses": addresses, "queries": primary.queries[("udp", name, 1)]}


def exercise_dns_flush(binary, running_service, echo_origin, wait_for_forwarding):
    results = {}
    main_answers = {("cache-flush.test.", 1): ("203.0.113.10", 120)}
    proxy_answers = {("proxy-host.test.", 1): (LOOPBACK, 120)}
    main_respond = lambda packet, queries, protocol: upstream_response(
        packet, queries, protocol, main_answers
    )
    proxy_respond = lambda packet, queries, protocol: upstream_response(
        packet, queries, protocol, proxy_answers
    )

    with (
        dns_upstream(main_respond) as main_upstream,
        dns_upstream(proxy_respond) as proxy_upstream,
        stream_origin() as target,
        echo_origin() as ready,
        forward_relay(ForwardHttpRelay) as relay,
    ):
        ready_port = ready.server_address[1]
        proxy, controller, dns_port = available_ports(3, udp=True)
        tested_config = fakeip_config(
            proxy,
            controller,
            dns_port,
            main_upstream.server_address[1],
            ready_port,
            store_fake_ip=False,
            enhanced_mode="redir-host",
            ipv6=False,
            ipv6_range="",
            extra_rules=(f"DST-PORT,{target},Relay",),
            extra_dns={
                "proxy-server-nameserver": [f"udp://{LOOPBACK}:{proxy_upstream.server_address[1]}"]
            },
            proxies=[
                {
                    "name": "Relay",
                    "type": "http",
                    "server": "proxy-host.test",
                    "port": relay.server_address[1],
                }
            ],
        )
        def probe_relay(payload):
            if not stream_probe(proxy, LOOPBACK, target, payload):
                return False
            return relay.requests.get(timeout=TIMEOUT)[:3] == ("CONNECT", LOOPBACK, target)

        with running_service(binary, tested_config, proxy):
            wait_for_controller(controller)
            wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)

            results["cache-dns-flush-unauthorized"] = request(
                controller, "/cache/dns/flush", "POST", headers={"Authorization": "Bearer wrong"}
            )
            results["cache-dns-flush-method"] = request(
                controller, "/cache/dns/flush", "GET"
            )["status"]

            first_main = first_answer(dns_port, "cache-flush.test.", "A")
            main_answers[("cache-flush.test.", 1)] = ("203.0.113.11", 120)
            cached_main = first_answer(dns_port, "cache-flush.test.", "A")

            proxy_key = ("udp", "proxy-host.test.", 1)
            first_relay = probe_relay(b"first DNS relay")
            after_first_queries = proxy_upstream.queries[proxy_key]
            second_relay = probe_relay(b"cached DNS relay")
            after_second_queries = proxy_upstream.queries[proxy_key]

            flush_response = request(controller, "/cache/dns/flush", "POST")
            time.sleep(0.05)

            flushed_main = first_answer(dns_port, "cache-flush.test.", "A")
            third_relay = probe_relay(b"flushed DNS relay")
            after_third_queries = proxy_upstream.queries[proxy_key]

            results["cache-dns-flush-active"] = {
                "flush": flush_response,
                "main-first": first_main,
                "main-cached": cached_main,
                "main-flushed": flushed_main,
                "relay-first-ok": first_relay,
                "relay-second-ok": second_relay,
                "relay-third-ok": third_relay,
                "proxy-dns-cached": after_first_queries > 0
                and after_second_queries == after_first_queries,
                "proxy-dns-flushed": after_third_queries > after_second_queries,
                "main-dns-isolated": main_upstream.queries[proxy_key] == 0,
            }
    return results


def exercise_fakeip_and_cache(
    binary, running_service, echo_origin, wait_for_forwarding, probe_fn, check_config
):
    results = {
        "config-profile-store-fake-ip-true": check_config(
            binary,
            "profile: {store-fake-ip: true}\n"
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n"
            "  nameserver: ['udp://127.0.0.1:53']\n",
        ),
        "config-profile-store-fake-ip-false": check_config(
            binary,
            "profile: {store-fake-ip: false}\n"
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n"
            "  nameserver: ['udp://127.0.0.1:53']\n",
        ),
        "config-profile-store-fake-ip-without-dns": check_config(
            binary,
            "profile: {store-fake-ip: true}\n",
        ),
        "config-profile-store-fake-ip-invalid": check_config(
            binary,
            "profile: {store-fake-ip: nope}\n",
        ),
    }
    with dns_upstream() as upstream:
        results.update(
            exercise_fakeip_persistence(
                binary, running_service, echo_origin, wait_for_forwarding, probe_fn, upstream
            )
        )
        results.update(
            exercise_fakeip_reload(
                binary, running_service, echo_origin, wait_for_forwarding, upstream
            )
        )
        results.update(
            exercise_fakeip_flush(
                binary, running_service, echo_origin, wait_for_forwarding, probe_fn, upstream
            )
        )
    results.update(
        exercise_dns_flush(binary, running_service, echo_origin, wait_for_forwarding)
    )
    results["cache-dns-flush-in-flight"] = flush_with_query_in_flight(binary, running_service)
    return results
