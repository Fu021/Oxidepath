"""订阅重排、暂时移除、恢复成员时，核对控制器及实际的出站连接。"""

from contextlib import ExitStack
import json
import time

from controller_cases import LOOPBACK, SECRET, request
from group_cases import select
from health_cases import health_origin, health_relay, wait_for
from http_outbound_cases import definition
from load_balance_cases import observe_relay
from proxy_provider_cases import proxy_file
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import rule_origin, set_response


def exercise_provider_group_changes(binary, running_service, echo_origin, wait_for_forwarding, probe, reply):
    with (
        health_origin() as origin, rule_origin() as source, echo_origin() as ready,
        echo_origin() as destination, ExitStack() as services,
    ):
        relays = {key: services.enter_context(health_relay(LOOPBACK)) for key in "abcd"}
        for server in (*relays.values(), origin):
            server.socket.listen(32)
        proxy, controller = available_ports(2)
        ready_port = ready.server_address[1]
        target = destination.server_address[1]
        url = f"http://{LOOPBACK}:{origin.server_port}/check"
        provider = {
            "type": "http", "url": f"http://{LOOPBACK}:{source.server_address[1]}/list",
            "path": "nodes.yaml", "proxy": "DIRECT",
            "health-check": {"enable": True, "url": url, "interval": 600, "lazy": False},
        }
        groups = [
            {"name": "Pick", "type": "select"},
            {"name": "Fail", "type": "fallback"},
            {"name": "Test", "type": "url-test"},
            {"name": "Round", "type": "load-balance", "strategy": "round-robin"},
            {"name": "Sticky", "type": "load-balance", "strategy": "sticky-sessions"},
        ]
        config = {
            "mixed-port": proxy,
            "external-controller": f"{LOOPBACK}:{controller}",
            "secret": SECRET,
            "proxy-providers": {"Nodes": provider},
            "proxy-groups": [dict(group, use=["Nodes"], url=url) for group in groups],
            "rules": [f"DST-PORT,{ready_port},DIRECT"]
            + [f"DOMAIN,{group['name'].lower()}.test,{group['name']}" for group in groups]
            + ["MATCH,REJECT"],
        }

        def forward(name):
            host = name.lower() + ".test"
            assert probe(proxy, host, target, "socks5", "DIRECT")["payload"] == reply.hex()
            return observe_relay(relays, host, target)

        def view(name):
            return request(controller, "/proxies/" + name)["body"]

        path = "/providers/proxies/Nodes"
        results = {}
        for step, layout in (
            ("initial", "Aa Bb Cc"), ("replace", "Aa Bd Cc"), ("reorder", "Bd Cc Aa"),
            ("removed", "Cc Aa"), ("returned", "Aa Bb Cc"), ("single", "Dd"),
        ):
            nodes = layout.split()
            names = [name for name, _ in nodes]
            definitions = [definition(relays[server], name) for name, server in nodes]
            set_response(source, "/list", proxy_file(*definitions))
            if step == "initial":
                services.enter_context(running_service(binary, json.dumps(config), proxy))
                wait_for_controller(controller)
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                wait_for(lambda: view("Pick")["all"] == names, "subscription loaded")
                for group in ("Pick", "Fail", "Test"):
                    assert select(controller, group, "B")["status"] == 204
                start = time.monotonic()
            else:
                assert request(controller, path, "PUT")["status"] == 204
                wait_for(lambda: view("Pick")["all"] == names, "subscription changed")

            state = {"members": names}
            for group in ("Pick", "Fail", "Round", "Test"):
                current = view(group)
                assert current["all"] == names
                # 固定版在缓存期内仍使用已撤销的地址。只在原地址有效时比较它的拨号。
                if group == "Test" and step not in ("initial", "returned"):
                    state[group] = {"fixed": current.get("fixed")}
                    continue
                state[group] = [current.get("now"), current.get("fixed"), forward(group)]
            if step in ("initial", "replace", "reorder", "single"):
                # 首次桶号随机。只核对成员数不变时是否沿用原下标，以及缩至单节点后能否重选。
                relay = forward("Sticky")
                index = [server for _, server in nodes].index(relay)
                if step == "initial":
                    bucket = index
                state["sticky"] = {
                    "reused": forward("Sticky") == relay,
                    "index": index == (0 if step == "single" else bucket),
                }
            results["provider-dynamic-" + step] = state
        assert time.monotonic() - start < 9, "missed ten-second selection cache"
        # 临时成员在十秒到期后才能取代原来的选择。此时把 B 恢复，
        # 下一次到期前仍应使用 D，不能一直留在 D 或马上切回 B。
        def inspect_test():
            value = view("Test")
            return [value["all"], value["now"], value.get("fixed"), forward("Test")]

        time.sleep(10.4)
        results["provider-dynamic-expired"] = inspect_test()
        set_response(source, "/list", proxy_file(definition(relays["d"], "D"), definition(relays["b"], "B")))
        assert request(controller, path, "PUT")["status"] == 204
        wait_for(lambda: view("Pick")["all"] == ["D", "B"], "fixed member returned")
        results["provider-dynamic-available-again"] = inspect_test()
        time.sleep(10.4)
        results["provider-dynamic-pinned-again"] = inspect_test()
        return results
