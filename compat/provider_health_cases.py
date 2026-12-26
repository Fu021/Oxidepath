"""同一订阅的多个测速地址共享并发及冷却时间。"""

from concurrent.futures import ThreadPoolExecutor
import json
from threading import Condition, Event
import time

from controller_cases import LOOPBACK, SECRET, request
from health_cases import HealthOrigin, health_origin, health_relay, wait_for
from http_outbound_cases import definition
from proxy_provider_cases import proxy_file
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import rule_origin, set_response


PATH = "/providers/proxies/Nodes"


def config(proxy, controller, provider, groups):
    return json.dumps({
        "mixed-port": proxy,
        "external-controller": f"{LOOPBACK}:{controller}",
        "secret": SECRET,
        "proxy-providers": {"Nodes": provider},
        "proxy-groups": groups,
        "rules": ["MATCH,REJECT"],
    })


def exercise_provider_health_batch(binary, running_service):
    # 在本机 HTTP 服务扣住第一批应答，观察能同时到达几个请求。
    # 固定版遍历额外 URL 的顺序不固定，不比较其先后。
    started = Condition()
    release = Event()
    pending = []

    class Hold(HealthOrigin):
        def do_HEAD(self):
            with started:
                pending.append(self.path)
                started.notify_all()
            release.wait(4)
            super().do_HEAD()

    with health_origin(Hold) as origin, health_relay(LOOPBACK) as relay:
        origin.socket.listen(32)
        relay.socket.listen(32)
        proxy, controller = available_ports(2)
        base = f"http://{LOOPBACK}:{origin.server_port}/"
        nodes = ["Ax", "By", "Az", "Cz"]
        provider = {
            "type": "inline",
            "payload": [definition(relay, name) for name in nodes],
            "health-check": {
                "enable": False, "url": base + "main", "timeout": 4500, "expected-status": "302",
            },
        }
        groups = [
            {
                "name": name, "type": "select", "use": ["Nodes"], "url": base + path,
                "filter": match, "interval": 0, "expected-status": "204", **extra,
            }
            for name, path, match, extra in (
                ("Same", "main", "By", {}),
                ("First", "shared", "^A", {}),
                ("Second", "shared", "x$`^B", {}),
                ("All", "mixed", "", {}),
                ("Some", "mixed", "^A", {}),
                ("Exclude", "exclude", "^A", {"exclude-filter": "x$"}),
                ("Blank", "blank", "`^A``^B`", {}),
                ("Spaces", "spaces", " ^A ` ^B ", {}),
                ("None", "none", "^D", {}),
                ("Only", "only", "`", {}),
                ("Redirect", "redirect", "^C", {}),
            )
        ]
        contents = config(proxy, controller, provider, groups)
        with running_service(binary, contents, proxy), ThreadPoolExecutor(max_workers=1) as worker:
            wait_for_controller(controller)
            wait_for(lambda: len(request(controller, PATH)["body"]["proxies"]) == len(nodes), "loaded nodes")
            check = worker.submit(request, controller, PATH + "/healthcheck")
            try:
                with started:
                    if started.wait_for(lambda: len(pending) >= 10, timeout=2):
                        started.wait_for(lambda: len(pending) > 10, timeout=0.1)
                    batch = {"total": len(pending), "main": pending.count("/main")}
            finally:
                release.set()
            batch["status"] = check.result()["status"]
            results = {"health-provider-shared-batch": batch}
            # 相同 URL 对每个成员只检查一次。成员筛选和测速筛选对空项、空格的处理不同。
            checked = {group["url"]: {} for group in groups}
            for node in request(controller, PATH)["body"]["proxies"]:
                for url, history in node["extra"].items():
                    checked[url][node["name"]] = [history["alive"], len(history["history"])]
            for url, state in checked.items():
                results["health-provider-extra-" + url.removeprefix(base)] = state
            results["health-provider-group-members"] = {
                name: request(controller, "/proxies/" + name)["body"]["all"]
                for name in ("Blank", "Spaces", "Exclude", "Only")
            }
            results["health-provider-head-count"] = origin.requests.qsize()
            return results


def exercise_provider_health_refresh(binary, running_service):
    with health_origin() as origin, health_relay(LOOPBACK) as relay, rule_origin() as source:
        proxy, controller = available_ports(2)
        url = f"http://{LOOPBACK}:{origin.server_port}/check"
        provider = {
            "type": "http", "url": f"http://{LOOPBACK}:{source.server_address[1]}/list",
            "path": "nodes.yaml", "proxy": "DIRECT",
            "health-check": {"enable": True, "url": url, "interval": 600, "lazy": False},
        }
        groups = [{"name": "Pick", "type": "select", "use": ["Nodes"]}]

        def publish(name):
            set_response(source, "/list", proxy_file(definition(relay, name)))

        def state():
            members = request(controller, PATH)["body"]["proxies"]
            if not members:
                return None
            member, = members
            return [member["name"], len(member["extra"].get(url, {}).get("history", []))]

        publish("Initial")
        with running_service(binary, config(proxy, controller, provider, groups), proxy):
            wait_for_controller(controller)
            start = time.monotonic()
            wait_for(lambda: state() == ["Initial", 1], "initial health check")
            publish("Updated")
            assert request(controller, PATH, "PUT")["status"] == 204
            assert request(controller, PATH + "/healthcheck")["status"] == 204
            assert time.monotonic() - start < 0.8, "missed one-second check window"
            time.sleep(1.15)
            results = {"health-provider-refresh-during-cooldown": state()}
            assert request(controller, PATH + "/healthcheck")["status"] == 204
            results["health-provider-refresh-manual"] = state()
            time.sleep(1.15)
            publish("Final")
            assert request(controller, PATH, "PUT")["status"] == 204
            wait_for(lambda: state() == ["Final", 1], "automatic check after refresh")
            results["health-provider-refresh-automatic"] = [state(), origin.requests.qsize()]
            return results
