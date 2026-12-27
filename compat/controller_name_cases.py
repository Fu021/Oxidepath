"""控制器里含空格、中文、加号、斜杠和百分号的资源名称。只访问本机临时配置。"""

import json
from urllib.parse import quote

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller


def exercise_controller_names(binary, running_service):
    proxy, api = available_ports(2, udp=True)
    labels = {
        "space": "a b", "plus": "a+b", "slash": "a/b", "hash": "a#b",
        "unicode": "地区 港", "offer": "香港 + 10%", "short": "x%2",
        "literal-space": "a%20b", "literal-slash": "a%2Fb", "literal-hash": "a%23b",
        "literal-letter": "地区 %E6%B8%AF", "nested": "a%2520b", "no-peer": "only%20one",
        "with-slash": "a%20b/01",
    }

    def node(name):
        return {"name": name, "type": "socks5", "server": LOOPBACK, "port": 1, "udp": True}

    config = {
        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
        "log-level": "silent", "profile": {"store-selected": False},
        "proxies": [node(name) for name in labels.values()],
        "proxy-groups": [
            {"type": "select", "name": "g-" + name, "proxies": ["DIRECT", name]}
            for name in labels.values()
        ],
        "proxy-providers": {
            group: {"type": "inline", "payload": [node("m-" + name) for name in labels.values()]}
            for group in ("地区 空", "地区%20空", "服务/节点")
        },
        "rules": ["MATCH,DIRECT"],
    }
    results = {}

    def encoded(value):
        return quote(value, safe="")

    def read(label, path):
        reply = request(api, path)
        body = reply.get("body", {})
        results["controller-name-" + label] = {
            "status": reply["status"],
            **{k: body[k] for k in ("name", "provider-name", "message") if k in body},
        }

    with running_service(binary, json.dumps(config), proxy):
        wait_for_controller(api)
        for label, name in labels.items():
            read("proxy-" + label, "/proxies/" + encoded(name))
            read("group-" + label, "/group/" + encoded("g-" + name))
        for label, name in (("space", "地区 空"), ("literal", "地区%20空"), ("slash", "服务/节点")):
            prefix = "/providers/proxies/" + encoded(name)
            read("provider-" + label, prefix)
            for member in ("space", "literal-space", "literal-slash", "with-slash", "offer"):
                read(f"member-{label}-{member}", prefix + "/" + encoded("m-" + labels[member]))
        for label in ("literal-space", "literal-slash", "with-slash", "offer"):
            name = encoded(labels[label])
            read("default-" + label, "/providers/proxies/default/" + name)
            read("group-member-" + label, "/providers/proxies/g-" + name + "/" + name)
        for label in ("slash", "literal-space", "literal-slash", "with-slash", "offer"):
            # 响应码和两条回读共同区分组名匹配与 JSON 里的成员名匹配。
            name = labels[label]
            path = "/proxies/g-" + encoded(name)
            reply = request(api, path, "PUT", value={"name": name})
            views = request(api, "/proxies")["body"]["proxies"]
            results["controller-name-select-" + label] = {
                "status": reply["status"], "selected": views["g-" + name]["now"],
                "path": request(api, path)["body"]["now"],
            }
    return results
