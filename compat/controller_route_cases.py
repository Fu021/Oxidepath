"""控制器路由的末尾斜杠、普通 OPTIONS、HEAD 和资源查找顺序。"""
import http.client
import json

from controller_cases import AUTH, LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller


def method_result(port, method, path):
    # 不传 Origin 或 Access-Control-Request-Method，保留 CORS 预检的独立覆盖。
    conn = http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
    try:
        conn.request(method, path, headers=AUTH)
        response = conn.getresponse()
        content = response.read()
        result = {"status": response.status}
        if allow := response.getheader("Allow"):
            # 固定版遍历映射生成，方法次序可能随请求改变。
            result["allow"] = sorted(item.strip() for item in allow.split(","))
        if kind := response.getheader("Content-Type"):
            result["type"] = kind
        if nosniff := response.getheader("X-Content-Type-Options"):
            result["nosniff"] = nosniff
        if content:
            result["body"] = json.loads(content) if kind == "application/json" else content.decode()
        return result
    finally:
        conn.close()


def exercise_controller_routes(binary, running_service):
    proxy, api = available_ports(2, udp=True)
    config = {
        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
        "mode": "rule", "log-level": "silent", "profile": {"store-selected": False},
        "proxy-groups": [{"type": "select", "name": "Daily", "proxies": ["DIRECT", "REJECT"]}],
        "rule-providers": {"Local": {"type": "inline", "behavior": "domain", "payload": ["example.test"]}},
        "proxy-providers": {"Nodes": {"type": "inline", "payload": [
            {"name": "ab/c", "type": "socks5", "server": LOOPBACK, "port": 1},
        ]}},
        "rules": ["DOMAIN,example.test,DIRECT", "MATCH,Daily"],
    }
    results = {}

    def record(name, value):
        results["controller-route-" + name] = value

    def read(path):
        response = request(api, path)
        if path.rstrip("/") == "/group" and response["status"] == 200:
            # 组列表来自映射。只按组名排列各行，保留组内成员的实际顺序。
            response["body"]["proxies"].sort(key=lambda group: group["name"])
        if path.rstrip("/") == "/connections" and response["status"] == 200:
            # 只比较 API 字段和连接本身，累计流量和进程内存会变化。
            data = response["body"]
            response["body"] = {"keys": sorted(data), "connections": data["connections"]}
        return response

    with running_service(binary, json.dumps(config), proxy):
        wait_for_controller(api)
        # HEAD 不应执行 GET 处理器，尤其不能启动流式订阅或测速。
        paths = {
            "root": "/", "version": "/version", "configs": "/configs", "geo": "/configs/geo",
            "rules": "/rules", "disable": "/rules/disable", "proxies": "/proxies",
            "proxy": "/proxies/DIRECT", "proxy-delay": "/proxies/DIRECT/delay",
            "groups": "/group", "group": "/group/Daily", "group-delay": "/group/Daily/delay",
            "group-direct": "/group/DIRECT", "rule-providers": "/providers/rules",
            "rule-source": "/providers/rules/Local", "providers": "/providers/proxies",
            "provider": "/providers/proxies/Daily", "member": "/providers/proxies/Daily/DIRECT",
            "member-escaped": "/providers/proxies/Nodes/ab%2Fc",
            "provider-health": "/providers/proxies/Daily/healthcheck",
            "member-health": "/providers/proxies/Daily/DIRECT/healthcheck",
            "connections": "/connections", "close": "/connections/1", "dns": "/dns/query",
            "cache-dns": "/cache/dns/flush", "cache-fakeip": "/cache/fakeip/flush",
            "traffic": "/traffic", "memory": "/memory", "logs": "/logs", "upgrade": "/upgrade",
            "upgrade-geo": "/upgrade/geo", "upgrade-ui": "/upgrade/ui", "restart": "/restart",
            "storage": "/storage/abc", "missing-proxy": "/proxies/missing", "missing-group": "/group/missing",
            "missing-rule-source": "/providers/rules/missing", "missing-provider": "/providers/proxies/missing",
            "missing-member": "/providers/proxies/Daily/missing",
            "missing-member-health": "/providers/proxies/Daily/missing/healthcheck",
            "missing-proxy-delay": "/proxies/missing/delay", "missing-group-delay": "/group/missing/delay",
        }
        for label, path in paths.items():
            result = {
                "head": method_result(api, "HEAD", path),
                "options": method_result(api, "OPTIONS", path),
            }
            if path != "/":
                result["slash"] = method_result(api, "OPTIONS", path + "/")
            record(label, result)

        for label in (
            "version", "configs", "rules", "proxies", "proxy", "groups", "group", "rule-providers",
            "providers", "provider", "member", "member-escaped", "connections", "missing-proxy", "missing-member",
        ):
            path = paths[label]
            base = read(path)
            slash = read(path + "/")
            record("get-" + label, {"status": slash["status"], "same": slash == base})
        for label, method, path in [
            ("double", "GET", "/configs//"), ("extra", "GET", "/version/"),
            ("group-action", "GET", "/group/Daily/delay/"), ("storage-child", "GET", "/storage/abc/"),
            ("rule-read", "GET", "/providers/rules/Local/"), ("missing-rule-read", "GET", "/providers/rules/missing/"),
            ("configs-method", "POST", "/configs/"), ("group-method", "POST", "/group/Daily/"),
            ("provider-method", "POST", "/providers/proxies/Nodes/ab%2Fc/"),
        ]:
            record("boundary-" + label, method_result(api, method, path))
        record("switch", {
            "reply": request(api, "/proxies/Daily/", "PUT", value={"name": "REJECT"}),
            "now": read("/proxies/Daily")["body"]["now"],
        })
        record("patch", {
            "reply": request(api, "/configs/", "PATCH", value={"mode": "direct"}),
            "mode": read("/configs")["body"]["mode"],
        })
        record("refresh", request(api, "/providers/rules/Local/", "PUT"))
    return results
