"""列表、单项、订阅与健康历史中同一节点的完整控制器字段。"""

import json
import os
from pathlib import Path
import re
import socket
from tempfile import TemporaryDirectory
from urllib.parse import quote

from connection_cases import wait_snapshot
from controller_cases import LOOPBACK, SECRET, request
from health_cases import delay_query, health_origin
from hysteria2_handshake_cases import start_connect
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream


def canonical_time(text):
    # 动态时间只比较形状。小数最多九位，秒以下为零时连同小数点一起省略。
    return bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{0,8}[1-9])?Z", text))


def timestamps(binary, running_service):
    results = {}
    with TemporaryDirectory() as directory, stream_origin() as origin:
        proxy, api = available_ports(2)
        config = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}", "secret": SECRET,
            "proxy-providers": {}, "rule-providers": {}, "log-level": "warning",
            "rules": [f"DOMAIN,n{i}.test,REJECT" for i in range(64)] + ["MATCH,DIRECT"],
        }
        names = []
        for i, nanos in enumerate((0, 100_000_000, 123_400_000, 9_000, 123_456_789, 900_000_010)):
            name = f"Data{i}"
            names.append(name)
            for kind in ("proxy", "rule"):
                path = Path(directory) / f"{kind}-{name}.yaml"
                provider = {"type": "file", "path": "./" + path.name, "interval": 0}
                if kind == "rule":
                    path.write_text(f"payload:\n  - node{i}.test\n")
                    provider["behavior"] = "domain"
                else:
                    path.write_text(f"proxies: [{{name: Node{i}, type: socks5, server: {LOOPBACK}, port: 90}}]\n")
                config[kind + "-providers"][name] = provider
                stamp = 1_600_000_000_000_000_000 + nanos
                os.utime(path, ns=(stamp, stamp))
                assert path.stat().st_mtime_ns == stamp

        with running_service(binary, json.dumps(config), proxy, directory=directory, environment={"TZ": "UTC"}):
            wait_for_controller(api)
            wait_for_stream(proxy, origin)
            for group in ("proxies", "rules"):
                path = "/providers/" + group
                providers = request(api, path)["body"]["providers"]
                for name in names:
                    item = providers[name]
                    record = {"list": item["updatedAt"]}
                    if group == "proxies":
                        record["single"] = request(api, path + "/" + name)["body"]["updatedAt"]
                        record["count"] = len(item["proxies"])
                    else:
                        record["count"] = item["ruleCount"]
                    results[f"controller-time-{group}-{name}"] = record
            with start_connect(proxy, f"{LOOPBACK}:{origin}") as stream:
                port = str(stream.getsockname()[1])

                def ours(state):
                    return [c for c in state["connections"] or [] if str(c["metadata"]["sourcePort"]) == port]

                active, = ours(wait_snapshot(api, ours))
                results["controller-time-connection"] = canonical_time(active["start"])
            rules = request(api, "/rules")["body"]["rules"]
            assert len(rules) == len(config["rules"])
            results["controller-time-rules"] = {
                "hit": rules[-1]["extra"]["hitCount"] > 0 and canonical_time(rules[-1]["extra"]["hitAt"]),
                "miss": all(row["extra"]["missCount"] > 0 and canonical_time(row["extra"]["missAt"])
                            for row in rules[:-1]),
                "untouched": rules[-1]["extra"]["missAt"],
            }
    return results


def exercise_controller_lists(binary, running_service):
    results = {}
    with health_origin() as origin, socket.socket() as closed:
        closed.bind((LOOPBACK, 0))
        proxy, controller = available_ports(2)
        port = closed.getsockname()[1]
        url = f"http://{LOOPBACK}:{origin.server_port}/ready"

        def node(name, kind="socks5", **options):
            return {"type": kind, "server": LOOPBACK, "port": port, "name": name} | options

        members = [
            node("Relay", udp=True, tfo=True, mptcp=True, **{"routing-mark": 91, "interface-name": "lo"}),
            node("Web", "http", **{"dialer-proxy": "Relay", "routing-mark": -7}),
            node("Plain", "ss", cipher="none", password="test", udp=True),
            node("Stream", "ss", cipher="aes-128-gcm", password="test", udp=True, **{"udp-over-tcp": True}),
            node("Vmess", "vmess", uuid="90000000-0000-4000-8000-000000000001",
                 alterId=0, cipher="auto", udp=True, xudp=True),
            node("Vless", "vless", uuid="90000000-0000-4000-8000-000000000002",
                 udp=True, **{"packet-encoding": "xudp"}),
            node("Mux", "trojan", password="test", udp=True, smux={"enabled": True}),
        ]
        groups = [
            {"name": "Choose", "type": "select", "proxies": ["Relay", "Web", "DIRECT", "Stream"],
             "hidden": True, "icon": "icon.svg", "disable-udp": True},
            {"name": "WithProvider", "type": "select", "proxies": ["Choose"], "use": ["Nodes"]},
        ]
        provider = {
            "type": "inline", "payload": [node("内联", udp=True), node("Other", "http")],
            "health-check": {"enable": False, "url": url, "expected-status": "201,204-206"},
        }
        config = {
            "mixed-port": proxy, "log-level": "silent", "profile": {"store-selected": False},
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxies": members, "proxy-providers": {"Nodes": provider},
            "proxy-groups": groups, "rules": ["MATCH,DIRECT"],
        }

        def normalized(row):
            result = dict(row)
            if "id" in result:
                result["id"] = bool(result["id"]) and isinstance(result["id"], str)
            if result.get("testUrl") == url:
                result["testUrl"] = "<loopback>"
            return result

        def fetch(path):
            reply = request(controller, path)
            assert reply["status"] == 200, (path, reply["status"])
            return reply["body"]

        with running_service(binary, json.dumps(config), proxy, environment={"TZ": "UTC"}):
            wait_for_controller(controller)
            proxies = fetch("/proxies")["proxies"]
            for name, proxy_view in proxies.items():
                direct = fetch("/proxies/" + quote(name, safe=""))
                results["controller-list-proxy-" + name] = {
                    "fields": normalized(proxy_view), "single": direct == proxy_view,
                }
            results["controller-list-groups"] = {
                row["name"]: row == proxies[row["name"]] == fetch("/group/" + row["name"])
                for row in fetch("/group")["proxies"]
            }
            for name, source in fetch("/providers/proxies")["providers"].items():
                path = "/providers/proxies/" + quote(name, safe="")
                raw = fetch(path)
                results["controller-list-provider-" + name] = {
                    "provider": {k: ("<loopback>" if v == url else v) for k, v in source.items()
                                 if k not in ("proxies", "updatedAt")},
                    "single": source == raw,
                    "order": [r["name"] for r in source["proxies"]],
                    "members": {r["name"]: fetch(path + "/" + quote(r["name"], safe="")) == r
                                for r in source["proxies"]},
                }
                if name == "Nodes":
                    results["controller-list-inline-node"] = normalized(source["proxies"][0])
            delay = request(controller, "/proxies/DIRECT/delay" + delay_query(url, "204", 2500))
            current = fetch("/proxies/DIRECT")
            regular = fetch("/proxies")["proxies"]["DIRECT"]
            provided = fetch("/providers/proxies")["providers"]["default"]["proxies"]
            entry = next(p for p in provided if p["name"] == "DIRECT")
            hist = current["history"]
            results["controller-time-health"] = bool(hist) and canonical_time(hist[-1]["time"])
            results["controller-list-health"] = {
                "status": delay["status"], "list": current == regular, "provider": entry == current,
                "history": len(hist), "alive": current["alive"], "extra": current["extra"][url]["alive"],
                "same-history": hist == current["extra"][url]["history"],
                "time": bool(hist and hist[-1]["time"]), "delay": bool(hist and hist[-1]["delay"] > 0),
            }

        # 只用本机健康检查和一个直连成员，组顺序和当前选中项不受节点时延影响。
        groups = [
            {"name": kind, "type": kind, "url": url, "interval": 600, "expected-status": "201,204-205",
             "proxies": ["DIRECT"], "icon": "内网.svg"}
            for kind in ("fallback", "url-test", "load-balance")
        ]
        config = {
            "mixed-port": proxy, "log-level": "silent", "profile": {"store-selected": False},
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-groups": groups, "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(config), proxy):
            wait_for_controller(controller)
            by_name = fetch("/proxies")["proxies"]
            listed = {g["name"]: g for g in fetch("/group")["proxies"]}
            for group in groups:
                name = group["name"]
                row = by_name[name]
                results["controller-list-group-" + name] = {
                    "fields": normalized(row),
                    "same": listed[name] == row == fetch("/group/" + name) == fetch("/proxies/" + name),
                }
    results.update(timestamps(binary, running_service))
    return results
