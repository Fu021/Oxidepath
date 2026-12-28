"""订阅覆写表达式能看到的链接字段，保留缺省值与显式空值的差异。"""

import base64
import json
from urllib.parse import urlencode

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller
from vmess_cases import UUID

HOST = f"{LOOPBACK}:443"


def cases():
    yield "anytls", "username password sni fingerprint skip-cert-verify", {
        label: f"anytls://{user}{HOST}/{options}"
        for label, user, options in (
            ("token", "sample@", ""), ("pair", "name:pass@", "?insecure=1&sni=s.test&hpkp=pin"),
            ("empty-user", ":pass@", ""), ("empty-password", "name:@", ""), ("none", "", ""),
            ("escaped", "first%3Alast:pass%40word@", "?insecure=true"),
        )
    }
    for version, credentials in (("tuic4", "token"), ("tuic5", f"{UUID}:pass")):
        yield version, "disable-sni sni congestion-controller udp-relay-mode", {
            label: f"tuic://{credentials}@{HOST}/?{query}"
            for label, query in (
                ("default", ""), ("empty", "disable_sni="), ("zero", "disable_sni=0"),
                ("one", "disable_sni=1"), ("bool", "disable_sni=true"),
                ("named", "congestion_control=bbr&udp_relay_mode=quic&sni=s.test"),
                ("repeated", "disable_sni=0&disable_sni=1"),
            )
        }
    yield "hysteria", "auth_str auth-str up down protocol obfs sni", {
        label: f"hysteria://{HOST}/?{query}"
        for label, query in (
            ("default", ""), ("auth", "auth=pass&peer=s.test&up=3&down=6&protocol=udp&obfs=test"),
            ("escaped", "auth=user%3Apass&upmbps=5&downmbps=10"), ("both", "upmbps=8&up=3&downmbps=12"),
        )
    }
    for scheme, path in (("hy2", ""), ("hy2+realm", "room")):
        yield scheme.replace("+", "-"), "password obfs obfs-password sni fingerprint up down realm-opts.stun-servers", {
            label: f"{scheme}://token@{HOST}/{path}?{query}"
            for label, query in (
                ("default", ""), ("empty", "obfs=&sni=&up=&down=&pinSHA256="),
                ("auth", "auth=pass&stun=one.test&stun=two.test"),
                ("obfs", "obfs=salamander&obfs-password=fixture&sni=relay.test&pinSHA256=pin"),
                ("speeds", "up=40&down=90"), ("legacy", "upmbps=5&downmbps=10"),
            )
        }
    yield "ss", "plugin plugin-opts.mode plugin-opts.host plugin-opts.path plugin-opts.tls udp-over-tcp", {
        label: f"ss://aes-128-gcm:fixture@{HOST}/?" + urlencode({"plugin": value, "uot": "1"})
        for label, value in (
            ("none", ""), ("bare", "obfs-local"), ("obfs", "obfs-local;obfs=http;obfs-host=s.test"),
            ("simple", "simple-obfs;obfs=tls;obfs-host=cdn.test"), ("repeated", "obfs;obfs=tls;obfs=http"),
            ("ws", "v2ray-plugin;mode=websocket;host=cdn.test;path=/proxy;tls"),
            ("fallback", "v2ray-plugin;obfs=websocket;obfs-host=s.test;path=/relay"),
            ("nested", "v2ray-plugin;mode=websocket;host=h.test;path=%2Fa%3Fb%3Dc;tls=false"),
            ("other", "example;mode=websocket;host=cdn.test"), ("kcp", "kcptun;mode=normal;key=sample"),
            ("gost", "gost-plugin;mode=websocket;host=s.test;tls"),
            ("shadow", "shadow-tls;version=3;host=s.test;password=fixture"),
        )
    }
    fields = ("network ws-opts.path ws-opts.headers.Host ws-opts.max-early-data ws-opts.early-data-header-name "
              "ws-opts.v2ray-http-upgrade ws-opts.v2ray-http-upgrade-fast-open")
    for scheme in ("trojan", "vmess", "vless"):
        prefix = f"{scheme}://{UUID}@{HOST}/?"
        for network in ("ws", "httpupgrade"):
            yield f"{scheme}-{network}", fields, {
                label: f"{prefix}type={network}{suffix}"
                for label, suffix in (
                    ("default", ""), ("empty", "&ed=&eh="), ("host", "&host=s.test&path=%2Frelay"),
                    ("zero", "&ed=0"), ("early", "&ed=128"), ("header", "&eh=Origin"),
                    ("both", "&ed=128&eh=Origin&host=h.test"), ("bad", "&ed=bad"),
                )
            }
        if scheme == "trojan":
            continue
        extra = urlencode({"extra": json.dumps({"xPaddingBytes": "8-10", "sessionIDLength": 8})})
        yield scheme + "-http", (
            "network h2-opts.path h2-opts.host http-opts.path http-opts.headers.Host http-opts.method "
            "xhttp-opts.path xhttp-opts.host xhttp-opts.mode xhttp-opts.x-padding-bytes xhttp-opts.session-length"
        ), {
            label: prefix + options
            for label, options in (
                ("plain", "type=tcp&headerType=http"), ("request", "headerType=http&method=GET&path=/a"),
                ("http-host", "type=tcp&headerType=http&host=h.test"), ("h2", "type=h2"),
                ("http", "type=http&path=/route"), ("h2-host", "type=h2&host=h.test"),
                ("xhttp", "type=xhttp"), ("xhttp-host", "type=xhttp&path=/relay&host=cdn.test&mode=auto"),
                ("xhttp-extra", "type=xhttp&" + extra),
            )
        }
    for transport in ("ws", "httpupgrade"):
        base = {"v": "2", "id": UUID, "add": LOOPBACK, "port": 443, "net": transport}
        yield "vmess-json-" + transport, fields, {
            label: "vmess://" + base64.b64encode(json.dumps(base | {"ps": label, "path": path}).encode()).decode()
            for label, path in (
                ("default", ""), ("plain", "/sample"), ("early", "/sample?ed=8"),
                ("header", "/sample?eh=Header"), ("both", "/sample?ed=0&eh=Origin"),
                ("bad", "/sample?ed=no"),
            )
        }

    fields = ("network ws-opts.path ws-opts.headers.Host h2-opts.path h2-opts.host "
              "http-opts.path http-opts.headers.Host grpc-opts.grpc-service-name")
    for network in ("ws", "httpupgrade", "h2", "http", "tcp", "grpc"):
        base = {"v": "2", "id": UUID, "add": LOOPBACK, "port": "443", "net": network}
        if network == "tcp":
            base["type"] = "http"
        links = {}
        for label, options in (
            ("missing", {}), ("empty", {"host": "", "path": ""}),
            ("host", {"host": "cdn.test", "path": "/relay"}),
        ):
            node = base | {"ps": label} | options
            links[label] = "vmess://" + base64.b64encode(json.dumps(node).encode()).decode()
        yield "vmess-json-host-" + network, fields, links


def exercise_provider_link_fields(binary, running_service):
    providers, files, groups = {}, {}, {}
    for group, fields, links in cases():
        assert group not in groups
        path = f"{group}.txt"
        groups[group] = fields.split(), links
        files[path] = "".join(
            (link if group.startswith("vmess-json-") else f"{link}#{label}") + "\n" for label, link in links.items()
        )
        # 先将字段写入名称，随后切换为本地占位节点，避免其他协议的配置校验掩盖转换结果。
        values = ", ".join(f"(.{field} | tostring)" for field in fields.split())
        providers[group] = {
            "type": "file", "path": path, "override": {"override-expr": [
                f'.name = ([.name, {values}] | join("|"))',
                '.type = "socks5"', '.server = "127.0.0.1"', ".port = 9",
            ]},
        }

    mixed, controller = available_ports(2)
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent", "proxy-providers": providers, "rules": ["MATCH,DIRECT"],
    }
    with running_service(binary, json.dumps(config), mixed, files=files):
        wait_for_controller(controller)
        result = request(controller, "/providers/proxies")
        assert result["status"] == 200
        observed = result["body"]["providers"]
        results = {}
        for group, (fields, links) in groups.items():
            entries = {}
            for node in observed[group]["proxies"] or []:
                label, *values = node["name"].split("|")
                assert label in links and label not in entries
                entries[label] = dict(zip(fields, values, strict=True))
            assert entries, group
            for label in links:
                results[f"provider-link-fields-{group}-{label}"] = entries.get(label)
    return results
