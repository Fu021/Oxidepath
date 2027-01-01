"""用回读区分请求已生效、被忽略以及整次拒绝。"""
import json
import socket
from http.client import RemoteDisconnected

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, is_closed, wait_for_controller


def exercise_controller_body(binary, running_service):
    proxy, api = available_ports(2)
    config = {
        "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{api}",
        "mode": "rule", "log-level": "warning", "secret": SECRET, "ipv6": True,
        "proxy-groups": [{"name": "Daily", "type": "select", "proxies": ["DIRECT", "REJECT"]}],
        "rules": ["DOMAIN,x.test,DIRECT", "MATCH,Daily"], "profile": {"store-selected": False},
    }
    observed = {}

    def read(path="/configs"):
        return request(api, path)["body"]

    def save(label, response, result):
        observed["controller-body-" + label] = response | {"current": result}

    def send(value, method="PATCH", path="/configs"):
        return request(api, path, method, value=value)

    def reset(value, path="/configs", method="PATCH"):
        assert send(value, method, path)["status"] == 204

    with running_service(binary, json.dumps(config), proxy) as home:
        wait_for_controller(api)
        start = read()
        options = {
            "mode": "direct", "log-level": "silent", "ipv6": False, "tcp-concurrent": True, "sniffing": True,
            "interface-name": "lo", "find-process-mode": "always", "lan-disallowed-ips": ["192.0.2.0/24"],
        }
        for key, value in options.items():
            previous = ["198.51.100.0/24"] if key == "lan-disallowed-ips" else start[key]
            assert previous != value
            for label, spelling in [("lower", key), ("upper", key.upper()), ("mixed", key.title())]:
                reset({key: previous})
                assert read()[key] == previous
                save("patch-" + key + "-" + label, send({spelling: value}), read()[key])
            reset({key: previous})
        fields = ("mode", "log-level", "ipv6")
        for label, value in {
            "value-case": {"mode": "DIRECT"}, "no-hyphen": {"logLevel": "silent"},
            "mixed": {"Mode": "direct", "LOG-level": "info", "IpV6": False},
            "lower-first": {"mode": "direct", "MODE": "global"},
            "upper-first": {"MODE": "direct", "mode": "global"},
            "same": b'{"mode":"direct","mode":"global"}',
            "invalid-first": {"mode": "invalid", "Mode": "direct"},
            "invalid-last": {"mode": "direct", "Mode": 0},
            "null": {"mode": None}, "null-last": {"mode": "direct", "Mode": None},
            "null-first": {"mode": None, "MODE": "direct"},
            "log-value-case": {"log-level": "INFO"},
            "unknown": {"arbitraryKey": {"Mode": "global"}},
            "wrong-type": {"TCP-CONCURRENT": "yes", "mode": "direct"},
            "bad-list": {"mode": "global", "LAN-DISALLOWED-IPS": True},
            "bad-nested": {"mode": "global", "tuic-server": {"LISTEN": True}},
            "bad-nested-upper": {"mode": "global", "TUIC-SERVER": {"ENABLE": "no"}},
            "tuic-enable-null": {"mode": "global", "tuic-server": {"enable": None}},
            "tuic-enable-last": {"mode": "global", "tuic-server": {"enable": False, "Enable": None}},
            "old-tunnels": {"mode": "global", "tcptun-config": "", "udptun-config": None},
            "old-tcp-type": {"mode": "global", "tcptun-config": {}},
            "old-udp-type": {"mode": "global", "UDPTUN-CONFIG": False},
            "bad-tun": {"mode": "global", "TUN": {"MTU": "big"}},
            "bad-tun-first": {"mode": "global", "TUN": {"MTU": "big", "mtu": 1440}},
            "bad-key-first": {"TCP-CONCURRENT": "yes", "tcp-concurrent": True, "mode": "direct"},
            "sequence": ["direct"],
        }.items():
            reset({k: start[k] for k in fields})
            reply = send(value)
            now = read()
            save("patch-" + label, reply, {k: now[k] for k in fields})

        # 保持设备关闭。即使不创建 TUN，控制器也会回显变更的字段。
        for label, value in {
            "lower": {"tun": {"mtu": 1460, "stack": "gvisor"}},
            "upper": {"TUN": {"MTU": 1460, "STACK": "gvisor"}},
            "mixed": {"Tun": {"Mtu": 1460, "staCK": "gvisor"}},
            "last": {"tun": {"mtu": 1500}, "TUN": {"MTU": 1420}},
            "merge": {"tun": {"mtu": 1500}, "TUN": {"STACK": "mixed"}},
            "same": b'{"tun":{"mtu":1500},"tun":{"stack":"gvisor"}}',
            "duplicate": b'{"tun":{"mtu":1500,"mtu":1480}}',
            "nested": {"tun": {"stack": "mixed", "STACK": "gvisor", "MTU": 1380, "mtu": 1450}},
            "misspelled": {"TUN": {"STACK": "gvisor", "m-tu": 1490}},
            "mtu-invalid": {"TUN": {"MTU": "1234", "STACK": "gvisor"}},
            "merge-error": {"TUN": {"MTU": "bad"}, "tun": {"mtu": 1440}},
            "enable-null": {"tun": {"enable": None, "mtu": 1450}},
            "reset": {"tun": {"mtu": 1480}, "TUN": None},
            "after-reset": {"tun": None, "TUN": {"MTU": 1452}},
            "mtu-null": {"tun": {"mtu": 1480, "MTU": None}},
        }.items():
            reset({"tun": {"enable": False, "stack": "system", "mtu": 1400}})
            reply = send(value)
            now = read()["tun"]
            save("tun-" + label, reply, {key: now.get(key) for key in ("enable", "stack", "mtu")})

        for label, values in {
            "null": {"dns-hijack": ["any:53", None]},
            "shorter": {"dns-hijack": ["udp://any:53", "tcp://any:53"], "DNS-HIJACK": [None]},
            "longer": {"DNS-HIJACK": ["any:53"], "dns-hijack": [None, None]},
            "invalid-first": {"dns-hijack": [10], "DNS-HIJACK": ["any:53"]},
        }.items():
            reset({"tun": {"enable": False, "dns-hijack": ["tcp://any:53"]}})
            reply = send({"tun": values})
            save("tun-hijack-" + label, reply, read()["tun"]["dns-hijack"])

        # 用同一请求的后续字段覆盖列表，区分沿用原有槽位、缩短、显式清空和替换。
        for key, pair in {
            "dns-hijack": ["udp://any:53", "tcp://any:53"],
            "route-address-set": ["office", "daily"],
            "route-exclude-address-set": ["lan", "vpn"],
            "include-interface": ["lo", "test0"],
            "exclude-interface": ["lo", "test0"],
            "include-uid-range": ["1001:1005", "1008:1012"],
            "exclude-uid-range": ["1001:1005", "1008:1012"],
            "include-package": ["a.Pkg", "b.Pkg"],
            "exclude-package": ["a.Pkg", "b.Pkg"],
            "include-mac-address": ["02:00:00:00:00:11", "02:00:00:00:00:12"],
            "exclude-mac-address": ["02:00:00:00:00:11", "02:00:00:00:00:12"],
            "include-uid": [1001, 1002], "exclude-uid": [1001, 1002], "include-android-user": [1, 2],
        }.items():
            def check_list(label, patch):
                reset({"tun": {"enable": False, key: pair}})
                reply = send(patch)
                tun = read()["tun"]
                assert not tun["enable"]
                save("tun-list-" + key + "-" + label, reply, tun.get(key))

            check_list("new", {"tun": {key: [pair[1], None]}})
            check_list("short", {"tun": {key: pair, key.title(): [pair[1]]}, "TUN": {key.upper(): [None, None]}})
            if key in ("dns-hijack", "include-uid", "include-android-user"):
                for label, middle in [("null", None), ("empty", [])]:
                    check_list(label, {"tun": {key: pair, key.title(): middle, key.upper(): [None, None]}})
                check_list("bad", {"tun": {key: [False], key.upper(): pair}})
            reset({"tun": {"enable": False, key: []}})

        path = "/proxies/Daily"
        for label, value in {
            "upper": {"NAME": "REJECT"}, "mixed": {"Name": "REJECT"},
            "two": {"name": "DIRECT", "NaMe": "REJECT"}, "first": {"NamE": "REJECT", "name": "DIRECT"},
            "same": b'{"name":"DIRECT","name":"REJECT"}',
            "null": {"name": None}, "null-last": {"name": "REJECT", "Name": None},
            "wrong-type": {"Name": True}, "invalid-first": {"name": False, "NAME": "REJECT"},
            "list": ["REJECT"], "wrong": {"Name": "reject"}, "absent": {},
        }.items():
            reset({"name": "DIRECT"}, path, "PUT")
            save("group-" + label, send(value, "PUT", path), read(path)["now"])

        path = "/rules/disable"
        for label, value in {
            "null": {"0": None}, "null-last": b'{"0":true,"0":null}', "null-root": b'null',
            "leading-zero": {"01": True}, "signed": {"+1": True}, "negative": {"-1": True},
            "duplicate": {"1": True, "01": False}, "wrong-type": {"0": False, "1": "true"},
            "mixed": {"0": False, "INDEX": True}, "too-large": {"9223372036854775808": False},
        }.items():
            reset({"0": True, "1": False}, path)
            reply = send(value, "PATCH", path)
            save("rules-" + label, reply, [r["extra"]["disabled"] for r in read("/rules")["rules"]])
        reset({"0": False, "1": False}, path)

        other = json.dumps(config | {"mode": "direct"})
        second = home / "second.yaml"
        second.write_text(other, encoding="utf-8")
        for label, value in {
            "payload-upper": {"PAYLOAD": other}, "payload-mixed": {"Payload": other},
            "path-upper": {"PATH": str(second)}, "path-mixed": {"Path": str(second)},
            "both": {"Path": str(second), "payload": json.dumps(config | {"mode": "global"})},
            "last": {"Payload": other, "PAYLOAD": json.dumps(config | {"mode": "global"})},
            "null": {"payload": None, "Path": str(second)},
            "null-last": {"payload": other, "Payload": None},
            "wrong-type": {"Path": 34}, "invalid-first": {"Path": True, "path": str(second)},
            "list": ["config"],
        }.items():
            reset({"mode": "rule"})
            save("reload-" + label, send(value, "PUT"), read()["mode"])

        def update(method, label, value):
            reset({"mode": "global"})
            try:
                reply = send(value, method)
            except (RemoteDisconnected, ConnectionResetError):
                if (method, label) != ("PATCH", "document-null"):
                    raise
                reply = {"status": "closed"}
            save(method.lower() + "-" + label, reply, read()["mode"])

        for method in ("PATCH", "PUT"):
            update(method, "document-null", b"null")
            update(method, "document-array", [])
        # 用注释把合法配置扩展到 2 MiB 以上，避免依赖大量规则与远程资源。
        line = "# imported from profile " + "x" * 999 + "\n"
        assert len(line) == 1024
        for size, prefix in [("small", line), ("large", line * 2048)]:
            update("PUT", size + "-profile", {"payload": prefix + other})
            update("PUT", size + "-extra", {"source": prefix, "PAYLOAD": other})
            update("PUT", size + "-wrong", {"source": prefix, "payload": []})
            update("PATCH", size + "-extra", {"source": prefix, "mode": "direct"})
            update("PATCH", size + "-wrong", {"source": prefix, "mode": []})

        replacement = available_ports(1)[0]
        payload = {"payload": json.dumps(config | {"mixed-port": replacement})}
        for label, query in {
            "on": "force=true", "off": "force=false", "case": "force=True",
            "encoded": "for%63e=t%72ue", "ignored": "Force=true",
            "first-on": "force=true&force=false", "first-off": "force=false&force=true",
            "empty": "force&force=true", "another": "other=true&force=true",
            "bad-escape": "force=%zz&force=true", "truncated": "force=%2&force=true",
            "semicolon": "force=false;x&force=true", "escaped-semi": "force=false%3Bx&force=true",
            "bad-other": "other=%zz&force=true", "encoded-first": "f%6Frce=false&force=true",
        }.items():
            reply = send(payload, "PUT", "/configs?" + query)
            port = read()["mixed-port"]
            assert port in (proxy, replacement)
            with socket.create_connection((LOOPBACK, port), timeout=2) as stream:
                stream.sendall(b"\x05\x01\x00")
                with stream.makefile("rb") as reader:
                    handshake = reader.read(2)
            save("reload-force-" + label, reply, {
                "setting": "old" if port == proxy else "new",
                "active": handshake == b"\x05\x00",
                "other-closed": is_closed(proxy if port == replacement else replacement),
            })
            reset({}, "/configs?force=true", "PUT")
            assert read()["mixed-port"] == proxy
    for label, sniffer in [
        ("off", {"enable": False, "sniff": {"HTTP": {}}}),
        ("on", {"enable": True, "sniff": {"HTTP": {}}}),
        ("empty", {"enable": True}),
    ]:
        with running_service(binary, json.dumps(config | {"sniffer": sniffer}), proxy):
            wait_for_controller(api)
            for flag in (False, True):
                save(f"sniffing-{label}-{flag}", send({"Sniffing": flag}), read()["sniffing"])
    return observed
