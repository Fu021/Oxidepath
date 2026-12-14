"""Legacy top-level inbounds (ss-config, vmess-config, tuic-server) and other accepted top-level fields."""

import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from tuic_cases import PASSWORD as TUIC_PASSWORD, rejects
from tuic_v4_cases import TOKEN
from udp_cases import START_TIMEOUT, round_trip, udp_socket
from vmess_cases import UUID


SS_PASSWORD = "legacy-ss-password"
TUIC_UUID = "b9552a42-e1e7-4b7a-b749-37920f430ee8"
SNI = "legacy-inbound.test"
TARGETS = ("ss.invalid", "vmess.invalid", "legacy.invalid", "tuic.invalid", "token.invalid",
           "ss-type.invalid", "vmess-type.invalid", "tuic-type.invalid", "moved.invalid")


def closed(port):
    try:
        with socket.create_connection((LOOPBACK, port), 0.5):
            return False
    except OSError:
        return True


def held_metadata(proxy, controller, host, origin):
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as conn, conn.makefile("rb") as wire:
        endpoint = f"{host}:{origin}"
        conn.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\nhold".encode())
        assert wire.readline().split()[1:2] == [b"200"]
        while wire.readline() not in (b"\r\n", b""):
            pass
        assert wire.read(4) == b"hold"
        connections = request(controller, "/connections")["body"]["connections"] or []
        return [
            {key: entry["metadata"][key] for key in ("type", "inboundName", "inboundUser")}
            for entry in connections if entry["metadata"]["host"] == host
        ]


def legacy_fields(controller, ports):
    body = request(controller, "/configs")["body"]
    tuic = body.get("tuic-server")
    if isinstance(tuic, dict):
        tuic = {
            key: (bool(value) if key in ("certificate", "private-key") else value)
            for key, value in tuic.items()
        }
    fields = json.dumps({"ss-config": body.get("ss-config"), "vmess-config": body.get("vmess-config"),
                         "tuic-server": tuic})
    for name, port in ports.items():
        fields = fields.replace(f"{LOOPBACK}:{port}", f"{LOOPBACK}:<{name}>")
    return json.loads(fields)


def fresh_tuic(reference, running_service, node, origin, ready, authority):
    port, = available_ports(1)
    client = {
        "mixed-port": port,
        "proxies": [node | {"name": "TUIC", "uuid": TUIC_UUID, "password": TUIC_PASSWORD}],
        "rules": [f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT", "MATCH,TUIC"],
    }
    with running_service(reference, json.dumps(client), port,
                         environment={"SSL_CERT_FILE": str(authority[0])}):
        wait_for_stream(port, ready)
        return not rejects(port, "tuic.invalid", origin)


def exercise_legacy_inbound(binary, reference, running_service, check_config, socks_address):
    results = {}
    for label, config in (
        ("ss-valid", {"ss-config": f"ss://aes-128-gcm:{SS_PASSWORD}@{LOOPBACK}:18388"}),
        ("ss-garbage", {"ss-config": "not a url"}),
        ("ss-unknown-cipher", {"ss-config": f"ss://rot13:{SS_PASSWORD}@{LOOPBACK}:18388"}),
        ("vmess-valid", {"vmess-config": f"vmess://legacy:{UUID}@{LOOPBACK}:18389"}),
        ("vmess-garbage", {"vmess-config": "::"}),
        ("tuic-no-certificate", {"tuic-server": {"enable": True, "listen": f"{LOOPBACK}:18390", "token": [TOKEN]}}),
        ("tuic-disabled", {"tuic-server": {"enable": False, "listen": "bad"}}),
        ("tuic-unknown-field", {"tuic-server": {"enable": False, "unknown": 1}}),
        ("ntp", {"ntp": {"enable": False, "server": "time.invalid", "port": 123, "interval": 30,
                         "dialer-proxy": "", "write-to-system": False}}),
        ("iptables", {"iptables": {"enable": False, "inbound-interface": "lo", "bypass": [],
                                   "dns-redirect": True}}),
        ("clash-for-android", {"clash-for-android": {"append-system-dns": True, "ui-subtitle-pattern": "x"}}),
        ("controller-pipe", {"external-controller-pipe": "\\\\.\\pipe\\oxidepath"}),
    ):
        results[f"legacy-inbound-config-{label}"] = check_config(
            binary, json.dumps(config | {"rules": ["MATCH,DIRECT"]}),
        )

    with (
        TemporaryDirectory() as temporary,
        stream_origin() as origin,
        stream_origin() as ready,
        udp_socket(timeout=START_TIMEOUT) as receiver_ss,
        udp_socket(timeout=START_TIMEOUT) as receiver_vmess,
        udp_socket(timeout=START_TIMEOUT) as receiver_tuic,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "legacy-inbound",
            f"subjectAltName=DNS:{SNI}\nextendedKeyUsage=serverAuth\n",
        )
        p_ss, p_vmess, p_tuic, p_moved, server_ready, controller, proxy = available_ports(7, udp=True)
        ss_url = f"ss://aes-128-gcm:{SS_PASSWORD}@{LOOPBACK}:{p_ss}"
        vmess_url = f"vmess://legacy:{UUID}@{LOOPBACK}:{p_vmess}"
        tuic_server = {
            "enable": True, "listen": f"{LOOPBACK}:{p_tuic}", "token": [TOKEN],
            "users": {TUIC_UUID: TUIC_PASSWORD},
            "certificate": certificate.read_text(), "private-key": key.read_text(),
        }
        server = {
            "mixed-port": server_ready,
            "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "ss-config": ss_url, "vmess-config": vmess_url, "tuic-server": tuic_server,
            "hosts": dict.fromkeys(TARGETS, LOOPBACK),
            "rules": [
                "AND,((IN-TYPE,SHADOWSOCKS),(DOMAIN,ss-type.invalid)),REJECT",
                "AND,((IN-TYPE,VMESS),(DOMAIN,vmess-type.invalid)),REJECT",
                "AND,((IN-TYPE,TUIC),(DOMAIN,tuic-type.invalid)),REJECT",
                "MATCH,DIRECT",
            ],
        }
        ss_node = {"type": "ss", "server": LOOPBACK, "port": p_ss, "cipher": "aes-128-gcm",
                   "password": SS_PASSWORD, "udp": True}
        vmess_node = {"type": "vmess", "server": LOOPBACK, "port": p_vmess, "uuid": UUID,
                      "alterId": 0, "cipher": "auto", "udp": True}
        tuic_node = {"type": "tuic", "server": LOOPBACK, "port": p_tuic, "sni": SNI, "udp": True}
        client = {
            "mixed-port": proxy,
            "proxies": [
                ss_node | {"name": "SS"},
                ss_node | {"name": "Moved", "port": p_moved, "cipher": "chacha20-ietf-poly1305"},
                vmess_node | {"name": "VMess"},
                vmess_node | {"name": "Legacy", "alterId": 1, "cipher": "aes-128-gcm"},
                tuic_node | {"name": "TUIC", "uuid": TUIC_UUID, "password": TUIC_PASSWORD},
                tuic_node | {"name": "Token", "token": TOKEN},
            ],
            "rules": [
                f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                f"DST-PORT,{receiver_ss.getsockname()[1]},SS",
                f"DST-PORT,{receiver_vmess.getsockname()[1]},VMess",
                f"DST-PORT,{receiver_tuic.getsockname()[1]},TUIC",
                "DOMAIN-SUFFIX,ss.invalid,SS", "DOMAIN,ss-type.invalid,SS",
                "DOMAIN,moved.invalid,Moved",
                "DOMAIN,vmess.invalid,VMess", "DOMAIN,vmess-type.invalid,VMess",
                "DOMAIN,legacy.invalid,Legacy",
                "DOMAIN,tuic.invalid,TUIC", "DOMAIN,tuic-type.invalid,TUIC",
                "DOMAIN,token.invalid,Token",
                "MATCH,REJECT",
            ],
        }
        with (
            running_service(binary, json.dumps(server), server_ready),
            running_service(reference, json.dumps(client), proxy,
                            environment={"SSL_CERT_FILE": str(authority[0])}),
            udp_socket(timeout=START_TIMEOUT) as sender_ss,
            udp_socket(timeout=START_TIMEOUT) as sender_vmess,
            udp_socket(timeout=START_TIMEOUT) as sender_tuic,
        ):
            wait_for_controller(controller)
            wait_for_stream(proxy, ready)
            names = {"ss": p_ss, "vmess": p_vmess, "tuic": p_tuic, "moved": p_moved}
            results["legacy-inbound-configs"] = legacy_fields(controller, names)
            for label, host in (
                ("ss", "ss.invalid"), ("vmess", "vmess.invalid"), ("vmess-alterid", "legacy.invalid"),
                ("tuic-v5", "tuic.invalid"), ("tuic-v4", "token.invalid"),
            ):
                results[f"legacy-inbound-{label}-tcp"] = stream_probe(proxy, host, origin, f"{label}".encode())
            for label, host in (("ss", "ss-type.invalid"), ("vmess", "vmess-type.invalid"),
                                ("tuic", "tuic-type.invalid")):
                results[f"legacy-inbound-{label}-type-rule"] = rejects(proxy, host, origin)
            for label, sender, receiver in (
                ("ss", sender_ss, receiver_ss), ("vmess", sender_vmess, receiver_vmess),
                ("tuic", sender_tuic, receiver_tuic),
            ):
                address = socks_address(*receiver.getsockname())
                try:
                    peer = round_trip(sender, proxy, receiver, address, address, f"{label}-udp".encode())
                    results[f"legacy-inbound-{label}-udp"] = (
                        round_trip(sender, proxy, receiver, address, address, b"again") == peer
                    )
                except (OSError, AssertionError):
                    results[f"legacy-inbound-{label}-udp"] = False
            results["legacy-inbound-metadata"] = {
                label: held_metadata(proxy, controller, host, origin)
                for label, host in (("ss", "ss.invalid"), ("vmess", "vmess.invalid"), ("tuic", "tuic.invalid"))
            }

            def tuic_open():
                return fresh_tuic(reference, running_service, tuic_node, origin, ready, authority)

            moved_url = f"ss://chacha20-ietf-poly1305:{SS_PASSWORD}@{LOOPBACK}:{p_moved}"
            patched = request(controller, "/configs", method="PATCH", value={
                # mihomo closes legacy SS and VMess listeners on PATCH bodies that omit them.
                "ss-config": moved_url, "vmess-config": vmess_url,
            })
            results["legacy-inbound-patch-ss"] = {
                "status": patched["status"],
                "old-closed": closed(p_ss),
                "vmess-tcp": stream_probe(proxy, "vmess.invalid", origin, b"kept"),
                "moved-tcp": stream_probe(proxy, "moved.invalid", origin, b"moved"),
                "fields": legacy_fields(controller, names)["ss-config"],
            }
            patched = request(controller, "/configs", method="PATCH", value={
                "ss-config": "", "vmess-config": "", "tuic-server": {"enable": False},
            })
            results["legacy-inbound-patch-disable"] = {
                "status": patched["status"],
                "ss-closed": closed(p_moved),
                "vmess-closed": closed(p_vmess),
                "tuic-closed": not tuic_open(),
                "fields": legacy_fields(controller, names),
            }
            reloaded = request(controller, "/configs", method="PUT", value={"payload": json.dumps(server)})
            results["legacy-inbound-reload"] = {
                "status": reloaded["status"],
                "ss-closed": closed(p_ss),
                "vmess-closed": closed(p_vmess),
                "tuic-closed": not tuic_open(),
                "fields": legacy_fields(controller, names),
            }
            reloaded = request(controller, "/configs?force=true", method="PUT",
                               value={"payload": json.dumps(server)})
            results["legacy-inbound-reload-force"] = {
                "status": reloaded["status"],
                "ss-tcp": stream_probe(proxy, "ss.invalid", origin, b"reloaded"),
                "vmess-tcp": stream_probe(proxy, "vmess.invalid", origin, b"reloaded"),
                "tuic-tcp": tuic_open(),
            }
            without = {key: value for key, value in server.items()
                       if key not in ("ss-config", "vmess-config", "tuic-server")}
            reloaded = request(controller, "/configs?force=true", method="PUT",
                               value={"payload": json.dumps(without)})
            results["legacy-inbound-reload-removed"] = {
                "status": reloaded["status"],
                "ss-closed": closed(p_ss),
                "vmess-closed": closed(p_vmess),
                "tuic-closed": not tuic_open(),
                "fields": legacy_fields(controller, names),
            }
    return results
