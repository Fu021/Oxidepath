import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import platform
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time

from assets import cached_archive, verify_archive
from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from hysteria2_cases import rejects
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket, wait_for_udp


PASSWORD = "hysteria-v1-fixture-password"
OBFS = "hysteria-v1-fixture-obfs"


def install_hysteria_v1(archive, directory):
    root = Path(__file__).resolve().parent
    lock = json.loads((root / "hysteria_v1_reference.json").read_text(encoding="utf-8"))
    machine = f"{platform.system().lower()}-{platform.machine().lower()}"
    asset = lock["assets"].get(machine)
    if asset is None:
        raise ValueError(f"No locked Hysteria v1 asset for {machine}")
    if archive is None:
        base = f"https://github.com/{lock['repository']}/releases/download/{lock['version']}"
        archive = cached_archive(root.parent / ".cache" / "hysteria-v1", asset["name"], f"{base}/{asset['name']}", asset["sha256"])
    else:
        verify_archive(archive, asset["sha256"])
    binary = directory / "hysteria-v1"
    shutil.copyfile(archive, binary)
    binary.chmod(0o700)
    version = subprocess.check_output([binary, "--version"], timeout=TIMEOUT, text=True).split()
    if version[:3] != ["hysteria", "version", lock["version"]] or version[-1] != lock["commit"]:
        raise ValueError(f"Unexpected Hysteria v1 fixture version: {' '.join(version)}")
    return binary


@contextmanager
def serve_hysteria_v1(binary, directory, port, certificate, key, **options):
    with TemporaryDirectory(dir=directory) as service:
        directory = Path(service)
        config = directory / "config.json"
        logs = directory / "server.log"
        config.write_text(json.dumps({
            "listen": f"{LOOPBACK}:{port}",
            "cert": str(certificate),
            "key": str(key),
            "auth": {"mode": "password", "config": [PASSWORD]},
        } | options), encoding="utf-8")
        with logs.open("w", encoding="utf-8") as output:
            service = subprocess.Popen(
                [binary, "server", "--config", config, "--no-check", "--log-level", "debug"],
                cwd=directory, stdout=output, stderr=output, stdin=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + TIMEOUT
                while "Server up and running" not in logs.read_text(encoding="utf-8"):
                    if time.monotonic() > deadline or service.poll() is not None:
                        raise AssertionError("Hysteria v1.3.5 listener did not start")
                    time.sleep(0.02)
                yield
            except Exception as error:
                error.add_note(logs.read_text(encoding="utf-8"))
                raise
            finally:
                if service.poll() is None:
                    service.terminate()
                    try:
                        service.wait(timeout=TIMEOUT)
                    except subprocess.TimeoutExpired:
                        service.kill()
                        service.wait()


def exercise_hysteria_v1(candidate, server_binary, running_service, check_config, socks_address):
    node = {
        "name": "Relay", "type": "hysteria", "server": LOOPBACK, "port": 443,
        "sni": "hysteria-v1.test", "up": "30 Mbps", "down": 30, "auth-str": PASSWORD,
    }
    results = {}
    for label, options in (
        ("default", {}), ("zero-up", {"up": 0}), ("missing-down", {"down": None}),
        ("unsupported-protocol", {"protocol": "other"}), ("wechat", {"protocol": "wechat-video"}),
        ("obfs-protocol-overrides", {"protocol": "other", "obfs-protocol": "udp"}),
        ("base64-invalid", {"auth": "invalid!"}),
        ("speed-aliases", {"up": 0, "down": 0, "up-speed": 30, "down-speed": 30}),
        ("disabled-udp-option", {"udp": False}),
        ("ports", {"port": 0, "ports": "30001-30003,30010"}),
    ):
        results[f"hysteria-v1-config-{label}"] = check_config(candidate, json.dumps({"proxies": [node | options]}))
    with (
        TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin("::1") as origin6, stream_origin() as ready,
        udp_socket(timeout=3) as echo, udp_socket("::1", timeout=3) as echo6,
        ExitStack() as targets,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "hysteria-v1",
            "subjectAltName=DNS:hysteria-v1.test\nextendedKeyUsage=serverAuth\n",
        )
        trust = {"SSL_CERT_FILE": str(authority[0])}
        tagged = {name: targets.enter_context(stream_origin())
                  for name in ("Encoded", "BadAuth", "WrongName", "FastOpen")}
        refused, = available_ports(1)
        for mode, protocol, secret in (
            ("plain", "udp", ""), ("xplus", "udp", OBFS),
            ("wechat", "wechat-video", OBFS),
        ):
            upstream, proxy, controller = available_ports(3)
            active = node | {"port": upstream, "protocol": protocol, "obfs": secret}
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET, "proxies": [
                    active,
                    active | {"name": "Encoded", "auth-str": "ignored", "auth": base64.b64encode(PASSWORD.encode()).decode()},
                    active | {"name": "BadAuth", "auth-str": "wrong"},
                    active | {"name": "WrongName", "sni": "wrong.invalid"},
                    active | {"name": "FastOpen", "fast-open": True},
                ],
                "rules": [
                    f"AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT",
                    *(f"DST-PORT,{port},{name}" for name, port in tagged.items()),
                    f"DST-PORT,{refused},FastOpen",
                    "MATCH,Relay",
                ],
            }
            with (
                serve_hysteria_v1(server_binary, directory, upstream, certificate, key, protocol=protocol, obfs=secret),
                running_service(candidate, json.dumps(config), proxy, environment=trust),
                udp_socket(timeout=3) as sender, udp_socket(timeout=3) as other,
            ):
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                prefix = f"hysteria-v1-{mode}"
                inventory = request(controller, "/proxies/Relay")["body"]
                results[f"{prefix}-inventory"] = {key: inventory[key] for key in ("name", "type", "udp", "uot")}
                results[f"{prefix}-tcp-ipv4"] = stream_probe(proxy, LOOPBACK, origin, b"hysteria-v1")
                results[f"{prefix}-tcp-ipv6"] = stream_probe(proxy, "::1", origin6, b"hysteria-v1-ipv6")
                results[f"{prefix}-tcp-domain"] = stream_probe(proxy, "localhost", origin, b"hysteria-v1-domain")
                if mode == "plain":
                    with ThreadPoolExecutor(max_workers=3) as pool:
                        futures = [pool.submit(stream_probe, proxy, LOOPBACK, origin, bytes([n]) * 2048) for n in range(3)]
                        results[f"{prefix}-tcp-concurrent"] = all(future.result() for future in futures)
                    results[f"{prefix}-bad-auth"] = rejects(proxy, LOOPBACK, tagged["BadAuth"])
                    results[f"{prefix}-bad-server-name"] = rejects(proxy, LOOPBACK, tagged["WrongName"])
                    results[f"{prefix}-auth-base64-override"] = stream_probe(
                        proxy, LOOPBACK, tagged["Encoded"], b"base64 credential",
                    )
                    results[f"{prefix}-fast-open"] = stream_probe(
                        proxy, LOOPBACK, tagged["FastOpen"], b"fast-open",
                    )
                    results[f"{prefix}-fast-open-refused-target"] = rejects(proxy, LOOPBACK, refused)
                addr4 = socks_address(*echo.getsockname())
                addr6 = socks_address(*echo6.getsockname()[:2])
                peer = wait_for_udp(sender, proxy, echo, addr4)
                results[f"{prefix}-udp-ipv6"] = round_trip(sender, proxy, echo6, addr6, addr6)[0] == "::1"
                large = b"u" * 3200
                sender.sendto(b"\0\0\0" + addr4 + large, (LOOPBACK, proxy))
                packet, source = echo.recvfrom(65535)
                echo.sendto(b"large uploaded", source)
                reply, address = sender.recvfrom(65535)
                results[f"{prefix}-udp-fragmented-upload"] = (
                    packet == large and source == peer and address == (LOOPBACK, proxy)
                    and reply == b"\0\0\0" + addr4 + b"large uploaded"
                )
                results[f"{prefix}-udp-empty"] = round_trip(sender, proxy, echo, addr4, addr4, b"") == peer
                results[f"{prefix}-udp-isolated"] = round_trip(other, proxy, echo, addr4, addr4) != peer
    return results
