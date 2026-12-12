from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
from queue import Queue
import ssl
import tempfile
from threading import Event
import time

from anytls_cases import AnyTlsWire, PASSWORD, server_credentials, wire_server
from controller_cases import LOOPBACK, SECRET, TIMEOUT
from reload_cases import available_ports, update, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from sudoku_cases import mux_stream


NODES = {
    "clock": {}, "late": {}, "active": {},
    "check": {"idle-session-check-interval": 5},
    "timeout": {"idle-session-timeout": 5},
    "keep": {"min-idle-session": 1},
    "negative": {"min-idle-session": -1},
    "retain": {"min-idle-session": 2},
    "wrap-check": {"idle-session-check-interval": 18_446_744_082},
    "wrap-idle": {"idle-session-timeout": 18_446_744_081},
    "wrap-negative": {"idle-session-timeout": -18_446_744_066},
    "second": {"idle-session-check-interval": 10, "idle-session-timeout": 13},
    "missed": {"idle-session-check-interval": 8, "idle-session-timeout": 7},
    "reload-idle": {}, "reload-active": {},
}


class PoolWire(AnyTlsWire):
    def handle(self):
        self.connection.settimeout(45)
        self.closed = Event()
        self.replies = Queue()
        try:
            if self.authenticate() is None:
                return
            destination = False
            for command, sid, payload in self.frames():
                if command == 4:
                    settings = dict(line.split("=", 1) for line in payload.decode().splitlines())
                    self.name = settings["client"]
                    sessions = self.server.sessions[self.name]
                    self.index = len(sessions) + 1
                    sessions.append(self)
                    self.send(10, 0, b"v=2")
                elif command == 1:
                    destination = True
                    self.server.streams.put((self, sid))
                elif command == 2 and destination:
                    destination = False
                    self.send(7, sid)
                elif command == 2:
                    self.send(2, sid, payload)
                elif command == 3:
                    self.send(8, sid)
                elif command == 9:
                    self.replies.put(sid)
        except (ConnectionError, ssl.SSLError):
            pass
        finally:
            self.closed.set()


@contextmanager
def session(wire, proxy, name, *, recycled=True):
    with mux_stream(proxy, name + ".invalid", 1) as (client, reader):
        conn, sid = wire.streams.get(timeout=TIMEOUT)
        assert conn.name == name
        yield [conn.index, sid], client, reader
    # 等待 FIN 后的心跳往返，确保下一请求到达时连接已经归池。
    if recycled:
        assert conn.replies.get(timeout=TIMEOUT) == sid


def use(wire, proxy, name):
    with session(wire, proxy, name) as (identity, _, _):
        return identity


def observe_idle(wire, proxy):
    results = {}
    names = ("clock", "check", "timeout", "keep", "negative", "wrap-check", "wrap-idle", "wrap-negative")
    for name in (*names, "second"):
        use(wire, proxy, name)
    with ExitStack() as stack:
        # 逆序归还三条会话，区分按创建顺序挑选和按归还顺序挑选。
        for _ in range(3):
            stack.enter_context(session(wire, proxy, "retain"))
    results["anytls-idle-reuse-before"] = use(wire, proxy, "retain")
    time.sleep(2.5)
    use(wire, proxy, "late")
    with session(wire, proxy, "active") as (_, client, reader):
        # 以实际断开为界，错开其他节点的首次拨号，不把毫秒级误差写入基线。
        assert wire.sessions["clock"][0].closed.wait(13)
        use(wire, proxy, "missed")
        time.sleep(1)
        for name in (*names, "late", "second", "retain", "active"):
            results[f"anytls-idle-{name}"] = {
                "closed": [conn.closed.is_set() for conn in wire.sessions[name]],
            }
        for name in (*names, "late"):
            results[f"anytls-idle-{name}"]["next"] = use(wire, proxy, name)
        with session(wire, proxy, "retain") as (identity, _, _):
            results["anytls-idle-retain"]["next"] = [identity, use(wire, proxy, "retain")]
        # 第 10 秒尚未到期，第 20 秒才回收。missed 在第 8 秒后才首次建连，
        # 第 16 秒仍然很新，若从首次建连计时，它会在第 19 秒左右提前关闭。
        assert wire.sessions["second"][0].closed.wait(13)
        time.sleep(1)
        results["anytls-idle-second"]["next"] = use(wire, proxy, "second")
        results["anytls-idle-missed"] = use(wire, proxy, "missed")
        client.sendall(b"live")
        results["anytls-idle-active"]["echo"] = reader.read(4) == b"live"
    return results


def observe_reload(wire, proxy, controller, config):
    def probe():
        return [use(wire, proxy, name) for name in ("reload-idle", "reload-active")]

    with session(wire, proxy, "reload-active", recycled=False) as (_, client, reader):
        before = probe()
        rejected = update(controller, payload="proxies: [")["status"]
        after_error = probe()
        applied = update(controller, payload=json.dumps(config))["status"]
        after_reload = probe()
        client.sendall(b"live")
        return {
            "anytls-idle-reload-error": {"before": before, "status": rejected, "next": after_error},
            "anytls-idle-reload": {"status": applied, "next": after_reload, "echo": reader.read(4) == b"live"},
        }


def exercise_anytls_idle(binary, running_service):
    with tempfile.TemporaryDirectory() as temporary, stream_origin() as ready:
        authority, certificate, key = server_credentials(Path(temporary))
        with wire_server(certificate, key, handler=PoolWire) as wire:
            wire.sessions = {name: [] for name in NODES}
            proxy, controller = available_ports(2)
            node = {
                "type": "anytls", "server": LOOPBACK, "port": wire.server_address[1],
                "password": PASSWORD, "sni": "anytls.test",
                "idle-session-check-interval": 11, "idle-session-timeout": 6,
            }
            config = {
                "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "proxies": [node | {"name": "Relay-" + name, "client-metadata": name} | options
                            for name, options in NODES.items()],
                "rules": [f"DOMAIN,{name}.invalid,Relay-{name}" for name in NODES] + ["MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(config), proxy, environment={"SSL_CERT_FILE": str(authority[0])}):
                wait_for_controller(controller)
                wait_for_stream(proxy, ready)
                return observe_idle(wire, proxy) | observe_reload(wire, proxy, controller, config)
