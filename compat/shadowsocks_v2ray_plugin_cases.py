import base64
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
from queue import Empty, Queue
import select
import socket
import ssl
import struct
import tempfile
import threading
import time
from urllib.parse import quote

from anytls_ech_cases import COVER_NAME, ech_keypair
from anytls_fingerprint_cases import request_hello
from controller_cases import LOOPBACK, SECRET, TIMEOUT
from gost_relay_cases import SmuxStream
from group_cases import select as select_proxy, selector
from proxy_provider_cases import wait_for_members
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import PASSWORD, STREAM_PAYLOAD, stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from trojan_transport_cases import rejected
from udp_cases import START_TIMEOUT, round_trip, udp_socket


AEAD_2022_KEY = base64.b64encode(b"0123456789abcdef").decode()
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SERVER_NAME = "ss-v2ray.test"
ALT_NAME = "ss-v2ray-alt.test"


class BufferedSocket:
    def __init__(self, conn, initial=b""):
        self.conn = conn
        self.buf = bytearray(initial)
        self.tls_lock = None
        if isinstance(conn, ssl.SSLSocket):
            # 两个转发线程共享一个 TLS 状态机。只串行化 TLS 调用，
            # 等待套接字就绪时释放锁，让反方向仍能发送数据。
            conn.setblocking(False)
            self.tls_lock = threading.Lock()

    def _tls_io(self, operation, arg):
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                with self.tls_lock:
                    return operation(arg)
            except ssl.SSLWantReadError:
                read, write = [self.conn], []
            except ssl.SSLWantWriteError:
                read, write = [], [self.conn]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("TLS relay timed out")
            select.select(read, write, [], remaining)

    def recv(self, n):
        if self.tls_lock is not None:
            return self._tls_io(self.conn.recv, n)
        return self.conn.recv(n)

    def read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError("unexpected EOF")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_some(self, n=16384):
        if self.buf:
            out = bytes(self.buf[:n])
            del self.buf[:n]
            return out
        return self.recv(n)

    def sendall(self, data):
        if self.tls_lock is None:
            return self.conn.sendall(data)
        pending = memoryview(data)
        while pending:
            sent = self._tls_io(self.conn.send, pending)
            if not sent:
                raise ConnectionError("TLS relay closed")
            pending = pending[sent:]

    def finish(self):
        if self.tls_lock is None:
            self.conn.close()
        else:
            with self.tls_lock:
                self.conn.shutdown(socket.SHUT_RDWR)


class WebSocketStream:
    def __init__(self, raw):
        self.raw = raw
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.eof = False

    def _next_payload(self):
        while True:
            hdr = self.raw.read_exact(2)
            opcode = hdr[0] & 0x0F
            masked = (hdr[1] & 0x80) != 0
            length = hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack(">H", self.raw.read_exact(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", self.raw.read_exact(8))[0]
            mask = self.raw.read_exact(4) if masked else b""
            payload = self.raw.read_exact(length) if length else b""
            if masked and payload:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode == 0x8:
                self.eof = True
                return b""
            if opcode == 0x9:
                self._send_frame(0x8A, payload)
                continue
            if opcode == 0xA:
                continue
            if payload:
                return payload

    def _send_frame(self, first_byte, data):
        header = bytearray([first_byte])
        length = len(data)
        if length < 126:
            header.append(length)
        elif length < 65536:
            header.append(126)
            header.extend(struct.pack(">H", length))
        else:
            header.append(127)
            header.extend(struct.pack(">Q", length))
        with self.lock:
            self.raw.sendall(bytes(header) + data)

    def read_exact(self, n):
        while len(self.buf) < n:
            if self.eof:
                raise EOFError("websocket EOF")
            chunk = self._next_payload()
            if not chunk:
                raise EOFError("websocket EOF")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_some(self, n=16384):
        if self.buf:
            out = bytes(self.buf[:n])
            del self.buf[:n]
            return out
        if self.eof:
            return b""
        try:
            chunk = self._next_payload()
        except EOFError:
            return b""
        if len(chunk) > n:
            self.buf.extend(chunk[n:])
            return chunk[:n]
        return chunk

    recv = read_some

    def sendall(self, data):
        if data:
            self._send_frame(0x82, data)


def read_http_request(conn):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            raise EOFError("EOF before HTTP header end")
        buf.extend(chunk)
        if len(buf) > 65536:
            raise ValueError("HTTP header too large")
    split = buf.index(b"\r\n\r\n")
    head = bytes(buf[:split]).decode("latin1")
    extra = bytes(buf[split + 4:])
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    method, path = parts[0], parts[1]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return method, path, headers, extra


def decode_mux_new(meta):
    session_id = struct.unpack(">H", meta[0:2])[0]
    status = meta[2]
    opt = meta[3]
    net_type = meta[4]
    port = struct.unpack(">H", meta[5:7])[0]
    addr_type = meta[7]
    if addr_type == 1:
        addr = socket.inet_ntop(socket.AF_INET, meta[8:12])
    elif addr_type == 3:
        addr = socket.inet_ntop(socket.AF_INET6, meta[8:24])
    elif addr_type == 2:
        addr = meta[8:].decode("latin1")
    else:
        addr = f"unknown:{addr_type}"
    return {
        "id": session_id,
        "status": status,
        "opt": opt,
        "net": net_type,
        "port": port,
        "addr": addr,
    }


@contextmanager
def v2ray_relay(
    upstream_port,
    *,
    mux=True,
    gost_mux=False,
    tls_context=None,
    fast_open_check=False,
    require_client_cert=False,
):
    listener = socket.create_server((LOOPBACK, 0))
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    stop = threading.Event()
    records = {}
    records_lock = threading.Lock()
    workers = []

    def push_record(key, record):
        with records_lock:
            records.setdefault(key, Queue()).put(record)

    def handle(raw_conn):
        conn = raw_conn
        upstream = None
        try:
            conn.settimeout(TIMEOUT)
            sni = None
            alpn = None
            if tls_context is not None:
                try:
                    conn = tls_context.wrap_socket(raw_conn, server_side=True)
                except OSError:
                    return
                sni = getattr(conn, "observed_sni", None)
                alpn = conn.selected_alpn_protocol()
                if require_client_cert and not conn.getpeercert():
                    return

            method, path, headers, extra = read_http_request(conn)
            ws_key = headers.get("sec-websocket-key")
            upgrade_kind = "websocket" if ws_key else "httpupgrade"

            early_before_101 = bool(extra)
            if fast_open_check and not early_before_101:
                # Wait briefly to observe whether client sends payload before 101.
                readable, _, _ = select.select([conn], [], [], 0.25)
                if readable:
                    chunk = conn.recv(4096)
                    if chunk:
                        extra += chunk
                        early_before_101 = True

            if ws_key:
                accept = base64.b64encode(
                    hashlib.sha1(ws_key.encode("ascii") + WS_GUID).digest()
                ).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Connection: Upgrade\r\n"
                    "Upgrade: websocket\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            else:
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Connection: Upgrade\r\n"
                    "Upgrade: websocket\r\n\r\n"
                ).encode("ascii")
            conn.sendall(resp)

            raw_stream = BufferedSocket(conn, extra)
            stream = WebSocketStream(raw_stream) if ws_key else raw_stream

            upstream = socket.create_connection((LOOPBACK, upstream_port), timeout=TIMEOUT)
            upstream.settimeout(TIMEOUT)

            record = {
                "method": method,
                "path": path,
                "host": headers.get("host", ""),
                "user-agent": headers.get("user-agent", ""),
                "custom": headers.get("x-plugin", ""),
                "upgrade-kind": upgrade_kind,
            }
            if tls_context is not None:
                record["sni"] = sni
                record["alpn"] = alpn
            if fast_open_check:
                record["fast-open-early"] = early_before_101

            session_id_box = [b"\x00\x00"]
            recorded = [False]

            def emit_record(mux_new=None):
                if not recorded[0]:
                    recorded[0] = True
                    if mux_new is not None:
                        record["mux-new"] = mux_new
                    push_record(path, record)

            if not mux:
                if gost_mux:
                    stream = SmuxStream(stream)
                    record["smux-id"] = stream.stream_id
                emit_record()

                def c2u():
                    try:
                        while True:
                            data = stream.recv(16384) if gost_mux else stream.read_some()
                            if not data:
                                break
                            upstream.sendall(data)
                    except (EOFError, OSError):
                        pass
                    finally:
                        try:
                            upstream.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                def u2c():
                    try:
                        while True:
                            data = upstream.recv(16384)
                            if not data:
                                break
                            stream.sendall(data)
                    except OSError:
                        pass
                    finally:
                        try:
                            raw_stream.finish()
                        except OSError:
                            pass

                t1 = threading.Thread(target=c2u, daemon=True)
                t2 = threading.Thread(target=u2c, daemon=True)
                t1.start()
                t2.start()
                t1.join(TIMEOUT)
                t2.join(TIMEOUT)
            else:
                mux_ready = threading.Event()

                def c2u_mux():
                    try:
                        while True:
                            meta_len = struct.unpack(">H", stream.read_exact(2))[0]
                            meta = stream.read_exact(meta_len)
                            sid = meta[0:2]
                            status = meta[2]
                            opt = meta[3]
                            if status == 0x01:
                                session_id_box[0] = sid
                                emit_record(decode_mux_new(meta))
                                mux_ready.set()
                            elif status == 0x04:
                                continue
                            if opt == 0x01:
                                data_len = struct.unpack(">H", stream.read_exact(2))[0]
                                payload = stream.read_exact(data_len) if data_len else b""
                                if payload:
                                    upstream.sendall(payload)
                            if status == 0x03:
                                break
                    except (EOFError, OSError):
                        pass
                    finally:
                        mux_ready.set()
                        try:
                            upstream.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                def u2c_mux():
                    mux_ready.wait(TIMEOUT)
                    try:
                        while True:
                            data = upstream.recv(16384)
                            if not data:
                                break
                            frame = struct.pack(
                                ">H2sBBH", 4, session_id_box[0], 0x02, 0x01, len(data),
                            ) + data
                            stream.sendall(frame)
                    except OSError:
                        pass
                    finally:
                        try:
                            end_frame = struct.pack(">H2sBB", 4, session_id_box[0], 0x03, 0x00)
                            stream.sendall(end_frame)
                        except OSError:
                            pass
                        try:
                            raw_stream.finish()
                        except OSError:
                            pass

                t1 = threading.Thread(target=c2u_mux, daemon=True)
                t2 = threading.Thread(target=u2c_mux, daemon=True)
                t1.start()
                t2.start()
                t1.join(TIMEOUT)
                t2.join(TIMEOUT)
        except Exception:
            pass
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass

    def accept_loop():
        while not stop.is_set():
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            worker = threading.Thread(target=handle, args=(client,), daemon=True)
            worker.start()
            workers.append(worker)

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    try:
        def pop_record(path):
            with records_lock:
                q = records.setdefault(path, Queue())
            try:
                return q.get(timeout=TIMEOUT)
            except Empty:
                return None

        yield port, pop_record
    finally:
        stop.set()
        listener.close()
        thread.join(TIMEOUT)
        for w in workers:
            w.join(1.0)


def make_tls_context(certificate, key, ca_cert=None, require_client=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(certificate), keyfile=str(key))
    ctx.set_alpn_protocols(["http/1.1", "h2"])
    if require_client and ca_cert is not None:
        ctx.load_verify_locations(cafile=str(ca_cert))
        ctx.verify_mode = ssl.CERT_REQUIRED

    def sni_callback(sock, server_name, _context):
        sock.observed_sni = server_name

    ctx.sni_callback = sni_callback
    return ctx


def exercise_shadowsocks_v2ray_plugin(binary, reference, running_service, check_config, socks_address):
    results = {}
    ech_config, _ = ech_keypair(reference)
    ech_config_id = base64.b64decode(ech_config)[6]
    base = {
        "name": "Relay", "type": "ss", "server": LOOPBACK, "port": 8388,
        "cipher": "aes-128-gcm", "password": PASSWORD,
    }

    # 1. Config validation
    for label, extra in (
        ("default", {"plugin": "v2ray-plugin", "plugin-opts": {"mode": "websocket"}}),
        ("missing-mode", {"plugin": "v2ray-plugin", "plugin-opts": {"host": SERVER_NAME}}),
        ("invalid-mode", {"plugin": "v2ray-plugin", "plugin-opts": {"mode": "quic"}}),
        (
            "tls-invalid-ech",
            {
                "plugin": "v2ray-plugin",
                "plugin-opts": {
                    "mode": "websocket", "tls": True,
                    "ech-opts": {"enable": True, "config": "not-base64"},
                },
            },
        ),
        (
            "plain-invalid-ech",
            {
                "plugin": "v2ray-plugin",
                "plugin-opts": {
                    "mode": "websocket", "tls": False,
                    "ech-opts": {"enable": True, "config": "not-base64"},
                },
            },
        ),
    ):
        results[f"ss-v2ray-config-{label}"] = check_config(
            binary, json.dumps({"proxies": [base | extra]}),
        )

    with (
        tempfile.TemporaryDirectory() as temporary,
        stream_origin() as origin,
        stream_origin() as ready,
        udp_socket(timeout=START_TIMEOUT) as receiver,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "ss-v2ray",
            f"subjectAltName=DNS:{SERVER_NAME},DNS:{ALT_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        client_cert, client_key = issue_certificate(
            directory, authority, "ss-v2ray-client",
            "extendedKeyUsage=clientAuth\n",
        )
        cert_fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest()
        wrong_fp = "00" * 32
        trust = {"SSL_CERT_FILE": str(authority[0])}
        udp_target = socks_address(*receiver.getsockname())

        tls_ctx = make_tls_context(certificate, key)
        mtls_ctx = make_tls_context(certificate, key, authority[0], require_client=True)

        ss_port, ss2022_port, proxy = available_ports(3, udp=True)
        ss_server = {
            "listeners": [
                {
                    "name": "ss-legacy", "type": "shadowsocks", "listen": LOOPBACK, "port": ss_port,
                    "cipher": "aes-128-gcm", "password": PASSWORD, "udp": False,
                },
                {
                    "name": "ss-2022", "type": "shadowsocks", "listen": LOOPBACK, "port": ss2022_port,
                    "cipher": "2022-blake3-aes-128-gcm", "password": AEAD_2022_KEY, "udp": False,
                },
            ],
            "hosts": {"+.invalid": LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }

        with (
            running_service(reference, json.dumps(ss_server), ss_port),
            v2ray_relay(ss_port, mux=True) as (ws_mux_port, ws_mux_rec),
            v2ray_relay(ss_port, mux=False) as (ws_nomux_port, ws_nomux_rec),
            v2ray_relay(ss_port, mux=False, fast_open_check=True) as (fo_port, fo_rec),
            v2ray_relay(ss_port, mux=True, tls_context=tls_ctx) as (wss_mux_port, wss_mux_rec),
            v2ray_relay(ss_port, mux=False, tls_context=tls_ctx) as (wss_nomux_port, wss_nomux_rec),
            v2ray_relay(ss_port, mux=True, tls_context=mtls_ctx, require_client_cert=True) as (mtls_port, _),
            v2ray_relay(ss2022_port, mux=True, tls_context=tls_ctx) as (wss_2022_port, _),
            udp_socket(timeout=START_TIMEOUT) as sender,
        ):
            nodes = [
                ("ws-default-mux", base | {
                    "port": ws_mux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {"mode": "websocket"},
                }),
                ("ws-custom-mux", base | {
                    "port": ws_mux_port, "udp": True, "udp-over-tcp": True,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket",
                        "host": SERVER_NAME,
                        "path": "/custom-mux?k=1",
                        "headers": {"X-Plugin": "v2ray-custom", "User-Agent": "CustomAgent/1.0"},
                    },
                }),
                ("ws-nomux", base | {
                    "port": ws_nomux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "mux": False,
                        "host": SERVER_NAME, "path": "/nomux",
                    },
                }),
                ("httpupgrade-nomux", base | {
                    "port": ws_nomux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "mux": False,
                        "host": SERVER_NAME, "path": "/upgrade",
                        "v2ray-http-upgrade": True,
                    },
                }),
                ("httpupgrade-fastopen", base | {
                    "port": fo_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "mux": False,
                        "host": SERVER_NAME, "path": "/fastopen",
                        "v2ray-http-upgrade": True,
                        "v2ray-http-upgrade-fast-open": True,
                    },
                }),
                ("wss-mux", base | {
                    "port": wss_mux_port, "udp": True, "udp-over-tcp": True,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True,
                        "host": SERVER_NAME, "path": "/wss-mux",
                    },
                }),
                ("wss-header-host", base | {
                    "port": wss_mux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True,
                        "host": "ignored.test", "path": "/wss-host",
                        "headers": {"Host": ALT_NAME},
                    },
                }),
                ("wss-skip-verify", base | {
                    "port": wss_nomux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True, "mux": False,
                        "host": "wrong-name.test", "path": "/wss-skip",
                        "skip-cert-verify": True,
                    },
                }),
                ("wss-bad-name", base | {
                    "port": wss_nomux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True, "mux": False,
                        "host": "wrong-name.test", "path": "/wss-bad",
                    },
                }),
                ("wss-name-verify", base | {
                    "port": wss_nomux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True, "mux": False,
                        "host": "wrong-name.test", "path": "/wss-name",
                        "name-cert-verify": SERVER_NAME,
                    },
                }),
                ("wss-fp-ok", base | {
                    "port": wss_nomux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True, "mux": False,
                        "host": SERVER_NAME, "path": "/wss-fp-ok",
                        "fingerprint": cert_fp,
                    },
                }),
                ("wss-fp-bad", base | {
                    "port": wss_nomux_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True, "mux": False,
                        "host": SERVER_NAME, "path": "/wss-fp-bad",
                        "fingerprint": wrong_fp,
                    },
                }),
                ("wss-mtls-ok", base | {
                    "port": mtls_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True,
                        "host": SERVER_NAME, "path": "/wss-mtls-ok",
                        "certificate": client_cert.read_text(),
                        "private-key": client_key.read_text(),
                    },
                }),
                ("wss-mtls-missing", base | {
                    "port": mtls_port,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True,
                        "host": SERVER_NAME, "path": "/wss-mtls-no",
                    },
                }),
                ("wss-2022-mux", {
                    "type": "ss", "server": LOOPBACK, "port": wss_2022_port,
                    "cipher": "2022-blake3-aes-128-gcm", "password": AEAD_2022_KEY,
                    "udp": True, "udp-over-tcp": True,
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket", "tls": True,
                        "host": SERVER_NAME, "path": "/wss-2022",
                    },
                }),
            ]

            client_cfg = {
                "mixed-port": proxy,
                "proxies": [node | {"name": label} for label, node in nodes],
                "rules": [
                    *(f"DOMAIN,{label}.invalid,{label}" for label, _ in nodes),
                    f"DST-PORT,{ready},DIRECT",
                    "MATCH,wss-2022-mux",
                ],
            }
            with running_service(binary, json.dumps(client_cfg), proxy, environment=trust):
                wait_for_stream(proxy, ready)

                for label, path, recorder in (
                    ("ws-default-mux", "/", ws_mux_rec),
                    ("ws-custom-mux", "/custom-mux?k=1", ws_mux_rec),
                    ("ws-nomux", "/nomux", ws_nomux_rec),
                    ("httpupgrade-nomux", "/upgrade", ws_nomux_rec),
                    ("httpupgrade-fastopen", "/fastopen", fo_rec),
                    ("wss-mux", "/wss-mux", wss_mux_rec),
                    ("wss-header-host", "/wss-host", wss_mux_rec),
                ):
                    results[f"ss-v2ray-{label}-tcp"] = stream_probe(
                        proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                    )
                    results[f"ss-v2ray-{label}-wire"] = recorder(path)

                for label in ("wss-skip-verify", "wss-name-verify", "wss-fp-ok", "wss-mtls-ok", "wss-2022-mux"):
                    results[f"ss-v2ray-{label}-tcp"] = stream_probe(
                        proxy, f"{label}.invalid", origin, STREAM_PAYLOAD,
                    )

                for label in ("wss-bad-name", "wss-fp-bad", "wss-mtls-missing"):
                    results[f"ss-v2ray-{label}-rejected"] = rejected(
                        proxy, f"{label}.invalid", origin,
                    )

                peer = round_trip(sender, proxy, receiver, udp_target, udp_target)
                results["ss-v2ray-2022-uot"] = (
                    round_trip(sender, proxy, receiver, udp_target, udp_target, b"v2ray uot") == peer
                )

            # 3. ECH outer ClientHello wire observation on v2ray-plugin TLS
            with socket.create_server((LOOPBACK, 0)) as wire:
                wire.settimeout(TIMEOUT)
                ech_proxy, = available_ports(1)
                ech_cfg = {
                    "mixed-port": ech_proxy,
                    "proxies": [base | {
                        "port": wire.getsockname()[1],
                        "plugin": "v2ray-plugin",
                        "plugin-opts": {
                            "mode": "websocket", "tls": True, "host": SERVER_NAME,
                            "ech-opts": {"enable": True, "config": ech_config},
                        },
                    }],
                    "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                }
                with running_service(binary, json.dumps(ech_cfg), ech_proxy):
                    wait_for_stream(ech_proxy, ready)
                    hello = request_hello(
                        wire, ech_proxy, socks_address, ordered=False, ech_id=ech_config_id,
                    )
                    results["ss-v2ray-ech-outer"] = {
                        "cover-name": hello["sni"] == COVER_NAME,
                        "ech-encrypted": hello["ech-encrypted"],
                        "alpn": hello["alpn"],
                    }

            # 4. ss:// share links with v2ray-plugin (plain + tls)
            link_proxy, controller = available_ports(2)
            userinfo = base64.urlsafe_b64encode(
                f"aes-128-gcm:{PASSWORD}".encode(),
            ).decode().rstrip("=")
            plain_plugin = quote(f"v2ray-plugin;mode=websocket;host={SERVER_NAME};path=/link-plain", safe="")
            tls_plugin = quote(f"v2ray-plugin;mode=websocket;tls;host={SERVER_NAME};path=/link-tls", safe="")
            links = "\n".join([
                f"ss://{userinfo}@{LOOPBACK}:{ws_mux_port}/?plugin={plain_plugin}#link-plain",
                f"ss://{userinfo}@{LOOPBACK}:{wss_mux_port}/?plugin={tls_plugin}#link-tls",
            ])
            link_cfg = {
                "mixed-port": link_proxy,
                "external-controller": f"{LOOPBACK}:{controller}",
                "secret": SECRET,
                "proxy-providers": {
                    "links": {"type": "file", "path": "ss-v2ray-links.txt"},
                },
                "proxy-groups": [selector("Pick", [], use=["links"])],
                "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Pick"],
            }
            with running_service(
                binary, json.dumps(link_cfg), link_proxy,
                files={"ss-v2ray-links.txt": links}, environment=trust,
            ):
                wait_for_controller(controller)
                wait_for_members(controller, "Pick", ["link-plain", "link-tls"])
                wait_for_stream(link_proxy, ready)
                results["ss-v2ray-link-members"] = ["link-plain", "link-tls"]
                for member, path, recorder in (
                    ("link-plain", "/link-plain", ws_mux_rec),
                    ("link-tls", "/link-tls", wss_mux_rec),
                ):
                    assert select_proxy(controller, "Pick", member)["status"] == 204
                    results[f"ss-v2ray-{member}-tcp"] = stream_probe(
                        link_proxy, f"{member}.invalid", origin, STREAM_PAYLOAD,
                    )
                    results[f"ss-v2ray-{member}-wire"] = recorder(path)

    return results
