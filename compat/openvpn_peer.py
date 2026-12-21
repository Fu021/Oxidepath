"""仅供回环互通验证的单会话 OpenVPN 对端，内层 IP 交给隔离的测试协议栈。"""

from contextlib import contextmanager
import hashlib
import hmac
import os
import re
import select
import socket
import ssl
import threading
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from controller_cases import LOOPBACK
from trusttunnel_wire_cases import recorder


STATIC = bytes(range(256))
WRAPPED = b"wrapped-key"
V2 = "OpenVPN tls-crypt-v2 client key"


def u32(n):
    return n.to_bytes(4, "big")


def prf(secret, seed, size):
    def expand(key, digest):
        block, output = seed, b""
        while len(output) < size:
            block = hmac.digest(key, block, digest)
            output += hmac.digest(key, block + seed, digest)
        return output[:size]

    half = len(secret) // 2
    return bytes(a ^ b for a, b in zip(expand(secret[:half], "md5"), expand(secret[half:], "sha1")))


def ctr(key, tag, data):
    return Cipher(algorithms.AES(key[:32]), modes.CTR(tag[:16])).encryptor().update(data)


class Protection:
    def __init__(self, options):
        self.auth = options.get("auth", "SHA256").lower().replace("-", "")
        self.size = hashlib.new(self.auth).digest_size
        self.signed = "tls-auth" in options
        self.crypt = "tls-crypt" in options or "tls-crypt-v2" in options
        self.v2 = "tls-crypt-v2" in options
        direction = str(options.get("key-direction", ""))
        self.in_key = STATIC[128:] if self.crypt or direction == "1" else STATIC[:128]
        self.out_key = STATIC[128:] if direction == "0" and self.signed else STATIC[:128]
        self.timestamp = u32(int(time.time()))
        self.counter = 0

    def encode(self, header, data):
        self.counter += 1
        pid = u32(self.counter) + self.timestamp
        if self.crypt:
            tag = hmac.digest(self.out_key[64:96], header + pid + data, "sha256")
            return header + pid + tag + ctr(self.out_key, tag, data)
        if self.signed:
            tag = hmac.digest(self.out_key[64:64+self.size], pid + header + data, self.auth)
            return header + tag + pid + data
        return header + data

    def decode(self, packet):
        if self.v2 and packet[0] >> 3 == 10:
            assert packet.endswith(WRAPPED)
            packet = packet[:-len(WRAPPED)]
        if self.crypt:
            tag = packet[17:49]
            data = ctr(self.in_key, tag, packet[49:])
            assert tag == hmac.digest(self.in_key[64:96], packet[:17] + data, "sha256")
            return data
        if self.signed:
            end = 9 + self.size
            raw = packet[end:end+8] + packet[:9] + packet[end+8:]
            assert packet[9:end] == hmac.digest(self.in_key[64:64+self.size], raw, self.auth)
            return packet[end+8:]
        return packet[9:]


class Data:
    def __init__(self, keys, cipher, protection, v1, lzo, epoch=0):
        self.header = b"\x30" if v1 else b"\x48\x01\x02\x03"
        self.header = bytes([self.header[0] | epoch]) + self.header[1:]
        self.aad = b"" if v1 else self.header
        self.lzo = b"\xfa" if lzo else b""
        self.auth, self.size = protection.auth, protection.size
        self.counter = 0
        self.send, self.recv = keys[128:], keys[:128]
        self.keylen = 32 if cipher.startswith("CHACHA") else int(cipher.split("-")[1]) // 8
        self.cbc = cipher.endswith("CBC")
        self.aead = ChaCha20Poly1305 if cipher.startswith("CHACHA") else AESGCM

    def decrypt(self, frame):
        assert frame.startswith(self.header)
        body = frame[len(self.header):]
        key = self.recv[:self.keylen]
        if self.cbc:
            tag, ciphertext = body[:self.size], body[self.size:]
            assert tag == hmac.digest(self.recv[64:64+self.size], ciphertext, self.auth)
            dec = Cipher(algorithms.AES(key), modes.CBC(ciphertext[:16])).decryptor()
            plain = dec.update(ciphertext[16:]) + dec.finalize()
            assert 0 < plain[-1] <= 16 and plain.endswith(bytes([plain[-1]]) * plain[-1])
            ip = plain[4:-plain[-1]]
        else:
            ip = self.aead(key).decrypt(body[:4] + self.recv[64:72], body[20:] + body[4:20], self.aad + body[:4])
        assert ip.startswith(self.lzo)
        return ip[len(self.lzo):]

    def encrypt(self, ip, compressed=False):
        self.counter += 1
        pid = u32(self.counter)
        key = self.send[:self.keylen]
        data = self.lzo + ip
        if compressed:
            # 1024 个尾零。保留第一个零，距离 1 的 LZO1X M3 匹配复制剩余 1023 个。
            assert ip.endswith(bytes(1024))
            literal = ip[:-1023]
            data = bytes([0x66, len(literal) + 17]) + literal + bytes([32, 0, 0, 0, 225, 0, 0, 17, 0, 0])
        if self.cbc:
            iv = os.urandom(16)
            pad = 16 - (4 + len(data)) % 16
            enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            ciphertext = iv + enc.update(pid + data + bytes([pad]) * pad) + enc.finalize()
            return self.header + hmac.digest(self.send[64:64+self.size], ciphertext, self.auth) + ciphertext
        sealed = self.aead(key).encrypt(pid + self.send[64:72], data, self.aad + pid)
        return self.header + pid + sealed[-16:] + sealed[:-16]


class Rekey:
    def __init__(self):
        self.start = threading.Event()
        self.release = threading.Event()
        self.done = [threading.Event(), threading.Event()]
        self.pending = threading.Event()


class Peer:
    def __init__(self, context, options, cipher, push, v1, scenario):
        self.context = context
        self.epoch = 0
        self.rekeyed = Rekey()
        self.channels = {}
        self.scenario = scenario
        self.held = None
        self.protection = Protection(options)
        self.options = options
        self.session = os.urandom(8)
        self.sent = self.received = 0
        self.cipher, self.push, self.v1 = cipher, push, v1
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.tcp = options.get("proto", "udp").startswith("tcp")
        self.buffer = bytearray()
        self.observed = {}
        self.established = False
        self.keys = None
        self.error = None
        self.stop = threading.Event()

    def send(self, packet):
        if self.tcp:
            self.socket.sendall(len(packet).to_bytes(2, "big") + packet)
        else:
            self.socket.sendto(packet, self.source)

    def control(self, opcode, payload=b"", ack=None):
        header = bytes([opcode << 3 | self.epoch]) + self.session
        body = b"\0" if ack is None else b"\1" + u32(ack) + self.client
        if opcode != 5:
            body += u32(self.sent) + payload
            self.sent += 1
        frame = self.protection.encode(header, body)
        if self.scenario == "reorder" and opcode == 4 and self.sent == 2:
            self.held = frame
            return
        self.send(frame)
        if self.held is not None and opcode == 4:
            self.send(self.held)
            self.send(self.held)
            self.held = None
            self.observed["reordered"] = True

    def key_method(self, data):
        assert data[:5] == b"\0\0\0\0\2"
        offset = 117
        fields = []
        for _ in range(4):
            size = int.from_bytes(data[offset:offset+2], "big")
            fields.append(data[offset+2:offset+2+size].rstrip(b"\0").decode())
            offset += 2 + size
        assert offset == len(data)
        options, username, password, info = fields
        if self.epoch:
            self.observed["token"] = [username, password == f"token-{self.epoch}"]
            self.observed.setdefault("credentials", []).append(self.observed["token"])
        self.observed.update({
            "options": options, "peer": [
                # IV_VER 带各自的程序名。
                re.sub(r"^IV_VER=(?:mihomo|oxidepath)-", "IV_VER=<core>-", line) for line in info.splitlines()
            ], "username": username,
            "password": password == self.options.get("password", "pass"),
            "client-cert": bool(self.tls.getpeercert()),
        })
        random = os.urandom(64)
        master = prf(data[5:53], b"OpenVPN master secret" + data[53:85] + random[:32], 48)
        self.keys = prf(master, b"OpenVPN key expansion" + data[85:117] + random[32:] + self.client + self.session, 256)
        self.tls.write(data[:5] + random + b"\x00\x03V4\0" + bytes(6))

    def reset(self):
        self.epoch += 1
        self.sent = self.received = 0
        self.established = False
        self.keys = None
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = self.context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.control(3)

    def handshake(self, packet):
        opcode = packet[0] >> 3
        body = self.protection.decode(packet)
        if packet[0] & 7 != self.epoch:
            return
        if opcode == 5:
            return
        offset = 1 + (body[0] * 4 + 8 if body[0] else 0)
        number = int.from_bytes(body[offset:offset+4], "big")
        if number < self.received:
            self.control(5, ack=number)
            return
        if self.scenario == "retry" and number == 0 and "dropped" not in self.observed:
            self.observed["dropped"] = True
            return
        if self.scenario == "rekey-loss" and self.epoch and number >= 1 and self.received == 1:
            if not self.observed.get("dropped"):
                self.observed["dropped"] = True
                return
            if number > 1:
                return
        assert number == self.received
        self.received += 1
        if opcode == 3:
            self.observed["soft"] = [self.epoch, number, packet[1:9] == self.client]
            self.control(5, ack=number)
            return
        if opcode in (7, 10):
            assert opcode == (10 if self.protection.v2 else 7)
            self.observed["reset"] = opcode
            self.client = packet[1:9]
            self.control(8, ack=number)
            return
        assert opcode == 4 and packet[1:9] == self.client
        self.control(5, ack=number)
        self.incoming.write(body[offset+4:])
        try:
            if not self.established:
                self.tls.do_handshake()
                self.established = True
            while True:
                data = self.tls.read(65535)
                if not data:
                    break
                if self.keys is None:
                    self.key_method(data)
                    if self.epoch:
                        self.channels[self.epoch] = Data(self.keys, self.cipher, self.protection, self.v1, False, self.epoch)
                        self.tls.write(f"PUSH_REPLY,auth-token token-{self.epoch+1}\0".encode())
                else:
                    assert data == b"PUSH_REQUEST\x00"
                    self.observed["push"] = True
                    self.tls.write(self.push.encode() + b"\0")
                    self.data = Data(self.keys, self.cipher, self.protection, self.v1,
                                     self.options.get("comp-lzo") in ("yes", "adaptive"))
        except ssl.SSLWantReadError:
            pass
        if self.scenario in ("rekey-busy", "rekey-cutoff") and self.epoch and self.keys and not self.rekeyed.pending.is_set():
            self.rekeyed.pending.set()
            return
        self.flush()

    def flush(self):
        while self.outgoing.pending:
            self.control(4, self.outgoing.read(950))

        if self.epoch and self.keys:
            self.rekeyed.done[self.epoch-1].set()

    def run(self, listener, inner):
        self.socket = listener
        try:
            if self.tcp:
                while not self.stop.is_set():
                    if select.select([listener], [], [], 0.05)[0]:
                        self.socket, _ = listener.accept()
                        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        break
            while not self.stop.is_set():
                if self.rekeyed.release.is_set():
                    self.rekeyed.release.clear()
                    self.flush()
                if self.rekeyed.start.is_set():
                    self.rekeyed.start.clear()
                    self.channels[self.epoch] = self.data
                    self.reset()
                for source in select.select([self.socket, inner], [], [], 0.05)[0]:
                    if source == inner:
                        if self.scenario != "rekey-timeout" and self.epoch and self.rekeyed.done[self.epoch-1].is_set():
                            self.data = self.channels[self.epoch]
                        frame = self.data.encrypt(inner.recv(65535), self.scenario == "compressed")
                        if self.scenario == "replay":
                            self.send(frame[:-1] + bytes([frame[-1] ^ 1]))
                            self.send(frame)
                        self.send(frame)
                        if self.scenario == "rekey-busy" and self.rekeyed.pending.is_set():
                            self.flush()
                        continue
                    chunk, self.source = self.socket.recvfrom(65535)
                    if not chunk:
                        return
                    if self.tcp:
                        self.buffer.extend(chunk)
                        while len(self.buffer) >= 2:
                            end = int.from_bytes(self.buffer[:2], "big") + 2
                            if len(self.buffer) < end:
                                break
                            self.receive(bytes(self.buffer[2:end]), inner)
                            del self.buffer[:end]
                    else:
                        self.receive(chunk, inner)
        except (ConnectionResetError, BrokenPipeError):
            pass
        except ssl.SSLError as error:
            if self.scenario not in ("untrusted", "wrong-eku"):
                self.error = error
        except Exception as error:
            self.error = error
        finally:
            if self.tcp and self.socket != listener:
                self.socket.close()

    def receive(self, packet, inner):
        if packet[0] >> 3 in (6, 9):
            if self.scenario.startswith("rekey"):
                key_id = packet[0] & 7
                self.observed.setdefault("epochs", []).append(key_id)
                self.data = self.channels.get(key_id, self.data)
            ip = self.data.decrypt(packet)
            if ip and ip[0] >> 4 in (4, 6):
                inner.send(ip)
        else:
            self.handshake(packet)


@contextmanager
def openvpn_peer(fixture, context, options, cipher, push, v1, remote, scenario=""):
    peer = Peer(context, options, cipher, push, v1, scenario)
    kind = socket.SOCK_STREAM if peer.tcp else socket.SOCK_DGRAM
    with socket.socket(type=kind) as listener, socket.socket(type=socket.SOCK_DGRAM) as inner:
        listener.bind((LOOPBACK, 0))
        if peer.tcp:
            listener.listen()
        inner.bind((LOOPBACK, 0))
        prefix = 64 if ":" in remote else 24
        with recorder(fixture, "--ip-peer", str(inner.getsockname()[1]), f"{remote}/{prefix}") as (port, records):
            inner.connect((LOOPBACK, port))
            worker = threading.Thread(target=peer.run, args=(listener, inner), daemon=True)
            worker.start()
            try:
                yield listener.getsockname()[1], peer.observed, records, peer.rekeyed
            finally:
                peer.stop.set()
                worker.join(timeout=2)
                assert not worker.is_alive()
                if peer.error:
                    raise peer.error
