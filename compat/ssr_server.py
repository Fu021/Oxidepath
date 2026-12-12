"""A loopback ShadowsocksR server for black-box tests of SSR clients.

Each direction mirrors the client codecs of mihomo's `transport/ssr` and
`transport/shadowsocks/shadowstream`, so a client that frames, pads or keys a
packet differently fails to connect.
"""

import base64
from binascii import crc32
from contextlib import contextmanager
import hashlib
import hmac
import ipaddress
import os
import random
import socket
import socketserver
import struct
import threading
import time
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


LOOPBACK = "127.0.0.1"
TIMEOUT = 10
MASK64 = (1 << 64) - 1


def kdf(password, size):
    """EVP_BytesToKey with MD5, as in the original Shadowsocks."""
    key, previous = b"", b""
    while len(key) < size:
        previous = hashlib.md5(previous + password).digest()
        key += previous
    return key[:size]


def hmac_md5(key, data):
    return hmac.new(key, data, hashlib.md5).digest()


def hmac_sha1(key, data):
    return hmac.new(key, data, hashlib.sha1).digest()


class Rc4:
    def __init__(self, key):
        state = list(range(256))
        j = 0
        for i in range(256):
            j = (j + state[i] + key[i % len(key)]) & 0xFF
            state[i], state[j] = state[j], state[i]
        self.state, self.i, self.j = state, 0, 0

    def update(self, data):
        state, i, j = self.state, self.i, self.j
        output = bytearray(data)
        for index in range(len(output)):
            i = (i + 1) & 0xFF
            j = (j + state[i]) & 0xFF
            state[i], state[j] = state[j], state[i]
            output[index] ^= state[(state[i] + state[j]) & 0xFF]
        self.i, self.j = i, j
        return bytes(output)


def rotate(value, count):
    return (value << count | value >> (32 - count)) & 0xFFFFFFFF


def hchacha20(key, nonce):
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    state = [*constants, *struct.unpack("<8I", key), *struct.unpack("<4I", nonce)]

    def quarter(a, b, c, d):
        state[a] = (state[a] + state[b]) & 0xFFFFFFFF
        state[d] = rotate(state[d] ^ state[a], 16)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] = rotate(state[b] ^ state[c], 12)
        state[a] = (state[a] + state[b]) & 0xFFFFFFFF
        state[d] = rotate(state[d] ^ state[a], 8)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] = rotate(state[b] ^ state[c], 7)

    for _ in range(10):
        quarter(0, 4, 8, 12), quarter(1, 5, 9, 13), quarter(2, 6, 10, 14), quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15), quarter(1, 6, 11, 12), quarter(2, 7, 8, 13), quarter(3, 4, 9, 14)
    return struct.pack("<8I", *state[0:4], *state[12:16])


class Rc4Md5:
    def __init__(self, key, iv):
        self.rc4 = Rc4(hashlib.md5(key + iv).digest())

    def update(self, data):
        return self.rc4.update(data)


# name: (key size, IV size, stream factory)
STREAMS = {
    "aes-128-ctr": (16, 16, lambda key, iv: Cipher(algorithms.AES(key), modes.CTR(iv))),
    "aes-192-ctr": (24, 16, lambda key, iv: Cipher(algorithms.AES(key), modes.CTR(iv))),
    "aes-256-ctr": (32, 16, lambda key, iv: Cipher(algorithms.AES(key), modes.CTR(iv))),
    "aes-128-cfb": (16, 16, lambda key, iv: Cipher(algorithms.AES(key), modes.CFB(iv))),
    "aes-192-cfb": (24, 16, lambda key, iv: Cipher(algorithms.AES(key), modes.CFB(iv))),
    "aes-256-cfb": (32, 16, lambda key, iv: Cipher(algorithms.AES(key), modes.CFB(iv))),
    "chacha20": (32, 8, lambda key, iv: Cipher(algorithms.ChaCha20(key, bytes(8) + iv), None)),
    "chacha20-ietf": (32, 12, lambda key, iv: Cipher(algorithms.ChaCha20(key, bytes(4) + iv), None)),
    "xchacha20": (32, 24, lambda key, iv: Cipher(
        algorithms.ChaCha20(hchacha20(key, iv[:16]), bytes(8) + iv[16:]), None)),
    "rc4-md5": (16, 16, None),
}


class StreamCipher:
    def __init__(self, name, password):
        if name in ("none", "dummy"):
            self.key, self.iv_size, self.factory = kdf(password, 16), 0, None
        else:
            size, self.iv_size, self.factory = STREAMS[name]
            self.key = kdf(password, size)
        self.name = name

    def stream(self, iv, encrypt):
        if self.iv_size == 0:
            return None
        if self.name == "rc4-md5":
            return Rc4Md5(self.key, iv)
        cipher = self.factory(self.key, iv)
        return cipher.encryptor() if encrypt else cipher.decryptor()

    def pack(self, payload):
        iv = os.urandom(self.iv_size)
        stream = self.stream(iv, True)
        return iv + (stream.update(payload) if stream else payload)

    def unpack(self, packet):
        if len(packet) < self.iv_size:
            raise ValueError("short packet")
        iv, body = packet[:self.iv_size], packet[self.iv_size:]
        stream = self.stream(iv, False)
        return iv, (stream.update(body) if stream else body)


class XorShift128Plus:
    def __init__(self):
        self.s = [0, 0]

    def next(self):
        x, y = self.s
        self.s[0] = y
        x ^= (x << 23) & MASK64
        x ^= y ^ (x >> 17) ^ (y >> 26)
        self.s[1] = x
        return (x + y) & MASK64

    def init_from_bin(self, data):
        self.s = list(struct.unpack("<QQ", data[:16]))

    def init_from_bin_and_length(self, data, length):
        data = struct.pack("<H", length & 0xFFFF) + bytes(data[2:16])
        self.s = list(struct.unpack("<QQ", data))
        for _ in range(4):
            self.next()


class Closed(Exception):
    pass


class Reader:
    def __init__(self, connection):
        self.connection, self.buffer = connection, bytearray()

    def fill(self):
        data = self.connection.recv(65536)
        if not data:
            raise Closed
        self.buffer += data

    def exact(self, size):
        while len(self.buffer) < size:
            self.fill()
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def until(self, marker):
        while (position := self.buffer.find(marker)) < 0:
            self.fill()
        return self.exact(position + len(marker))

    def some(self):
        if not self.buffer:
            self.fill()
        data = bytes(self.buffer)
        self.buffer.clear()
        return data


# Obfuscation, server side.

class Plain:
    def handshake(self, reader, connection, record):
        return b""

    def read(self, reader):
        return reader.some()

    def wrap(self, data):
        return data


HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Encoding: gzip\r\n"
    b"Content-Type: text/html\r\nServer: nginx\r\nVary: Accept-Encoding\r\n\r\n"
)


class HttpSimple(Plain):
    def __init__(self):
        self.responded = False

    def handshake(self, reader, connection, record):
        head = reader.until(b"\r\n\r\n").decode("latin-1")
        lines = head.split("\r\n")
        method, path, version = lines[0].split(" ")
        encoded = path[1:]
        if len(encoded) % 3 or any(encoded[index] != "%" for index in range(0, len(encoded), 3)):
            raise ValueError("head data is not percent-encoded")
        headers = [line.split(": ", 1) for line in lines[1:] if line]
        record["http"] = {
            "method": method, "version": version, "head-length": len(encoded) // 3,
            "headers": [name for name, _ in headers],
            "host": dict(headers).get("Host"),
        }
        boundary = dict(headers).get("Content-Type", "")
        if boundary:
            record["http"]["boundary"] = len(boundary.rsplit("=", 1)[-1])
        return bytes.fromhex(encoded.replace("%", ""))

    def wrap(self, data):
        if self.responded:
            return data
        self.responded = True
        return HTTP_RESPONSE + data


class RandomHead(Plain):
    def handshake(self, reader, connection, record):
        head = reader.some()
        body, checksum = head[:-4], struct.unpack("<I", head[-4:])[0]
        record["random-head"] = {"length": len(body), "checksum": checksum == 0xFFFFFFFF - crc32(body)}
        if checksum != 0xFFFFFFFF - crc32(body):
            raise ValueError("random head checksum")
        connection.sendall(os.urandom(random.randint(8, 64)))
        return b""


class TlsTicket(Plain):
    def __init__(self, key):
        self.key = key
        self.records = bytearray()

    def mac(self, data):
        return hmac_sha1(self.key + self.client_id, data)[:10]

    def handshake(self, reader, connection, record):
        header = reader.exact(5)
        if header[:3] != b"\x16\x03\x01":
            raise ValueError("client hello record")
        hello = reader.exact(struct.unpack(">H", header[3:])[0])
        if hello[:2] != b"\x01\x00" or hello[4:6] != b"\x03\x03" or hello[38] != 0x20:
            raise ValueError("client hello layout")
        self.client_id = hello[39:71]
        if self.mac(hello[6:28]) != hello[28:38]:
            raise ValueError("client hello mac")
        position = 71
        ciphers = struct.unpack(">H", hello[position:position + 2])[0]
        position += 2 + ciphers
        position += 1 + hello[position]
        extensions = hello[position + 2:position + 2 + struct.unpack(">H", hello[position:position + 2])[0]]
        kinds, sni, ticket = [], None, None
        while extensions:
            kind, size = struct.unpack(">HH", extensions[:4])
            body, extensions = extensions[4:4 + size], extensions[4 + size:]
            kinds.append(kind)
            if kind == 0:
                sni = body[5:].decode()
            elif kind == 0x23:
                ticket = size
        record["tls"] = {"sni": sni, "ticket": ticket, "extensions": kinds}
        server_random = struct.pack(">I", int(time.time())) + os.urandom(18)
        body = b"\x03\x03" + server_random + self.mac(server_random) + b"\x20" + self.client_id
        body += b"\xc0\x2f\x00\x00\x09\xff\x01\x00\x01\x00\x00\x17\x00\x00"
        hello = b"\x16\x03\x03" + struct.pack(">H", len(body) + 4) + b"\x02\x00" + struct.pack(">H", len(body)) + body
        finished = b"\x14\x03\x03\x00\x01\x01\x16\x03\x03\x00\x20" + os.urandom(22)
        reply = hello + finished
        connection.sendall(reply + self.mac(reply))
        finished = reader.exact(43)
        if finished[:11] != b"\x14\x03\x03\x00\x01\x01\x16\x03\x03\x00\x20" or self.mac(finished[:33]) != finished[33:]:
            raise ValueError("client finished")
        return b""

    def read(self, reader):
        header = reader.exact(5)
        if header[:3] != b"\x17\x03\x03":
            raise ValueError("application data record")
        return reader.exact(struct.unpack(">H", header[3:])[0])

    def wrap(self, data):
        output = bytearray()
        for start in range(0, len(data), 4096):
            chunk = data[start:start + 4096]
            output += b"\x17\x03\x03" + struct.pack(">H", len(chunk)) + chunk
        return bytes(output)


# Protocols, server side. `decode` consumes whole packets from a buffer.

def rand_prefix(size, big_endian):
    if size < 128:
        return bytes([size + 1]) + os.urandom(size)
    return b"\xff" + struct.pack(">H" if big_endian else "<H", size + 3) + os.urandom(size)


def skip_prefix(packet, big_endian):
    if packet[4] < 255:
        return 4 + packet[4]
    return 4 + struct.unpack(">H" if big_endian else "<H", packet[5:7])[0]


class Origin:
    def __init__(self, server, iv, record):
        pass

    def decode(self, buffer):
        data = bytes(buffer)
        buffer.clear()
        return data

    def encode(self, data):
        return data

    @staticmethod
    def decode_packet(server, packet, record):
        return packet

    @staticmethod
    def encode_packet(server, payload, user_key):
        return payload


class AuthSha1V4(Origin):
    def __init__(self, server, iv, record):
        self.key, self.iv, self.record, self.authenticated = server.key, iv, record, False

    def decode(self, buffer):
        output = bytearray()
        while True:
            if not self.authenticated:
                if len(buffer) < 2:
                    break
                length = struct.unpack(">H", buffer[:2])[0]
                if len(buffer) < length:
                    break
                packet = bytes(buffer[:length])
                if struct.unpack("<I", packet[2:6])[0] != crc32(packet[:2] + b"auth_sha1_v4" + self.key):
                    raise ValueError("auth crc")
                if hmac_sha1(self.iv + self.key, packet[:-10])[:10] != packet[-10:]:
                    raise ValueError("auth hmac")
                start = 6 + packet[6] if packet[6] < 255 else 6 + struct.unpack(">H", packet[7:9])[0]
                self.record["auth"] = {"rand": start - 6}
                output += packet[start + 12:-10]
                self.authenticated = True
            else:
                if len(buffer) < 4:
                    break
                length = struct.unpack(">H", buffer[:2])[0]
                if struct.unpack("<H", buffer[2:4])[0] != crc32(buffer[:2]) & 0xFFFF:
                    raise ValueError("data crc")
                if len(buffer) < length:
                    break
                packet = bytes(buffer[:length])
                if struct.unpack("<I", packet[-4:])[0] != zlib.adler32(packet[:-4]):
                    raise ValueError("data adler32")
                output += packet[skip_prefix(packet, True):-4]
            del buffer[:length]
        return bytes(output)

    def encode(self, data):
        output = bytearray()
        for start in range(0, len(data), 8100):
            chunk = data[start:start + 8100]
            prefix = rand_prefix(random.randint(0, 16), True)
            length = struct.pack(">H", 4 + len(prefix) + len(chunk) + 4)
            packet = length + struct.pack("<H", crc32(length) & 0xFFFF) + prefix + chunk
            output += packet + struct.pack("<I", zlib.adler32(packet))
        return bytes(output)


def find_user(server, uid, transform):
    password = server.users.get(struct.unpack("<I", uid)[0])
    return server.key if password is None else transform(password)


class AuthAes128(Origin):
    def __init__(self, server, iv, record, salt, mac, digest):
        self.server, self.iv, self.record = server, iv, record
        self.salt, self.mac, self.digest = salt, mac, digest
        self.user_key, self.recv_id, self.send_id = None, 1, 1

    def decode(self, buffer):
        output = bytearray()
        while True:
            if self.user_key is None:
                if len(buffer) < 31:
                    break
                mac_key = self.iv + self.server.key
                if self.mac(mac_key, buffer[:1])[:6] != buffer[1:7]:
                    raise ValueError("check head")
                if self.mac(mac_key, buffer[7:27])[:4] != buffer[27:31]:
                    raise ValueError("auth mac")
                uid = bytes(buffer[7:11])
                user_key = find_user(self.server, uid, self.digest)
                key = kdf(base64.b64encode(user_key) + self.salt.encode(), 16)
                block = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).decryptor().update(bytes(buffer[11:27]))
                stamp, client_id, connection_id, length, rand = struct.unpack("<I4sIHH", block)
                if len(buffer) < length:
                    break
                packet = bytes(buffer[:length])
                if self.mac(user_key, packet[:-4])[:4] != packet[-4:]:
                    raise ValueError("auth packet mac")
                self.user_key = user_key
                self.record["auth"] = {
                    "uid": struct.unpack("<I", uid)[0] if struct.unpack("<I", uid)[0] in self.server.users else None,
                    "client-id": client_id.hex(), "connection-id": connection_id,
                }
                output += packet[31 + rand:-4]
            else:
                if len(buffer) < 4:
                    break
                mac_key = self.user_key + struct.pack("<I", self.recv_id)
                if self.mac(mac_key, buffer[:2])[:2] != buffer[2:4]:
                    raise ValueError("length mac")
                length = struct.unpack("<H", buffer[:2])[0]
                if len(buffer) < length:
                    break
                packet = bytes(buffer[:length])
                if self.mac(mac_key, packet[:-4])[:4] != packet[-4:]:
                    raise ValueError("data mac")
                self.recv_id += 1
                output += packet[skip_prefix(packet, False):-4]
            del buffer[:length]
        return bytes(output)

    def encode(self, data):
        output = bytearray()
        for start in range(0, len(data), 8100):
            chunk = data[start:start + 8100]
            # Packets of 8192 bytes or more break the client, so long chunks get short padding.
            prefix = rand_prefix(random.randint(0, 200 if len(chunk) < 7900 else 60), False)
            mac_key = self.user_key + struct.pack("<I", self.send_id)
            self.send_id += 1
            length = struct.pack("<H", 4 + len(prefix) + len(chunk) + 4)
            packet = length + self.mac(mac_key, length)[:2] + prefix + chunk
            output += packet + self.mac(mac_key, packet)[:4]
        return bytes(output)


def aes128(salt, mac, digest):
    class Protocol(AuthAes128):
        def __init__(self, server, iv, record):
            super().__init__(server, iv, record, salt, mac, digest)

        @staticmethod
        def decode_packet(server, packet, record):
            uid = packet[-8:-4]
            user_key = find_user(server, uid, digest)
            if mac(user_key, packet[:-4])[:4] != packet[-4:]:
                raise ValueError("packet mac")
            record["uid"] = struct.unpack("<I", uid)[0] if struct.unpack("<I", uid)[0] in server.users else None
            record["user-key"] = user_key
            return packet[:-8]

        @staticmethod
        def encode_packet(server, payload, user_key):
            return payload + mac(server.key, payload)[:4]

    return Protocol


def rand_start(length, generator):
    if length == 0:
        return 0
    return (generator.next() % 8589934609) % length


class AuthChain(Origin):
    salt = "auth_chain_a"

    def __init__(self, server, iv, record):
        self.server, self.iv, self.record = server, iv, record
        self.user_key, self.recv_id, self.send_id = None, 1, 1
        self.client_random, self.server_random = XorShift128Plus(), XorShift128Plus()

    def rand_length(self, length, last_hash, generator):
        if length > 1440:
            return 0
        generator.init_from_bin_and_length(last_hash, length)
        if length > 1300:
            return generator.next() % 31
        if length > 900:
            return generator.next() % 127
        if length > 400:
            return generator.next() % 521
        return generator.next() % 1021

    def decode(self, buffer):
        output = bytearray()
        while True:
            if self.user_key is None:
                if len(buffer) < 36:
                    break
                head = bytes(buffer[:36])
                client_hash = hmac_md5(self.iv + self.server.key, head[:4])
                if client_hash[:8] != head[4:12]:
                    raise ValueError("check head")
                uid = struct.pack("<I", struct.unpack("<I", head[12:16])[0] ^ struct.unpack("<I", client_hash[8:12])[0])
                user_key = find_user(self.server, uid, lambda password: password)
                key = kdf(base64.b64encode(user_key) + self.salt.encode(), 16)
                block = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).decryptor().update(head[16:32])
                stamp, client_id, connection_id, overhead, zero = struct.unpack("<I4sIHH", block)
                self.server_hash = hmac_md5(user_key, head[12:32])
                if self.server_hash[:4] != head[32:36]:
                    raise ValueError("server hash")
                self.user_key, self.client_hash, self.overhead = user_key, client_hash, overhead
                rc4_key = kdf(base64.b64encode(user_key) + base64.b64encode(client_hash), 16)
                self.decrypter, self.encrypter = Rc4(rc4_key), Rc4(rc4_key)
                self.setup()
                self.record["auth"] = {
                    "uid": struct.unpack("<I", uid)[0] if struct.unpack("<I", uid)[0] in self.server.users else None,
                    "client-id": client_id.hex(), "connection-id": connection_id, "overhead": overhead,
                }
                del buffer[:36]
                continue
            if len(buffer) < 4:
                break
            data_length = struct.unpack("<H", buffer[:2])[0] ^ struct.unpack("<H", self.client_hash[14:16])[0]
            rand_length = self.rand_length(data_length, self.client_hash, self.client_random)
            length = data_length + rand_length
            if len(buffer) < length + 4:
                break
            mac_key = self.user_key + struct.pack("<I", self.recv_id)
            client_hash = hmac_md5(mac_key, bytes(buffer[:length + 2]))
            if client_hash[:2] != buffer[length + 2:length + 4]:
                raise ValueError("data hash")
            position = 2
            if data_length > 0 and rand_length > 0:
                position += rand_start(rand_length, self.client_random)
            output += self.decrypter.update(bytes(buffer[position:position + data_length]))
            self.client_hash = client_hash
            self.recv_id += 1
            del buffer[:length + 4]
        return bytes(output)

    def setup(self):
        pass

    def encode(self, data):
        output = bytearray()
        if self.send_id == 1:
            data = struct.pack("<H", self.overhead) + data
        for start in range(0, len(data), 2800):
            chunk = self.encrypter.update(data[start:start + 2800])
            mac_key = self.user_key + struct.pack("<I", self.send_id)
            self.send_id += 1
            length = struct.pack("<H", len(chunk) ^ struct.unpack("<H", self.server_hash[14:16])[0])
            rand_length = self.rand_length(len(chunk), self.server_hash, self.server_random)
            padding = os.urandom(rand_length)
            position = rand_start(rand_length, self.server_random) if chunk and rand_length else 0
            packet = length + padding[:position] + chunk + padding[position:]
            self.server_hash = hmac_md5(mac_key, packet)
            output += packet + self.server_hash[:2]
        return bytes(output)

    @staticmethod
    def decode_packet(server, packet, record):
        if len(packet) < 9:
            raise ValueError("short packet")
        auth = packet[-8:-5]
        md5 = hmac_md5(server.key, auth)
        uid = struct.pack("<I", struct.unpack("<I", packet[-5:-1])[0] ^ struct.unpack("<I", md5[:4])[0])
        user_key = find_user(server, uid, lambda password: password)
        if hmac_md5(user_key, packet[:-1])[:1] != packet[-1:]:
            raise ValueError("packet checksum")
        generator = XorShift128Plus()
        generator.init_from_bin(md5)
        rand_length = generator.next() % 127
        key = kdf(base64.b64encode(user_key) + base64.b64encode(md5), 16)
        record["uid"] = struct.unpack("<I", uid)[0] if struct.unpack("<I", uid)[0] in server.users else None
        record["user-key"] = user_key
        return Rc4(key).update(packet[:len(packet) - 8 - rand_length])

    @staticmethod
    def encode_packet(server, payload, user_key):
        auth = os.urandom(7)
        md5 = hmac_md5(server.key, auth)
        generator = XorShift128Plus()
        generator.init_from_bin(md5)
        rand_length = generator.next() % 127
        key = kdf(base64.b64encode(user_key) + base64.b64encode(md5), 16)
        packet = Rc4(key).update(payload) + os.urandom(rand_length) + auth
        return packet + hmac_md5(user_key, packet)[:1]


class AuthChainB(AuthChain):
    salt = "auth_chain_b"

    def setup(self):
        generator = XorShift128Plus()
        generator.init_from_bin(self.server.key)
        self.sizes = sorted(generator.next() % 2340 % 2040 % 1440 for _ in range(generator.next() % 8 + 4))
        self.sizes2 = sorted(generator.next() % 2340 % 2040 % 1440 for _ in range(generator.next() % 16 + 8))

    def rand_length(self, length, last_hash, generator):
        if length >= 1440:
            return 0
        generator.init_from_bin_and_length(last_hash, length)
        wanted = length + self.overhead
        position = next((index for index, size in enumerate(self.sizes) if size >= wanted), len(self.sizes))
        final = position + generator.next() % len(self.sizes)
        if final < len(self.sizes):
            return self.sizes[final] - wanted
        position = next((index for index, size in enumerate(self.sizes2) if size >= wanted), len(self.sizes2))
        final = position + generator.next() % len(self.sizes2)
        if final < len(self.sizes2):
            return self.sizes2[final] - wanted
        if final < position + len(self.sizes2) - 1:
            return 0
        if length > 1300:
            return generator.next() % 31
        if length > 900:
            return generator.next() % 127
        if length > 400:
            return generator.next() % 521
        return generator.next() % 1021


PROTOCOLS = {
    "origin": Origin,
    "auth_sha1_v4": AuthSha1V4,
    "auth_aes128_md5": aes128("auth_aes128_md5", hmac_md5, lambda data: hashlib.md5(data).digest()),
    "auth_aes128_sha1": aes128("auth_aes128_sha1", hmac_sha1, lambda data: hashlib.sha1(data).digest()),
    "auth_chain_a": AuthChain,
    "auth_chain_b": AuthChainB,
}


def split_address(data, hosts):
    """A SOCKS address at the start of data: ((host, port), its length) or None when incomplete."""
    if not data:
        return None
    kind = data[0] & 0x0F
    if kind == 1 and len(data) >= 7:
        return (socket.inet_ntop(socket.AF_INET, data[1:5]), struct.unpack(">H", data[5:7])[0]), 7
    if kind == 4 and len(data) >= 19:
        return (socket.inet_ntop(socket.AF_INET6, data[1:17]), struct.unpack(">H", data[17:19])[0]), 19
    if kind == 3 and len(data) >= 2 and len(data) >= 4 + data[1]:
        host = data[2:2 + data[1]].decode()
        return (hosts[host], struct.unpack(">H", data[2 + data[1]:4 + data[1]])[0]), 4 + data[1]
    if kind not in (1, 3, 4):
        raise ValueError("address type")
    return None


def socks_address(host, port):
    address = ipaddress.ip_address(host)
    kind = b"\x01" if address.version == 4 else b"\x04"
    return kind + address.packed + struct.pack(">H", port)


class SsrServer:
    def __init__(self, cipher, password, obfs="plain", protocol="origin", users=None, hosts=None):
        self.cipher = StreamCipher(cipher, password.encode())
        self.key = self.cipher.key
        self.obfs, self.protocol = obfs, PROTOCOLS[protocol]
        self.users = {uid: secret.encode() for uid, secret in (users or {}).items()}
        self.hosts = hosts or {}
        self.lock = threading.Lock()
        self.connections, self.packets = [], []

    def make_obfs(self):
        if self.obfs in ("http_simple", "http_post"):
            return HttpSimple()
        if self.obfs == "random_head":
            return RandomHead()
        if self.obfs in ("tls1.2_ticket_auth", "tls1.2_ticket_fastauth"):
            return TlsTicket(self.key)
        return Plain()

    def handle(self, connection):
        record = {"error": None}
        with self.lock:
            self.connections.append(record)
        reader, obfs = Reader(connection), self.make_obfs()
        upstream = None
        try:
            pending = bytearray(obfs.handshake(reader, connection, record))
            while len(pending) < self.cipher.iv_size:
                pending += obfs.read(reader)
            iv = bytes(pending[:self.cipher.iv_size])
            decrypter = self.cipher.stream(iv, False)
            protocol = self.protocol(self, iv, record)
            encrypted = bytearray()

            def receive(data):
                plain = decrypter.update(bytes(data)) if decrypter else bytes(data)
                encrypted.extend(plain)
                return protocol.decode(encrypted)

            plain = bytearray(receive(pending[self.cipher.iv_size:]))
            while (target := split_address(plain, self.hosts)) is None:
                plain += receive(obfs.read(reader))
            (host, port), size = target
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError("non-loopback TCP target")
            record["target"] = [host, port]
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            upstream = socket.socket(family, socket.SOCK_STREAM)
            upstream.settimeout(TIMEOUT)
            upstream.connect((host, port))
            if plain[size:]:
                upstream.sendall(plain[size:])
            write_iv = os.urandom(self.cipher.iv_size)
            encrypter = self.cipher.stream(write_iv, True)
            first = [True]

            def downstream():
                try:
                    while data := upstream.recv(65536):
                        packed = protocol.encode(data)
                        packed = encrypter.update(packed) if encrypter else packed
                        if first[0]:
                            packed, first[0] = write_iv + packed, False
                        connection.sendall(obfs.wrap(packed))
                except OSError:
                    pass
                finally:
                    try:
                        connection.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            worker = threading.Thread(target=downstream, daemon=True)
            worker.start()
            try:
                while True:
                    data = receive(obfs.read(reader))
                    if data:
                        upstream.sendall(data)
            except Closed:
                upstream.shutdown(socket.SHUT_WR)
            worker.join(TIMEOUT)
        except Closed:
            pass
        except (ValueError, KeyError, struct.error, UnicodeDecodeError, OSError, IndexError) as error:
            record["error"] = type(error).__name__ + ": " + str(error)
        finally:
            if upstream is not None:
                upstream.close()

    def serve_udp(self, sock, stop):
        relays = {}
        while not stop.is_set():
            try:
                packet, client = sock.recvfrom(65536)
            except TimeoutError:
                continue
            except OSError:
                return
            record = {}
            try:
                _, payload = self.cipher.unpack(packet)
                payload = self.protocol.decode_packet(self, payload, record)
                (host, port), size = split_address(payload, self.hosts)
                if not ipaddress.ip_address(host).is_loopback:
                    raise ValueError("non-loopback UDP target")
            except (ValueError, KeyError, TypeError, struct.error, UnicodeDecodeError, IndexError) as error:
                record["error"] = type(error).__name__
                with self.lock:
                    self.packets.append(record)
                continue
            record["target"] = [host, port]
            with self.lock:
                self.packets.append(record)
            user_key = record.get("user-key", self.key)
            relay = relays.get((client, ":" in host))
            if relay is None:
                relay = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
                relay.settimeout(0.2)
                relays[(client, ":" in host)] = relay

                def answer(relay=relay, client=client, user_key=user_key):
                    while not stop.is_set():
                        try:
                            data, source = relay.recvfrom(65536)
                        except TimeoutError:
                            continue
                        except OSError:
                            return
                        reply = self.protocol.encode_packet(self, socks_address(*source[:2]) + data, user_key)
                        try:
                            sock.sendto(self.cipher.pack(reply), client)
                        except OSError:
                            return

                threading.Thread(target=answer, daemon=True).start()
            relay.sendto(payload[size:], (host, port))
        for relay in relays.values():
            relay.close()


@contextmanager
def ssr_server(cipher, password, **options):
    """Runs a TCP and UDP SSR server on one loopback port; yields (server, port)."""
    server = SsrServer(cipher, password, **options)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(TIMEOUT)
            server.handle(self.request)

    class Tcp(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with Tcp((LOOPBACK, 0), Handler) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        port = tcp.server_address[1]
        udp.bind((LOOPBACK, port))
        udp.settimeout(0.2)
        stop = threading.Event()
        workers = [
            threading.Thread(target=tcp.serve_forever, args=(0.02,), daemon=True),
            threading.Thread(target=server.serve_udp, args=(udp, stop), daemon=True),
        ]
        for worker in workers:
            worker.start()
        try:
            yield server, port
        finally:
            stop.set()
            tcp.shutdown()
            for worker in workers:
                worker.join()
