from contextlib import contextmanager
import json
from pathlib import Path
import socket
import ssl
import struct
import tempfile

from anytls_cases import PASSWORD, rejects, wire_server
from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket, wait_for_udp


SERVER_NAME = "anytls-fingerprint.test"
TARGET_NAME = "anytls-target.invalid"
CHROME = ("chrome", "chrome120")
FINGERPRINTS = (*CHROME, "firefox", "firefox120", "safari", "safari16", "ios", "edge", "qq")
RANDOM_PROFILES = ("chrome", "firefox", "safari", "ios")


def grease(value):
    return value >> 8 == value & 255 and value & 15 == 10


def normalize(value):
    return "grease" if grease(value) else value


def words(data):
    return [normalize(value) for (value,) in struct.iter_unpack("!H", data)]


def read_hello(upstream):
    connection, _ = upstream.accept()
    with connection, connection.makefile("rb") as stream:
        connection.settimeout(TIMEOUT)
        return read_hello_message(stream)


def read_hello_message(stream, *, retry=False):
    data = bytearray()
    while len(data) < 4 or len(data) < 4 + int.from_bytes(data[1:4], "big"):
        header = stream.read(5)
        if len(header) != 5:
            raise ValueError("expected a TLS record header")
        payload = stream.read(int.from_bytes(header[3:5], "big"))
        if retry and header[0] == 20 and payload == b"\x01":
            continue
        if header[0] != 22 or len(payload) != int.from_bytes(header[3:5], "big"):
            raise ValueError("expected a complete TLS handshake record")
        data.extend(payload)
    if data[0] != 1:
        raise ValueError("expected a TLS ClientHello")
    return data


def observe_hello(upstream, *, ordered=False, ech_id=None):
    hello = read_hello(upstream)
    session_length = hello[38]
    offset = 39 + session_length
    length = int.from_bytes(hello[offset:offset + 2], "big")
    ciphers = words(hello[offset + 2:offset + 2 + length])
    offset += 2 + length
    offset += 1 + hello[offset]
    end = 2 + offset + int.from_bytes(hello[offset:offset + 2], "big")
    offset += 2
    extensions = {}
    grease_extensions = []
    extension_order = []
    while offset < end:
        extension, length = struct.unpack_from("!HH", hello, offset)
        payload = hello[offset + 4:offset + 4 + length]
        if extension == 21:
            if any(payload) or offset + 4 + length != end or not 512 <= len(hello) <= 516:
                raise ValueError("unexpected ClientHello padding")
        elif grease(extension):
            extension_order.append("grease")
            grease_extensions.append(length)
        else:
            extension_order.append(extension)
            extensions[extension] = payload
        offset += 4 + length
    shares = []
    share_data = extensions[51]
    offset = 2
    while offset < len(share_data):
        group, length = struct.unpack_from("!HH", share_data, offset)
        shares.append([normalize(group), length])
        offset += 4 + length
    ech = extensions.get(65037, b"")
    enc_length = int.from_bytes(ech[6:8], "big")
    encrypted_length_offset = 8 + enc_length
    encrypted_length = int.from_bytes(ech[encrypted_length_offset:encrypted_length_offset + 2], "big")
    result = {
        "session-length": session_length,
        "cipher-suites": ciphers,
        "extensions": sorted(extensions),
        "grease-extension-positions": [
            index for index, extension in enumerate(extension_order) if extension == "grease"
        ],
        "grease-extension-lengths": grease_extensions,
        "sni": extensions[0][5:].decode(),
        "groups": words(extensions[10][2:]),
        "key-shares": shares,
        "versions": words(extensions[43][1:]),
        "signature-algorithms": words(extensions[13][2:]),
        "alpn": extensions.get(16, b"").hex(),
        "alps": extensions.get(17613, extensions.get(17513, b"")).hex(),
        "cert-compression": words(extensions.get(27, b"")[1:]),
        "ech-grease": (
            ech[:5] in (b"\x00\x00\x01\x00\x01", b"\x00\x00\x01\x00\x03")
            and enc_length == 32
            and encrypted_length in (144, 176, 208, 239, 240)
            and len(ech) == encrypted_length_offset + 2 + encrypted_length
        ),
    }
    if ordered:
        result["extension-order"] = extension_order
    if ech_id is not None:
        result["ech-encrypted"] = (
            len(ech) >= 8
            and ech[:5] == b"\x00\x00\x01\x00\x01"
            and ech[5] == ech_id
            and enc_length == 32
            and encrypted_length > 16
            and len(ech) == encrypted_length_offset + 2 + encrypted_length
        )
    for code, name in ((28, "record-size-limit"), (34, "delegated-credentials")):
        if code in extensions:
            result[name] = extensions[code].hex()
    return result


@contextmanager
def start_hello(proxy, socks_address):
    with socket.create_connection((LOOPBACK, proxy), TIMEOUT) as client, client.makefile("rb") as stream:
        client.sendall(b"\x05\x01\x00")
        if stream.read(2) != b"\x05\x00":
            raise ValueError("SOCKS5 did not accept no authentication")
        client.sendall(b"\x05\x01\x00" + socks_address(LOOPBACK, 443) + b"fingerprint")
        yield


def request_hello(wire, proxy, socks_address, *, ordered, ech_id=None):
    with start_hello(proxy, socks_address):
        return observe_hello(wire, ordered=ordered, ech_id=ech_id)


def exercise_anytls_fingerprints(binary, reference, running_service, check_config, socks_address):
    results = {}
    with (
        tempfile.TemporaryDirectory() as temporary, stream_origin() as origin,
        stream_origin() as ready, udp_socket() as receiver, udp_socket() as sender,
    ):
        directory = Path(temporary)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "anytls-fingerprint",
            f"subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n",
        )
        upstream, proxy = available_ports(2, udp=True)
        server_config = {
            "log-level": "debug",
            "listeners": [{
                "name": "server", "type": "anytls", "listen": LOOPBACK, "port": upstream,
                "users": {"test": PASSWORD}, "certificate": certificate.read_text(),
                "private-key": key.read_text(),
            }],
            "hosts": {TARGET_NAME: LOOPBACK},
            "rules": ["MATCH,DIRECT"],
        }
        outbound = {
            "name": "Relay", "type": "anytls", "server": LOOPBACK, "port": upstream,
            "password": PASSWORD, "sni": SERVER_NAME, "udp": True,
        }
        environment = {"SSL_CERT_FILE": str(authority[0])}
        with running_service(reference, json.dumps(server_config), upstream):
            for name in (*FINGERPRINTS, "random", "none", "unrecognized"):
                prefix = f"anytls-fingerprint-{name}"
                node = outbound | {"client-fingerprint": name}
                results[f"{prefix}-config"] = check_config(
                    binary, json.dumps({"proxies": [node]}),
                )
                configuration = {
                    "mixed-port": proxy,
                    "log-level": "debug",
                    "proxies": [node, node | {"name": "WrongSNI", "sni": "wrong.invalid"}],
                    "rules": [
                        f"DST-PORT,{ready},DIRECT",
                        "DOMAIN,wrong.invalid,WrongSNI",
                        "MATCH,Relay",
                    ],
                }
                if name in (*FINGERPRINTS, "random"):
                    with socket.create_server((LOOPBACK, 0)) as wire:
                        wire.settimeout(TIMEOUT)
                        wire_node = node | {"port": wire.getsockname()[1], "alpn": ["custom-alpn"]}
                        wire_config = configuration | {
                            "proxies": [wire_node], "rules": [f"DST-PORT,{ready},DIRECT", "MATCH,Relay"],
                        }
                        with running_service(binary, json.dumps(wire_config), proxy):
                            wait_for_stream(proxy, ready)
                            hello = request_hello(
                                wire, proxy, socks_address, ordered=name not in (*CHROME, "random"),
                            )
                            if name == "random":
                                second = request_hello(wire, proxy, socks_address, ordered=False)
                                profiles = [{
                                    key: value for key, value in
                                    results[f"anytls-fingerprint-{profile}-hello"].items()
                                    if key != "extension-order"
                                } for profile in RANDOM_PROFILES]
                                results[f"{prefix}-stable-profile"] = hello == second and hello in profiles
                            else:
                                results[f"{prefix}-hello"] = hello
                with running_service(binary, json.dumps(configuration), proxy, environment=environment):
                    wait_for_stream(proxy, ready)
                    results[f"{prefix}-tcp"] = stream_probe(proxy, TARGET_NAME, origin, b"fingerprint")
                    if not results[f"{prefix}-tcp"]:
                        raise AssertionError(f"AnyTLS {name} failed to relay TCP")
                    results[f"{prefix}-wrong-sni"] = rejects(proxy, "wrong.invalid", origin)
                    if name in FINGERPRINTS:
                        results[f"{prefix}-large-stream"] = stream_probe(
                            proxy, TARGET_NAME, origin, bytes(range(256)) * 512,
                        )
                        address = socks_address(*receiver.getsockname())
                        wait_for_udp(sender, proxy, receiver, address)
                        results[f"{prefix}-udp"] = True
                if name in FINGERPRINTS:
                    for label, version, curve in (
                        ("tls12", ssl.TLSVersion.TLSv1_2, None),
                        ("tls13-retry", ssl.TLSVersion.TLSv1_3, "secp384r1"),
                    ):
                        with wire_server(certificate, key, version=version, curve=curve) as tls_origin:
                            node = node | {"port": tls_origin.server_address[1]}
                            config = configuration | {"proxies": [node], "rules": [
                                f"DST-PORT,{ready},DIRECT", "MATCH,Relay",
                            ]}
                            with running_service(binary, json.dumps(config), proxy, environment=environment):
                                wait_for_stream(proxy, ready)
                                results[f"{prefix}-{label}"] = stream_probe(
                                    proxy, TARGET_NAME, origin, b"fingerprint",
                                )
    return results
