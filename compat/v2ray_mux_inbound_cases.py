from contextlib import contextmanager
import errno
import ipaddress
import json
import select
import socket
import ssl
import struct
import subprocess
import time
from socketserver import BaseRequestHandler
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID as UUIDValue

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import udp_socket
from vless_cases import UUID
from vless_udp_inbound_cases import frame


NAME = 'mux-inbound.test'
MUX_REQUEST = b'\x00' + UUIDValue(UUID).bytes + b'\x00\x03'


class ClosingOrigin(BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'one response then close')
        self.request.shutdown(socket.SHUT_WR)


def address(host, port):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        data = host.encode()
        return struct.pack('!HBB', port, 2, len(data)) + data
    return struct.pack('!HB', port, 1 if ip.version == 4 else 3) + ip.packed


def mux(session, status, *, target=None, network=1, payload=None, error=False):
    flags = (payload is not None) | (2 if error else 0)
    fields = struct.pack('!HBB', session, status, flags)
    if target is not None:
        fields += bytes([network]) + address(*target)
    return frame(fields) + (b'' if payload is None else frame(payload))


def read_mux(stream):
    header_size = stream.read(2)
    if not header_size:
        return None
    header = stream.read(int.from_bytes(header_size))
    session, status, flags = struct.unpack('!HBB', header[:4])
    data = stream.read(int.from_bytes(stream.read(2))) if flags & 1 else b''
    return session, status, flags, header[4:], data


@contextmanager
def vless_client(port, authority):
    tls = ssl.create_default_context(cafile=str(authority)) if authority is not None else None
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as raw:
        stream = tls.wrap_socket(raw, server_hostname=NAME) if tls is not None else raw
        with stream, stream.makefile('rb') as reader:
            stream.sendall(MUX_REQUEST)
            yield stream, reader


@contextmanager
def vmess_client(fixture, port, authority):
    arguments = [
        fixture, 'vmess-mux', f'{LOOPBACK}:{port}', UUID,
        'aes-128-gcm' if authority is not None else 'none',
    ]
    if authority is not None:
        arguments.extend([authority, NAME])
    with subprocess.Popen(arguments, stdout=subprocess.PIPE) as process:
        try:
            readable, _, _ = select.select([process.stdout], [], [], TIMEOUT)
            if not readable:
                raise TimeoutError('VMess Mux fixture did not start')
            bound_port = int(process.stdout.readline())
            with (
                socket.create_connection((LOOPBACK, bound_port), TIMEOUT) as client,
                client.makefile('rb') as reader,
            ):
                yield client, reader
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=TIMEOUT)


def xudp_sessions(port, authority, protocol, connect, client, stream, origin):
    target = origin.getsockname()
    identifier = b'\x01\x02\x03\x04\x05\x06\x07\x08'
    header = b'\x00\x00\x01\x01\x02' + address(*target) + identifier

    def start(uplink, payload):
        uplink.sendall(frame(header) + frame(payload))
        data, peer = origin.recvfrom(65535)
        assert data == payload, data
        return peer

    def answer(reader, peer, payload, *, new=False):
        origin.sendto(payload, peer)
        if new and protocol == 'vless':
            assert reader.read(2) == b'\x00\x00'
        result = read_mux(reader)
        assert result == (0, 2, 1, b'\x02' + address(*target), payload), result

    source = start(client, b'first')
    with connect(port, authority) as (other, reader):
        second = start(other, b'second')
        answer(reader, second, b'for second', new=True)
        answer(stream, source, b'late first')
    client.sendall(mux(0, 2, payload=b'again'))
    data, kept = origin.recvfrom(65535)
    assert data == b'again', data
    answer(stream, kept, b'after second closed')
    # Reserve the closed connection's UDP port before reconnecting. Otherwise
    # the kernel may choose the same ephemeral port again for a new socket.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as previous:
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                previous.bind(second)
                break
            except OSError as error:
                if error.errno != errno.EADDRINUSE or time.monotonic() >= deadline:
                    raise
                # A late reply also makes the reference discard its closed write-back target.
                origin.sendto(b"late for closed", second)
                time.sleep(0.02)
        with connect(port, authority) as (other, reader):
            third = start(other, b'third')
            answer(reader, third, b'for third', new=True)
    return {'independent': second != source, 'retained': kept == source, 'fresh': third not in (source, second)}


def exercise_vless_mux_inbound(binary, running_service):
    return exercise_mux(binary, running_service, 'vless', vless_client)


def exercise_vmess_mux_inbound(binary, running_service, fixture):
    return exercise_mux(
        binary, running_service, 'vmess',
        lambda port, authority: vmess_client(fixture, port, authority),
    )


def exercise_mux(binary, running_service, protocol, connect):
    results = {}
    with (
        TemporaryDirectory() as temporary, stream_origin() as first,
        stream_origin() as second, stream_origin(handler=ClosingOrigin) as closing,
        udp_socket(timeout=TIMEOUT) as first_udp,
        udp_socket('::1', timeout=TIMEOUT) as second_udp,
    ):
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, f'{protocol}-mux-inbound',
            f'subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n',
        )
        port, = available_ports(1)
        listener = {
            'type': protocol, 'name': 'Mux', 'listen': LOOPBACK, 'port': port,
            'users': [{'uuid': UUID, 'username': 'mux user'}],
            'allow-insecure': True,
        }
        for label, security in (
            ('clear', {}), ('tls', {'certificate': cert.read_text(), 'private-key': key.read_text()}),
        ):
            authority = ca[0] if label == 'tls' else None
            config = {
                'listeners': [listener | security],
                'rules': ['IN-NAME,Mux,DIRECT', 'MATCH,REJECT'],
                'hosts': {'second-mux.invalid': LOOPBACK},
            }
            prefix = f'{protocol}-inbound-mux-{label}'
            with running_service(binary, json.dumps(config), port), connect(port, authority) as (client, stream):
                for session, target, payload in (
                    (113, (LOOPBACK, first), b'first TCP'),
                    (127, ('second-mux.invalid', second), b'second TCP'),
                ):
                    client.sendall(mux(session, 1, target=target) + mux(session, 2, payload=payload))
                    if protocol == 'vless' and session == 113:
                        results[f'{prefix}-reply-prefix'] = stream.read(2).hex()
                    identifier, status, flags, target, data = read_mux(stream)
                    assert identifier == session, (identifier, session)
                    results[f'{prefix}-tcp-{session}'] = [status, flags, target.hex(), data.hex()]
                client.sendall(mux(113, 2, payload=b'first stream remains open'))
                assert read_mux(stream) == (113, 2, 1, b'', b'first stream remains open')
                client.sendall(mux(281, 1, target=first_udp.getsockname(), network=2, payload=b'UDP first'))
                data, peer = first_udp.recvfrom(65535)
                first_udp.sendto(b'echo-' + data, peer)
                identifier, status, flags, source, data = read_mux(stream)
                results[f'{prefix}-udp-start'] = [
                    identifier, status, flags, source == b'\x02' + address(*first_udp.getsockname()), data.hex(),
                ]
                client.sendall(mux(281, 2, payload=b'no address'))
                data, repeated_peer = first_udp.recvfrom(65535)
                first_udp.sendto(b'echo-' + data, repeated_peer)
                result = read_mux(stream)
                results[f'{prefix}-udp-inherited'] = [
                    repeated_peer == peer, result[0], result[4].hex(),
                ]
                client.sendall(mux(281, 2, target=second_udp.getsockname()[:2], network=2, payload=b'UDP other address'))
                data, other_peer = second_udp.recvfrom(65535)
                second_udp.sendto(b'echo-' + data, other_peer)
                result = read_mux(stream)
                results[f'{prefix}-udp-ipv6'] = [
                    result[0], result[3] == b'\x02' + address(*second_udp.getsockname()[:2]), result[4].hex(),
                ]
                client.sendall(mux(282, 1, target=first_udp.getsockname(), network=2, payload=b'separate UDP'))
                data, second_peer = first_udp.recvfrom(65535)
                first_udp.sendto(b'echo-' + data, second_peer)
                result = read_mux(stream)
                results[f'{prefix}-udp-independent'] = [
                    result[0], second_peer != peer, result[4].hex(),
                ]
                results[f'{prefix}-xudp-sessions'] = xudp_sessions(
                    port, authority, protocol, connect, client, stream, first_udp,
                )
                client.sendall(mux(57487, 2, payload=b'unknown stream') + mux(0, 4))
                result = read_mux(stream)
                results[f'{prefix}-unknown-stream'] = list(result[:3])
                client.sendall(mux(113, 3) + mux(127, 2, payload=b'still active'))
                result = read_mux(stream)
                results[f'{prefix}-tcp-sibling-survives'] = [result[0], result[4].hex()]
                client.sendall(mux(365, 1, target=(LOOPBACK, closing)))
                result = read_mux(stream)
                results[f'{prefix}-remote-data'] = [result[0], result[4].hex()]
                client.settimeout(1)
                try:
                    result = read_mux(stream)
                except TimeoutError:
                    result = None
                results[f'{prefix}-remote-end'] = None if result is None else list(result[:3])
    return results
