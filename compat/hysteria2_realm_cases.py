from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import time
from tempfile import TemporaryDirectory
from threading import Thread

from controller_cases import LOOPBACK, SECRET, TIMEOUT
from reload_cases import available_ports, update, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket


TOKEN = "compat-realm-token"
ADDR = ["127.0.0.1:2345", "[::1]:3456"]
FRESH = ["127.0.0.1:4567"]
PUNCH = {"addresses": ["127.0.0.1:5678"], "nonce": "01" * 16, "obfs": "23" * 32}
COOKIE = bytes.fromhex("2112a442")


@contextmanager
def realm_request(port, path, method="GET", token=TOKEN, value=None, headers=None, *, tls=None):
    headers = dict(headers or {})
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if value is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(value).encode()
    if tls is None:
        connection = http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
    else:
        connection = http.client.HTTPSConnection(LOOPBACK, port, timeout=TIMEOUT, context=tls)
    try:
        connection.request(method, path, body=body, headers=headers)
        yield connection.getresponse()
    finally:
        connection.close()


def read_response(port, *args, **kwargs):
    with realm_request(port, *args, **kwargs) as response:
        body = response.read()
        return [response.status, json.loads(body) if body else None]


def read_event(response):
    event = response.readline().decode().strip()
    data = response.readline().decode().strip()
    assert event.startswith("event: ") and data.startswith("data: "), (event, data)
    assert response.readline() == b"\n"
    return [event[7:], json.loads(data[6:])]


def register(port, realm, address=ADDR, **kwargs):
    return read_response(port, f"/v1/{realm}", "POST", value={"addresses": address}, **kwargs)


def exercise_hysteria2_realm(binary, running_service, check_config):
    results = {}
    port, controller = available_ports(2)
    base = {"name": "Signaling", "type": "hysteria2-realm", "listen": LOOPBACK, "port": port, "token": TOKEN}
    for name, options in (
        ("plain", {}), ("empty-token", {"token": ""}),
        ("invalid-pattern", {"realm-name-pattern": "["}), ("missing-port", {"port": None}),
    ):
        results[f"hysteria2-realm-config-{name}"] = check_config(binary, json.dumps({"listeners": [base | options]}))
    config = {
        "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "listeners": [base | {"max-realms": 2, "max-realms-per-ip": 1, "trusted-proxy-header": "X-Test-Client"}],
    }
    with running_service(binary, json.dumps(config), port):
        results['hysteria2-realm-path-unknown'] = read_response(port, '/other')
        results['hysteria2-realm-method-unsupported'] = read_response(port, '/v1/alpha')
        results['hysteria2-realm-invalid-name'] = register(port, 'bad.name')
        results['hysteria2-realm-invalid-token'] = register(port, 'alpha', token='incorrect')
        results['hysteria2-realm-no-address'] = register(port, 'alpha', [])
        results['hysteria2-realm-invalid-address'] = register(port, 'alpha', ['unresolved.test:443'])
        results['hysteria2-realm-too-many-addresses'] = register(port, 'alpha', ADDR * 5)
        results['hysteria2-realm-oversized-json'] = register(port, 'alpha', ['a' * 5000])
        status, alpha = register(port, 'alpha')
        assert status == 200, alpha
        session = alpha['session_id']
        results['hysteria2-realm-register'] = {'ttl': alpha['ttl'], 'session-is-hex': len(bytes.fromhex(session)) == 16}
        results['hysteria2-realm-register-duplicate'] = register(port, 'alpha')
        results['hysteria2-realm-ip-limit'] = register(port, 'beta')
        status, beta = register(port, 'beta', headers={'X-Test-Client': '203.0.113.3:1234, 192.0.2.4'})
        results['hysteria2-realm-forwarded-client'] = [status, beta.get('ttl')]
        results['hysteria2-realm-global-limit'] = register(port, 'gamma', headers={'X-Test-Client': '203.0.113.4'})
        results['hysteria2-realm-connect-missing'] = read_response(port, '/v1/missing/connect', 'POST', value=PUNCH)
        results['hysteria2-realm-connect-invalid-nonce'] = read_response(port, '/v1/alpha/connect', 'POST', value=PUNCH | {'nonce': 'bad'})
        results['hysteria2-realm-connect-invalid-obfs'] = read_response(port, '/v1/alpha/connect', 'POST', value=PUNCH | {'obfs': 'Z' * 64})
        results['hysteria2-realm-response-invalid-session'] = read_response(port, f'/v1/alpha/connects/{PUNCH["nonce"]}', 'POST', value={'addresses': FRESH})
        results['hysteria2-realm-events-invalid-session'] = read_response(port, '/v1/beta/events', token=session)
        results['hysteria2-realm-heartbeat-invalid-session'] = read_response(port, '/v1/beta/heartbeat', 'POST', token=session)
        with realm_request(port, '/v1/alpha/events', token=session) as events, ThreadPoolExecutor(max_workers=2) as pool:
            results['hysteria2-realm-events'] = [events.status, events.getheader('Content-Type'), events.getheader('Cache-Control')]
            assert events.status == 200
            results['hysteria2-realm-heartbeat'] = read_response(port, '/v1/alpha/heartbeat', 'POST', token=session)
            results['hysteria2-realm-heartbeat-event'] = read_event(events)
            pending = pool.submit(read_response, port, '/v1/alpha/connect', 'POST', value=PUNCH)
            results['hysteria2-realm-punch-event'] = read_event(events)
            results['hysteria2-realm-punch-duplicate'] = read_response(port, '/v1/alpha/connect', 'POST', value=PUNCH)
            path = f'/v1/alpha/connects/{PUNCH["nonce"]}'
            results['hysteria2-realm-punch-respond'] = read_response(port, path, 'POST', token=session, value={'addresses': FRESH})
            results['hysteria2-realm-punch-complete'] = pending.result(timeout=TIMEOUT)
            results['hysteria2-realm-punch-finished'] = read_response(port, path, 'POST', token=session, value={'addresses': FRESH})
            results['hysteria2-realm-delete-wrong-token'] = read_response(port, '/v1/alpha', 'DELETE')
            waiting = pool.submit(read_response, port, '/v1/alpha/connect', 'POST', value=PUNCH)
            results['hysteria2-realm-punch-before-delete'] = read_event(events)[0]
            results['hysteria2-realm-delete'] = read_response(port, '/v1/alpha', 'DELETE', token=session)
            results['hysteria2-realm-punch-after-delete'] = waiting.result(timeout=TIMEOUT)
            results['hysteria2-realm-events-closed'] = not events.readline()
        status, registered = register(port, 'alpha')
        results['hysteria2-realm-register-after-delete'] = status
        session = registered['session_id']
        wait_for_controller(controller)
        changed = config | {'log-level': 'debug'}
        results['hysteria2-realm-reload-same'] = update(controller, payload=json.dumps(changed))['status']
        results['hysteria2-realm-reload-session'] = read_response(port, '/v1/alpha/heartbeat', 'POST', token=session)
        changed['listeners'] = [config['listeners'][0] | {'token': 'changed-token'}]
        results['hysteria2-realm-reload-changed'] = update(controller, payload=json.dumps(changed))['status']
        results['hysteria2-realm-reload-session-replaced'] = read_response(port, '/v1/alpha/heartbeat', 'POST', token=session)
        results['hysteria2-realm-reload-new-token'] = register(port, 'alpha', token='changed-token')[0]
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(directory, ca, 'realm-tls', 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
        config = {'listeners': [base | {'certificate': cert.read_text(), 'private-key': key.read_text()}]}
        context = ssl.create_default_context(cafile=str(ca[0]))
        with running_service(binary, json.dumps(config), port):
            status, response = register(port, 'tls', tls=context)
            results['hysteria2-realm-listener-tls'] = [status, response.get('ttl')]
    return results


class STUN(socketserver.BaseRequestHandler):
    def handle(self):
        packet, transport = self.request
        if len(packet) < 20 or packet[:2] != b'\x00\x01' or packet[4:8] != COOKIE:
            return
        if self.server.drop_first and self.client_address not in self.server.requests:
            self.server.requests.add(self.client_address)
            return
        ipv6 = transport.family == socket.AF_INET6
        address = socket.inet_pton(transport.family, self.client_address[0])
        key = packet[4:20] if ipv6 else COOKIE
        mapped = bytes(byte ^ mask for byte, mask in zip(address, key))
        value = bytes([0, 2 if ipv6 else 1]) + struct.pack('!H', self.client_address[1] ^ 0x2112) + mapped
        attr = struct.pack('!HH', 0x20, len(value)) + value
        packet = struct.pack('!HH', 0x101, len(attr)) + packet[4:20] + attr
        transport.sendto(packet, self.client_address)
        self.server.peers.add(self.client_address)


@contextmanager
def stun_server(host=LOOPBACK, *, drop_first=False):
    class Server(socketserver.UDPServer):
        address_family = socket.AF_INET6 if ':' in host else socket.AF_INET

    with Server((host, 0), STUN) as server:
        server.drop_first = drop_first
        server.requests = set()
        server.peers = set()
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def exercise_hysteria2_realm_interop(candidate, reference, running_service, socks_address):
    with (
        TemporaryDirectory() as temporary, stun_server() as stun,
        stream_origin() as ready, stream_origin() as origin,
        udp_socket(timeout=TIMEOUT) as echo, udp_socket(timeout=TIMEOUT) as sender,
    ):
        directory = Path(temporary)
        signaling, backend, backend_ready, proxy = available_ports(4)
        cert, key = issue_certificate(
            directory, certificate_authority(directory), 'realm-tunnel',
            'subjectAltName=DNS:realm-tunnel.test\nextendedKeyUsage=serverAuth\n',
        )
        realm = {
            'enable': True, 'token': TOKEN, 'realm-id': 'loopback',
            'server-url': f'http://{LOOPBACK}:{signaling}',
            'stun-servers': [f'{LOOPBACK}:{stun.server_address[1]}'],
        }
        signaling_config = {'listeners': [{
            'name': 'Signaling', 'type': 'hysteria2-realm', 'listen': LOOPBACK,
            'port': signaling, 'token': TOKEN,
        }]}
        backend_config = {'mixed-port': backend_ready, 'listeners': [{
            'name': 'Backend', 'type': 'hysteria2', 'listen': LOOPBACK, 'port': backend,
            'certificate': cert.read_text(), 'private-key': key.read_text(),
            'users': {'fixture': 'data-plane-password'}, 'realm-opts': realm,
        }], 'rules': ['MATCH,DIRECT']}
        client_config = {'mixed-port': proxy, 'proxies': [{
            'name': 'Relay', 'type': 'hysteria2', 'server': LOOPBACK, 'port': backend,
            'sni': 'realm-tunnel.test', 'skip-cert-verify': True,
            'password': 'data-plane-password', 'realm-opts': realm, 'ip-version': 'ipv4',
        }], 'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay']}
        with (
            running_service(candidate, json.dumps(signaling_config), signaling),
            running_service(reference, json.dumps(backend_config), backend_ready) as backend_directory,
            running_service(reference, json.dumps(client_config), proxy),
        ):
            wait_for_stream(proxy, ready)
            deadline = time.monotonic() + TIMEOUT
            log = backend_directory / 'proxy.log'
            while 're-registered with control' not in log.read_text() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert 're-registered with control' in log.read_text(), log.read_text()
            tcp = stream_probe(proxy, LOOPBACK, origin, b'realm TCP')
            address = socks_address(*echo.getsockname())
            udp = bool(round_trip(sender, proxy, echo, address, address, b'realm UDP'))
            return {
                'hysteria2-realm-signaling-interop-tcp': tcp,
                'hysteria2-realm-signaling-interop-udp': udp,
                'hysteria2-realm-signaling-interop-stun': len(stun.peers) >= 2,
            }
