from contextlib import contextmanager
import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
from uuid import UUID as UUIDValue

from controller_cases import LOOPBACK, TIMEOUT
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from tls_fixtures import certificate_authority, issue_certificate
from udp_cases import round_trip, udp_socket
from vless_cases import UUID
from vless_inbound_cases import request_header
from vless_xhttp_inbound_cases import HOST, PATH


@contextmanager
def request(port, method, path, headers, data=None):
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
    try:
        connection.request(method, path, body=data, headers=headers)
        yield connection.getresponse()
    finally:
        connection.close()


def post(port, path, headers, data):
    with request(port, 'POST', path, headers, data) as response:
        return [response.status, response.getheader('Cache-Control')]


def packet_requests(port, origin, results):
    header = request_header(UUIDValue(UUID), LOOPBACK, origin)
    body = b'reordered packet-up payload'
    padding = {'Host': HOST}
    def uri(session, sequence=None):
        fields = {'x_padding': 'X' * 32, 'test-session': session}
        if sequence is not None:
            fields['test-seq'] = sequence
        return PATH + '?' + urlencode(fields)
    prefix = 'vless-xhttp-upload-packets'
    results[f'{prefix}-oversize-body'] = post(port, uri('over', 0), padding, b'0' * 1025)[0]
    expect = padding | {'Content-Length': '1025', 'Expect': '100-continue'}
    with request(port, 'POST', uri('expect', 0), expect) as response:
        results[f'{prefix}-oversize-continue'] = response.status
    results[f'{prefix}-bad-seq'] = post(port, uri('bad', 'invalid'), padding, b'data')[0]
    results[f'{prefix}-empty'] = post(port, uri('reordered', 0), padding, b'')
    results[f'{prefix}-third'] = post(port, uri('reordered', 2), padding, body)[0]
    results[f'{prefix}-duplicate'] = post(port, uri('reordered', 2), padding, body.upper())[0]
    results[f'{prefix}-second'] = post(port, uri('reordered', 1), padding, header)[0]
    with request(port, 'GET', uri('reordered'), padding) as response:
        results[f'{prefix}-download'] = {
            'status': response.status, 'sse': response.getheader('Content-Type'),
            'cache': response.getheader('Cache-Control'),
            'payload': response.read(len(body) + 2).hex(),
        }

def overflow_request(port, results):
    path = PATH + 'queue-overflow'
    padding = {'Host': HOST, 'Referer': f'http://{HOST}{PATH}?x_padding=' + 'X' * 32}
    for sequence in (1, 2):
        assert post(port, f'{path}/{sequence}', padding, b'not contiguous')[0] == 200
    with request(port, 'GET', path, padding) as response:
        results['vless-xhttp-upload-packets-queue-overflow'] = {
            'status': response.status,
            'closed': response.read(1) == b'',
        }


def stream_requests(port, results):
    padding = {'Host': HOST}
    path = PATH + 'duplicate?x_padding=' + 'X' * 32
    prefix = 'vless-xhttp-upload-stream'
    with request(port, 'POST', path, padding, b'') as first:
        results[f'{prefix}-first'] = {
            'status': first.status, 'sse': first.getheader('Content-Type'),
            'cache': first.getheader('Cache-Control'),
        }
        results[f'{prefix}-duplicate'] = post(port, path, padding, b'')[0]
    referer = padding | {'Referer': f'http://{HOST}{PATH}?x_padding=' + 'X' * 32}
    with request(port, 'POST', PATH + 'keepalive', referer, b'') as response:
        results[f'{prefix}-keepalive'] = response.read(64) == b'X' * 64


def split_requests(binary, client_binary, running_service, socks_address):
    results = {}
    with (
        TemporaryDirectory() as temporary, stream_origin() as ready, stream_origin() as origin,
        udp_socket(timeout=TIMEOUT) as echo,
    ):
        directory = Path(temporary)
        ca = certificate_authority(directory)
        cert, key = issue_certificate(
            directory, ca, 'vless-xhttp-upload',
            f'subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n',
        )
        trust = {'SSL_CERT_FILE': str(ca[0])}
        upstream, proxy, mixed = available_ports(3, udp=True)
        listener = {
            'name': 'XHttpSplit', 'type': 'vless', 'listen': LOOPBACK, 'port': upstream,
            'allow-insecure': True, 'users': [{'uuid': UUID}],
        }
        base = {
            'name': 'Relay', 'type': 'vless', 'server': LOOPBACK, 'port': upstream,
            'uuid': UUID, 'network': 'xhttp', 'udp': True, 'servername': HOST,
        }
        default = {'path': PATH, 'host': HOST, 'x-padding-bytes': '32'}
        for options, observe in (
            ({'mode': 'stream-up', 'sc-stream-up-server-secs': '1'},
             lambda: stream_requests(upstream, results)),
            ({
                'mode': 'packet-up', 'session-placement': 'query', 'session-key': 'test-session',
                'seq-placement': 'query', 'seq-key': 'test-seq', 'sc-max-each-post-bytes': '1024',
            }, lambda: packet_requests(upstream, origin, results)),
            ({'mode': 'packet-up', 'sc-max-buffered-posts': '1'},
             lambda: overflow_request(upstream, results)),
        ):
            config = {
                'mixed-port': mixed,
                'listeners': [listener | {'xhttp-config': default | options}],
                'rules': ['MATCH,DIRECT'],
            }
            with running_service(binary, json.dumps(config), upstream):
                # XHTTP can accept uploads before DIRECT forwarding is ready.
                wait_for_stream(mixed, ready)
                observe()
        for mode, layout, secure in (
            ('stream-up', 'path', False),
            ('stream-up', 'cookie', True),
            ('packet-up', 'body', False),
            ('packet-up', 'header', True),
            ('packet-up', 'cookie', False),
            ('auto', 'body', True),
        ):
            options = default | {'mode': mode}
            extension = {'sc-stream-up-server-secs': '0', 'no-sse-header': layout == 'cookie'}
            if layout != 'path':
                placement = {'body': 'query', 'header': 'header', 'cookie': 'cookie'}[layout]
                options |= {'session-placement': placement, 'session-key': 'test-session'}
                if mode != 'stream-up':
                    options |= {
                        'seq-placement': placement, 'seq-key': 'test-seq',
                        'uplink-data-placement': layout, 'uplink-data-key': 'test-uplink',
                        'sc-max-each-post-bytes': '1024', 'sc-min-posts-interval-ms': '5',
                    }
            if layout in ('header', 'cookie'):
                options |= {
                    'x-padding-obfs-mode': True, 'x-padding-placement': layout,
                    'x-padding-header': 'X-Test-Padding', 'x-padding-key': 'test-padding',
                    'x-padding-method': 'tokenish' if layout == 'header' else 'repeat-x',
                }
            tls = {'certificate': cert.read_text(), 'private-key': key.read_text()} if secure else {}
            config = {
                'listeners': [listener | tls | {'xhttp-config': options | extension}],
                'rules': ['IN-NAME,XHttpSplit,DIRECT', 'MATCH,REJECT'],
            }
            with running_service(binary, json.dumps(config), upstream):
                for upload, download in (('h2', 'http/1.1'), ('http/1.1', 'h2')):
                    selected = options | {'download-settings': {'alpn': [download]}}
                    client = {
                        'mixed-port': proxy,
                        'proxies': [base | {'tls': secure, 'alpn': [upload], 'xhttp-opts': selected}],
                        'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
                    }
                    with running_service(client_binary, json.dumps(client), proxy, environment=trust), udp_socket(timeout=TIMEOUT) as sender:
                        wait_for_stream(proxy, ready)
                        prefix = f'vless-xhttp-upload-{mode}-{layout}-{upload}'
                        data = bytes(range(256)) * 16
                        results[f'{prefix}-tcp'] = stream_probe(proxy, LOOPBACK, origin, data)
                        address = socks_address(*echo.getsockname())
                        payload = f'{mode}-{layout}-{upload}'.encode()
                        try:
                            results[f'{prefix}-udp'] = bool(round_trip(sender, proxy, echo, address, address, payload))
                        except (OSError, AssertionError) as error:
                            error.add_note(f'{prefix}-udp')
                            raise
    return results


def exercise_vless_xhttp_upload(binary, reference, running_service, socks_address):
    return split_requests(binary, reference, running_service, socks_address)
