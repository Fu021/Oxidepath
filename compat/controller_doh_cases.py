import base64
from http.client import HTTPResponse
import json
from pathlib import Path
import signal
import socket
import struct

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from dns_cases import decode_dns_reply, dns_upstream, upstream_response, wire_name
from reload_cases import available_ports, wait_for_controller
from controller_unix_cases import wait_unix
from signal_reload_cases import wait_for


CONTENT_TYPE = 'application/dns-message'
IDENTIFIER = 0x468A


def query(name, qtype=1, edns=False):
    packet = struct.pack('!6H', IDENTIFIER, 0x0100, 1, 0, 0, edns)
    packet += wire_name(name) + struct.pack('!HH', qtype, 1)
    if edns:
        packet += b'\0' + struct.pack('!HHIH', 41, 1500, 0x8000, 0)
    return packet


def encoded_query(packet):
    return base64.urlsafe_b64encode(packet).decode().rstrip('=')


def exchange(endpoint, path, method='GET', body=None, headers=None):
    if isinstance(endpoint, Path):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        address = str(endpoint)
    else:
        client = socket.socket()
        address = (LOOPBACK, endpoint)
    with client:
        client.settimeout(TIMEOUT)
        client.connect(address)
        headers = headers or {}
        lines = [f'{method} {path} HTTP/1.1', 'Host: localhost', 'Connection: close']
        lines.extend(f'{key}: {value}' for key, value in headers.items())
        if body is not None:
            lines.append(f'Content-Length: {len(body)}')
        client.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode() + (body or b''))
        with HTTPResponse(client) as response:
            response.begin()
            return response.status, response.getheader('Content-Type'), response.read()


def outcome(result, name=None, kind='A', edns=False, *, cached=False):
    status, content_type, content = result
    if content_type != CONTENT_TYPE:
        return [status, content_type, content.decode(errors='replace')]
    dns = decode_dns_reply(content, name, kind, IDENTIFIER, edns=edns)
    if cached:
        for answer in dns['answers']:
            answer[3] = 115 <= answer[3] <= 120
    return [status, content_type, dns]


def large_response(packet, queries, protocol):
    if packet[12:].startswith(wire_name('many.test.')):
        records = b''.join(
            b'\xc0\x0c' + struct.pack('!HHIH4B', 1, 1, 120, 4, 203, 0, 113, index)
            for index in range(1, 101)
        )
        flags = 0x8180
        question = wire_name('many.test.') + struct.pack('!HH', 1, 1)
        header = struct.pack('!5H', flags, 1, 100, 0, 0)
        return packet[:2] + header + question + records
    return upstream_response(packet, queries, protocol)


def exercise_controller_doh(binary, running_process):
    results = {}
    mixed, api = available_ports(2)
    config = {
        'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}',
        'external-controller-unix': 'api.sock', 'external-doh-server': '/resolve',
        'secret': SECRET,
    }
    with running_process(binary, json.dumps(config), mixed):
        wait_for_controller(api)
        results['disabled'] = outcome(exchange(api, '/resolve'))
    with dns_upstream(large_response) as upstream:
        config['dns'] = {
            'enable': True, 'ipv6': True, 'enhanced-mode': 'redir-host',
            'nameserver': [f'udp://{LOOPBACK}:{upstream.server_address[1]}'],
        }
        with running_process(binary, json.dumps(config), mixed) as (directory, process):
            wait_for_controller(api)
            unix = directory / 'api.sock'
            wait_unix(unix)
            name = 'forward.test.'
            packet = query(name)
            valid = encoded_query(packet)
            ipv6 = query(name, 28, edns=True)
            results['get'] = outcome(exchange(api, f'/resolve?dns={valid}'), name)
            for label, first in (
                ('bad-escape', 'dns=%zz'), ('truncated', 'dns=%'),
                ('semicolon', 'dns=x;y'), ('escaped-semi', 'dns=x%3By'),
                ('empty', 'dns='), ('bad-other', 'src=%zz'), ('duplicate', 'd%6Es=' + valid),
            ):
                results['query-' + label] = outcome(exchange(api, f'/resolve?{first}&dns={valid}'), name, cached=True)
            results['trailing-slash'] = outcome(exchange(api, f'/resolve/?dns={valid}'), name, cached=True)
            results['subroute'] = outcome(exchange(api, f'/resolve/internal?dns={valid}'), name, cached=True)
            results['unix'] = outcome(exchange(unix, f'/resolve?dns={valid}'), name, cached=True)
            results['wrong-bearer'] = outcome(exchange(api, f'/resolve?dns={valid}', headers={
                'Authorization': 'Bearer wrong',
            }), name, cached=True)
            results['post'] = outcome(exchange(api, '/resolve', 'POST', ipv6, {
                'Content-Type': CONTENT_TYPE,
            }), name, 'AAAA', edns=True)
            negative = 'nonexistent.test.'
            results['nxdomain'] = outcome(exchange(api, f'/resolve?dns={encoded_query(query(negative))}'), negative)
            large = 'many.test.'
            for edns in (False, True):
                packet = query(large, edns=edns)
                result = exchange(api, f'/resolve?dns={encoded_query(packet)}')
                status, media, dns = outcome(result, large, edns=edns)
                answers = dns['answers']
                results[f'large-{"edns" if edns else "default"}'] = [
                    status, media, dns['flags'], len(answers), len(result[2]),
                    answers[-1][-1] if answers else None, dns.get('edns'),
                ]
            packet = query('forward.test.')
            for label, request_packet in (
                ('no-questions', struct.pack('!6H', IDENTIFIER, 0x0100, 0, 0, 0, 0)),
                ('request-is-response', packet[:2] + b'\x81\x00' + packet[4:]),
                ('unsupported-opcode', packet[:2] + b'\x09\x00' + packet[4:]),
                ('multiple-questions', packet[:4] + b'\0\x02' + packet[6:] + query(negative)[12:]),
                ('truncated-question', packet[:-4]),
            ):
                status, media, response = exchange(api, f'/resolve?dns={encoded_query(request_packet)}')
                if label in ('request-is-response', 'unsupported-opcode', 'multiple-questions'):
                    results[label] = outcome((status, media, response), 'forward.test.', cached=True)
                else:
                    results[label] = [status, media, response.hex() if media == CONTENT_TYPE else response.decode()]
            for name, path, method, content_type, body in (
                ('method', '/resolve', 'PUT', None, None),
                ('missing-parameter', '/resolve', 'GET', None, None),
                ('invalid-base64', '/resolve?dns=%24', 'GET', None, None),
                ('padded-base64', f'/resolve?dns={valid}=', 'GET', None, None),
                ('malformed-request', '/resolve?dns=AAAA', 'GET', None, None),
                ('wrong-content-type', '/resolve', 'POST', 'application/octet-stream', packet),
                ('content-type-parameters', '/resolve', 'POST', CONTENT_TYPE + '; charset=binary', packet),
                ('empty-post', '/resolve', 'POST', CONTENT_TYPE, b''),
                ('nonmatching-route', f'/resolver?dns={valid}', 'GET', None, None),
            ):
                headers = {'Content-Type': content_type} if content_type else {}
                results[name] = outcome(exchange(api, path, method, body, headers))
            replacement = config | {'external-doh-server': '/moved'}
            payload = {'payload': json.dumps(replacement)}
            results['rest-reload'] = request(api, '/configs?force=true', 'PUT', value=payload)['status']
            results['rest-keeps-path'] = outcome(exchange(api, f'/resolve?dns={valid}'), 'forward.test.')
            results['rest-ignores-new-path'] = outcome(exchange(api, f'/moved?dns={valid}'))
            (directory / 'config.yaml').write_text(payload['payload'], encoding='utf-8')
            process.send_signal(signal.SIGHUP)
            results['sighup-path'] = wait_for(lambda: exchange(api, f'/moved?dns={valid}')[0], 200)
            results['sighup-old-path-not-found'] = outcome(exchange(api, f'/resolve?dns={valid}'))
    for path in ('', 'resolve'):
        config['external-doh-server'] = path
        with running_process(binary, json.dumps(config), mixed):
            wait_for_controller(api)
            label = 'disabled-route' if not path else 'relative-route'
            results[label] = outcome(exchange(api, '/resolve'))
    return {f'controller-doh-{key}': value for key, value in results.items()}
