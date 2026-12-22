import base64
from http.client import HTTPConnection, IncompleteRead
import json
import re
import socket
import ssl

from controller_cases import AUTH, LOOPBACK, SECRET, TIMEOUT, request
from controller_tls_cases import h2_json, wait_for_tls
from controller_unix_cases import request_unix, wait_unix
from reload_cases import available_ports, is_closed
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from signal_reload_cases import wait_for


def restart(port, path):
    connection = HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
    try:
        connection.request('POST', path, headers=AUTH)
        response = connection.getresponse()
        try:
            content = response.read()
        except IncompleteRead as error:
            content = error.partial
        return [response.status, json.loads(content)]
    finally:
        connection.close()


RESTART_LOG = re.compile(r'level=(\w+) msg="((?:restarting|Mihomo shutting|Oxidepath shutting)(?:[^"\\]|\\.)*)"')


def restart_log(directory):
    """重启前的退出提示与 `restarting` 日志，程序路径、配置目录与程序名归一化。"""
    text = (directory / 'proxy.log').read_text(encoding='utf-8', errors='replace')
    lines = []
    for level, message in RESTART_LOG.findall(text):
        message = json.loads(f'"{message}"').replace(str(directory), '<dir>')
        message = re.sub(r'^restarting: "[^"]*"', 'restarting: "<binary>"', message)
        lines.append(f"{level} {re.sub(r'^(?:Mihomo|Oxidepath) shutting down$', '<core> shutting down', message)}")
    return lines


def exercise_controller_restart(binary, running_process):
    results = {}
    mixed, api, replacement_mixed = available_ports(3)
    config = {
        'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}',
        'external-controller-unix': 'before.sock', 'secret': SECRET, 'rules': ['MATCH,DIRECT'],
    }
    with stream_origin() as origin, running_process(binary, json.dumps(config), mixed) as (directory, process):
        wait_for_stream(mixed, origin)
        wait_unix(directory / 'before.sock')
        results['get'] = request(api, '/restart')['status']
        results['unauthorized'] = request(api, '/restart', 'POST', headers={})['status']
        results['storage-before'] = request(api, '/storage/restart-fixture', 'PUT', value={'stored': 1})['status']
        with socket.create_connection((LOOPBACK, mixed), timeout=TIMEOUT) as client, client.makefile('rb') as stream:
            authority = f'{LOOPBACK}:{origin}'
            client.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode())
            assert b' 200 ' in stream.readline()
            while stream.readline() not in (b'\r\n', b''):
                pass
            client.sendall(b'active')
            results['stream-before'] = stream.read(6) == b'active'
            updated = config | {
                'mixed-port': replacement_mixed, 'external-controller-unix': 'after.sock',
                'secret': 'after', 'mode': 'direct',
            }
            (directory / 'config.yaml').write_text(json.dumps(updated), encoding='utf-8')
            results['post'] = restart(api, '/restart')
            results['old-stream-closed'] = stream.read(1) == b''
            wait_for_stream(replacement_mixed, origin)
            wait_unix(directory / 'after.sock')
            results['new-mode'] = request(api, '/configs', headers={
                'Authorization': 'Bearer after',
            })['body']['mode']
            results['old-secret'] = request(api, '/configs')['status']
            results['storage-after'] = request(api, '/storage/restart-fixture', headers={
                'Authorization': 'Bearer after',
            })['body']
            results['old-port-closed'] = is_closed(mixed)
            results['old-unix-path'] = (directory / 'before.sock').exists()
            results['new-unix-controller'] = request_unix(directory / 'after.sock', 'GET', '/version')[0]
            results['same-process-id'] = process.poll() is None
            results['new-proxy-forwards'] = stream_probe(replacement_mixed, LOOPBACK, origin, b'after')
            results['log'] = restart_log(directory)

    mixed, api = available_ports(2)
    config['mixed-port'] = mixed
    config['external-controller'] = f'{LOOPBACK}:{api}'
    contents = json.dumps(config)
    encoded = base64.b64encode(contents.encode()).decode()
    with stream_origin() as origin, running_process(
        binary, contents, mixed, config_string=encoded,
    ) as (directory, process):
        wait_for_stream(mixed, origin)
        results['base64-patch'] = request(api, '/configs', 'PATCH', value={'mode': 'direct'})['status']
        assert request(api, '/configs')['body']['mode'] == 'direct'
        (directory / 'config.yaml').write_text(json.dumps(config | {'mode': 'global'}), encoding='utf-8')
        results['base64-trailing-slash'] = restart(api, '/restart/')
        results['base64-mode'] = wait_for(lambda: request(api, '/configs').get('body', {}).get('mode'), 'rule')
        results['base64-same-process-id'] = process.poll() is None

    mixed, api, https = available_ports(3)
    config |= {
        'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}',
        'external-controller-tls': f'{LOOPBACK}:{https}',
    }
    unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    unverified.check_hostname = False
    unverified.verify_mode = ssl.CERT_NONE
    h2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    h2.check_hostname = False
    h2.verify_mode = ssl.CERT_NONE
    h2.set_alpn_protocols(['h2'])
    with running_process(binary, json.dumps(config), mixed) as (directory, process):
        wait_for_tls(https, unverified)
        (directory / 'config.yaml').write_text(json.dumps(config | {'mode': 'global'}), encoding='utf-8')
        results['http2-response'] = h2_json(https, h2, '/restart', method='POST', closes_connection=True)
        results['http2-new-mode'] = wait_for(lambda: request(api, '/configs').get('body', {}).get('mode'), 'global')
        results['http2-same-process-id'] = process.poll() is None
    return {f'controller-restart-{key}': value for key, value in results.items()}
