import http.client
import json
from pathlib import Path
import socket
import stat
from tempfile import TemporaryDirectory
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from reload_cases import available_ports, wait_for_controller


def request_unix(path, method, endpoint, body=None, token=None):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(TIMEOUT)
        connection.connect(str(path))
        return exchange(connection, method, endpoint, body, token)


def exchange(connection, method, endpoint, body, token):
    content = b'' if body is None else json.dumps(body).encode()
    headers = [f'{method} {endpoint} HTTP/1.1', 'Host: localhost', 'Connection: close']
    if body is not None:
        headers.extend(['Content-Type: application/json', f'Content-Length: {len(content)}'])
    if token is not None:
        headers.append(f'Authorization: Bearer {token}')
    connection.sendall(('\r\n'.join(headers) + '\r\n\r\n').encode() + content)
    response = http.client.HTTPResponse(connection)
    response.begin()
    return response.status, response.read()


def wait_unix(path):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if request_unix(path, 'GET', '/version')[0] == 200:
                return
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.02)
    raise RuntimeError(f'Unix controller did not start: {path}')


def exercise_controller_unix(binary, running_process, check_config):
    results = {}
    for mode in ('yaml', 'environment', 'flag', 'stale', 'unix-only'):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            primary = 'api/socket'
            chosen = directory / primary
            unused = directory / 'unused.sock'
            mixed, port = available_ports(2)
            config = {
                'mixed-port': mixed,
                'external-controller': f'{LOOPBACK}:{port}',
                'external-controller-unix': str(unused) if mode in ('environment', 'flag') else primary,
                'secret': SECRET,
            }
            if mode == 'unix-only':
                config.pop('external-controller')
            if mode == 'stale':
                chosen.parent.mkdir()
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as previous:
                    previous.bind(str(chosen))
                assert chosen.exists()
            environment = {}
            if mode == 'environment':
                environment['CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX'] = primary
            if mode == 'flag':
                environment['CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX'] = 'ignored-env.sock'
            arguments = (f'-ext-ctl-unix={primary}',) if mode == 'flag' else ()
            results[f'{mode}-config'] = check_config(binary, json.dumps(config))
            with running_process(binary, json.dumps(config), mixed, environment=environment,
                                 directory=directory, extra_args=arguments):
                wait_unix(chosen)
                status, body = request_unix(chosen, 'GET', '/configs')
                results[f'{mode}-mode'] = [status, json.loads(body)['mode']]
                results[f'{mode}-permissions'] = stat.S_IMODE(chosen.stat().st_mode)
                results[f'{mode}-unused'] = unused.exists()
                if mode == 'flag':
                    results['flag-overrides-environment'] = not (directory / 'ignored-env.sock').exists()
                if mode == 'yaml':
                    wait_for_controller(port)
                    results['bearer-optional'] = request_unix(chosen, 'GET', '/configs', token='wrong')[0]
                    results['tcp-without-bearer'] = request(port, '/configs', headers={})['status']
                    results['tcp-with-bearer'] = request(port, '/configs')['status']
                    results['patch-mode'] = request_unix(chosen, 'PATCH', '/configs', {'mode': 'direct'})[0]
                    results['tcp-after-unix-patch'] = request(port, '/configs')['body']['mode']
                    replacement = config | {
                        'mode': 'global', 'external-controller-unix': 'changed.sock', 'secret': 'changed',
                    }
                    payload = {'payload': json.dumps(replacement)}
                    results['reload'] = request(port, '/configs?force=true', 'PUT', value=payload)['status']
                    results['reload-old-socket'] = json.loads(request_unix(chosen, 'GET', '/configs')[1])['mode']
                    results['reload-new-socket'] = (directory / 'changed.sock').exists()
                    results['reload-old-secret'] = request(port, '/configs')['status']
            results[f'{mode}-after-exit'] = chosen.exists()
    return {f'controller-unix-{key}': value for key, value in results.items()}
