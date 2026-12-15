import base64
from contextlib import closing
from http.client import HTTPConnection, IncompleteRead
import json
import signal
import socket
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from controller_unix_cases import request_unix
from reload_cases import available_ports, is_closed
from shadowsocks_cases import stream_origin, wait_for_stream


def wait_for(observe, expected, *, process=None):
    deadline = time.monotonic() + TIMEOUT
    last = None
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise AssertionError(f'SIGHUP process exited with status {process.returncode}')
        try:
            last = observe()
            if last == expected:
                return last
        # Reloading recreates the controller and may cut a response mid-body.
        except (FileNotFoundError, ConnectionError, IncompleteRead):
            pass
        time.sleep(0.02)
    raise AssertionError(f'SIGHUP observation expected {expected!r}, got {last!r}')


def mode_at(port, token=SECRET):
    outcome = request(port, '/configs', headers={'Authorization': f'Bearer {token}'})
    return outcome['body']['mode'] if outcome['status'] == 200 else outcome['status']


def mode_on_socket(path):
    status, body = request_unix(path, 'GET', '/configs')
    assert status == 200
    return json.loads(body)['mode']


def round_trip(client, peer, message):
    client.sendall(message)
    with peer.makefile('rb') as stream:
        if stream.read(len(message)) != message:
            return False
    peer.sendall(message)
    with client.makefile('rb') as stream:
        return stream.read(len(message)) == message


def exercise_signal_reload(binary, running_process):
    results = {}
    mixed, controller, replacement_controller, replacement_mixed = available_ports(4)
    config = {
        'mixed-port': mixed,
        'external-controller': f'{LOOPBACK}:{controller}',
        'external-controller-unix': 'before.sock',
        'secret': SECRET,
        'rules': ['MATCH,DIRECT'],
    }
    replacement = config | {
        'mixed-port': replacement_mixed,
        'external-controller': f'{LOOPBACK}:{replacement_controller}',
        'external-controller-unix': 'after.sock',
        'external-controller-cors': {'allow-origins': ['https://reload.example.test']},
        'secret': 'replacement',
        'mode': 'global',
    }
    with socket.socket() as target, running_process(binary, json.dumps(config), mixed) as (directory, process):
        target.bind((LOOPBACK, 0))
        target.listen()
        target.settimeout(TIMEOUT)
        old_socket, new_socket = directory / 'before.sock', directory / 'after.sock'
        results['before'] = wait_for(lambda: mode_on_socket(old_socket), 'rule')
        # The controller can answer before the mixed listener forwards traffic.
        # Keep this probe separate from the connection held across SIGHUP.
        with stream_origin() as ready:
            wait_for_stream(mixed, ready)
        # Mihomo starts listening before registering its signal handler.
        time.sleep(0.1)
        with socket.create_connection((LOOPBACK, mixed), timeout=TIMEOUT) as client:
            authority = f'{LOOPBACK}:{target.getsockname()[1]}'
            client.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode())
            with client.makefile('rb', buffering=0) as response:
                head = response.readline()
                assert b' 200 ' in head, head
                while response.readline() not in (b'\r\n', b''):
                    pass
            peer, _ = target.accept()
            with peer:
                peer.settimeout(TIMEOUT)
                results['connection-before'] = round_trip(client, peer, b'before-sighup')
                path = directory / 'config.yaml'
                path.write_text('invalid: [', encoding='utf-8')
                process.send_signal(signal.SIGHUP)
                wait_for(lambda: 'Parse config error' in (directory / 'proxy.log').read_text(), True)
                results['invalid-keeps-config'] = mode_at(controller)
                results['invalid-keeps-socket'] = mode_on_socket(old_socket)
                path.write_text(json.dumps(replacement), encoding='utf-8')
                process.send_signal(signal.SIGHUP)
                results['new-tcp-controller'] = wait_for(lambda: mode_at(replacement_controller, 'replacement'), 'global')
                results['new-unix-controller'] = wait_for(lambda: mode_on_socket(new_socket), 'global')
                results['new-tcp-old-secret'] = mode_at(replacement_controller)
                results['new-cors'] = request(replacement_controller, '/version', headers={
                    'Authorization': 'Bearer replacement', 'Origin': 'https://reload.example.test',
                }, cors=True)['cors'].get('allow-origin')
                results['old-tcp-controller-closed'] = is_closed(controller)
                results['old-unix-path-remains'] = wait_for(old_socket.exists, False)
                try:
                    mode_on_socket(old_socket)
                except (ConnectionRefusedError, FileNotFoundError):
                    results['old-unix-controller-closed'] = True
                else:
                    results['old-unix-controller-closed'] = False
                results['mixed-port-changed'] = request(
                    replacement_controller, '/configs', headers={'Authorization': 'Bearer replacement'},
                )['body']['mixed-port'] == replacement_mixed
                results['old-mixed-port-closed'] = is_closed(mixed)
                with socket.create_connection((LOOPBACK, replacement_mixed), timeout=TIMEOUT):
                    results['new-mixed-port-listening'] = True
                results['existing-connection'] = round_trip(client, peer, b'after-sighup')
                disabled = replacement | {'external-controller': '', 'external-controller-unix': ''}
                path.write_text(json.dumps(disabled), encoding='utf-8')
                process.send_signal(signal.SIGHUP)
                results['disabled-controller'] = is_closed(replacement_controller)
                results['disabled-unix-path-remains'] = wait_for(new_socket.exists, False)

    mixed, controller, ignored = available_ports(3)
    config = {'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{ignored}', 'secret': 'ignored'}
    contents = json.dumps(config)
    encoded = base64.b64encode(contents.encode()).decode()
    flags = (f'-ext-ctl={LOOPBACK}:{controller}', f'-secret={SECRET}', '-ext-ctl-unix=pinned.sock')
    for source in ('base64', 'stdin', 'file'):
        with running_process(
            binary, contents, mixed, extra_args=flags, config_string=encoded if source == 'base64' else None,
            stdin_config=source == 'stdin',
        ) as (directory, process), closing(HTTPConnection(LOOPBACK, controller, timeout=TIMEOUT)) as connection:
            wait_for(lambda: mode_at(controller), 'rule')
            with stream_origin() as ready:
                wait_for_stream(mixed, ready)
            time.sleep(0.1)
            connection.request('GET', '/version', headers={'Authorization': f'Bearer {SECRET}'})
            response = connection.getresponse()
            assert response.status == 200
            response.read()
            results[f'{source}-patch'] = request(controller, '/configs', 'PATCH', value={'mode': 'direct'})['status']
            assert mode_at(controller) == 'direct'
            replacement = config | {'mode': 'global', 'external-controller-unix': 'ignored.sock'}
            (directory / 'config.yaml').write_text(json.dumps(replacement), encoding='utf-8')
            process.send_signal(signal.SIGHUP)
            mode = 'global' if source == 'file' else 'rule'
            try:
                results[f'{source}-mode'] = wait_for(lambda: mode_at(controller), mode, process=process)
            except AssertionError as error:
                error.add_note(f'SIGHUP configuration source: {source}')
                raise
            results[f'{source}-unix-override'] = wait_for(lambda: mode_on_socket(directory / 'pinned.sock'), mode)
            results[f'{source}-old-http-connection-closed'] = connection.sock.recv(1) == b''
            results[f'{source}-unused-socket'] = (directory / 'ignored.sock').exists()
    return {f'signal-reload-{key}': value for key, value in results.items()}
