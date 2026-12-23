from http.client import HTTPConnection
import json
from pathlib import Path
import signal
import time

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from controller_doh_cases import exchange
from controller_unix_cases import wait_unix
from reload_cases import available_ports, wait_for_controller
from signal_reload_cases import wait_for


def asset(port, path, method='GET', headers=None):
    connection = HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)
    # 重载会重建控制器，期间端口短暂关闭。
    deadline = time.monotonic() + TIMEOUT
    while True:
        try:
            connection.connect()
            break
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.02)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.headers, response.read()
    finally:
        connection.close()


def content(result):
    status, headers, body = result
    return [status, headers.get('Content-Type'), body.decode()]


def redirect(result):
    status, headers, _ = result
    return [status, headers.get('Location')]


def exercise_controller_ui(binary, running_process, check_config):
    results = {}
    mixed, api = available_ports(2)
    config = {
        'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}', 'secret': SECRET,
        'external-controller-unix': 'api.sock', 'external-ui': 'panel', 'external-ui-name': 'child',
    }
    files = {
        'panel/index.html': '<main>test dashboard</main>',
        'panel/settings.js': 'const settings = {};',
        'panel/Mixed Case.txt': 'unescaped name',
        'panel/child/note.txt': 'subdirectory',
        'panel/child/item & sample.txt': 'escape the name',
        'replacement/index.html': '<main>new dashboard</main>',
        'replacement/child/index.html': '<main>new child</main>',
    }
    results['config'] = check_config(binary, json.dumps(config))
    results['invalid-name'] = check_config(binary, json.dumps(config | {'external-ui-name': '../outside'}))
    results['outside-root'] = check_config(binary, json.dumps(config | {'external-ui': '../outside'}))
    with running_process(binary, json.dumps(config), mixed, files=files) as (directory, process):
        wait_for_controller(api)
        unix = directory / 'api.sock'
        wait_unix(unix)
        results['redirect'] = redirect(asset(api, '/ui?source=app'))
        results['index-redirect'] = redirect(asset(api, '/ui/index.html?source=app'))
        results['root'] = content(asset(api, '/ui/'))
        results['wrong-bearer'] = content(asset(api, '/ui/', headers={'Authorization': 'Bearer wrong'}))
        status, media, body = exchange(unix, '/ui/')
        results['unix'] = [status, media, body.decode()]
        results['javascript'] = content(asset(api, '/ui/settings.js'))
        results['percent-encoded'] = content(asset(api, '/ui/Mixed%20Case.txt'))
        results['directory-redirect'] = redirect(asset(api, '/ui/child?source=app'))
        results['directories'] = content(asset(api, '/ui/child/'))
        results['file-with-slash'] = redirect(asset(api, '/ui/settings.js/'))
        results['missing'] = content(asset(api, '/ui/missing'))
        results['wrong-method'] = content(asset(api, '/ui/settings.js', 'POST'))
        results['head'] = content(asset(api, '/ui/settings.js', 'HEAD'))
        status, headers, body = asset(api, '/ui/settings.js', headers={'Range': 'bytes=0-4'})
        results['range'] = [status, headers.get('Accept-Ranges'), headers.get('Content-Range'), body.decode()]
        status, headers, body = asset(api, '/ui/settings.js', headers={'Range': 'bytes=200-'})
        results['invalid-range'] = [status, headers.get('Content-Range'), body.decode()]
        _, headers, _ = asset(api, '/ui/settings.js')
        last_modified = headers['Last-Modified']
        results['last-modified-present'] = bool(last_modified)
        results['if-modified-since'] = content(asset(api, '/ui/settings.js', headers={'If-Modified-Since': last_modified}))
        results['if-unmodified-since'] = content(asset(api, '/ui/settings.js', headers={
            'If-Unmodified-Since': 'Sat, 01 Jan 2000 00:00:00 GMT',
        }))
        replacement = config | {'external-ui': 'replacement'}
        payload = {'payload': json.dumps(replacement)}
        results['rest-reload'] = request(api, '/configs?force=true', 'PUT', value=payload)['status']
        results['rest-old-root'] = content(asset(api, '/ui/'))
        (directory / 'config.yaml').write_text(payload['payload'], encoding='utf-8')
        time.sleep(0.1)
        process.send_signal(signal.SIGHUP)
        results['sighup-replacement'] = wait_for(lambda: asset(api, '/ui/')[2], b'<main>new dashboard</main>').decode()
        cleared = replacement | {'external-ui': '', 'external-ui-name': '', 'mode': 'global'}
        (directory / 'config.yaml').write_text(json.dumps(cleared), encoding='utf-8')
        process.send_signal(signal.SIGHUP)
        wait_for(lambda: request(api, '/configs').get('body', {}).get('mode'), 'global')
        results['sighup-empty-keeps-root'] = content(asset(api, '/ui/'))
    for label in ('unset', 'environment', 'flag'):
        env = {}
        flags = ()
        body = config
        if label == 'unset':
            body = config | {'external-ui': '', 'external-ui-name': ''}
        if label == 'environment':
            env['CLASH_OVERRIDE_EXTERNAL_UI_DIR'] = 'replacement'
        if label == 'flag':
            env['CLASH_OVERRIDE_EXTERNAL_UI_DIR'] = 'missing'
            flags = ('-ext-ui=replacement',)
        with running_process(binary, json.dumps(body), mixed, files=files, environment=env, extra_args=flags):
            wait_for_controller(api)
            results[label] = content(asset(api, '/ui/'))
    return {f'controller-ui-{key}': value for key, value in results.items()}
