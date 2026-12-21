from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path
import re
import tarfile
from threading import Thread
from zipfile import ZIP_DEFLATED, ZipFile

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from controller_ui_cases import asset, content
from reload_cases import available_ports, wait_for_controller
from signal_reload_cases import wait_for


@contextmanager
def archive_origin():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.hits[self.path] += 1
            self.server.agents[self.path] = self.headers.get('User-Agent')
            if self.path not in self.server.archives:
                self.send_error(404)
                return
            body = self.server.archives[self.path]
            self.send_response(self.server.statuses.get(self.path, 200))
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer((LOOPBACK, 0), Handler) as server:
        server.archives = {}
        server.statuses = {}
        server.hits = Counter()
        server.agents = {}
        worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join(TIMEOUT)


def zip_archive(files):
    data = BytesIO()
    with ZipFile(data, 'w', ZIP_DEFLATED) as archive:
        for path, content in files.items():
            archive.writestr(path, content)
    return data.getvalue()


def tar_archive(files):
    data = BytesIO()
    with tarfile.open(fileobj=data, mode='w:gz') as archive:
        for path, content in files.items():
            entry = tarfile.TarInfo(path)
            entry.size = len(content)
            entry.mode = 0o644
            archive.addfile(entry, BytesIO(content))
    return data.getvalue()


UI_MESSAGES = ("UI already exists", "External UI downloading", "Error downloading UI", "dir ")


def ui_log(home):
    """UI updater lines and every warning or error, with the home directory as `<dir>`."""
    lines = []
    for raw in (home / 'proxy.log').read_text(encoding='utf-8', errors='replace').splitlines():
        match = re.search(r'level=(\w+) msg=(".*"|\S+)$', raw)
        if not match:
            continue
        message = json.loads(match[2]) if match[2].startswith('"') else match[2]
        if message.startswith(UI_MESSAGES) or match[1] in ('warning', 'error'):
            lines.append(f"{match[1]} {message.replace(str(home), '<dir>')}")
    return lines


def exercise_controller_ui_update(binary, running_process, check_config):
    results = {}
    with archive_origin() as remote:
        remote.archives['/panel.zip'] = zip_archive({
            'dashboard/index.html': b'<main>first release</main>',
            'dashboard/old.txt': b'old asset',
        })
        remote.archives['/panel.tar.gz'] = tar_archive({
            'index.html': b'<main>second release</main>',
            'version.txt': b'two',
        })
        remote.archives['/corrupt'] = b'not an archive'
        remote.archives['/status.zip'] = remote.archives['/panel.zip']
        remote.statuses['/status.zip'] = 404
        base_url = f'http://{LOOPBACK}:{remote.server_port}'
        mixed, api = available_ports(2)
        config = {
            'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}', 'secret': SECRET,
            'global-ua': 'oxidepath-ui-compat',
            'external-ui': 'panel', 'external-ui-name': 'bundle',
            'external-ui-url': f'{base_url}/panel.zip',
        }
        results['config'] = check_config(binary, json.dumps(config))
        with running_process(binary, json.dumps(config), mixed) as (home, _):
            wait_for_controller(api)
            target = home / 'panel' / 'bundle'
            index = '/ui/bundle/'
            results['startup-zip'] = wait_for(lambda: asset(api, index)[2], b'<main>first release</main>').decode()
            results['request-user-agent'] = remote.agents.get('/panel.zip')
            results['single-root-stripped'] = not (target / 'dashboard').exists()
            results['startup-asset'] = content(asset(api, '/ui/bundle/old.txt'))
            results['manual-requires-bearer'] = request(api, '/upgrade/ui', 'POST', headers={})['status']
            results['manual-get'] = request(api, '/upgrade/ui', 'GET')['status']

            next_config = config | {'external-ui-url': f'{base_url}/panel.tar.gz'}
            results['reload-url'] = request(
                api, '/configs?force=true', 'PUT', value={'payload': json.dumps(next_config)},
            )['status']
            results['existing-skips-download'] = remote.hits['/panel.tar.gz'] == 0
            results['manual-tar'] = request(api, '/upgrade/ui', 'POST')
            results['new-index'] = content(asset(api, index))
            results['removed-old-asset'] = not (target / 'old.txt').exists()
            results['new-asset'] = content(asset(api, '/ui/bundle/version.txt'))
            results['manual-tar-fetches'] = remote.hits['/panel.tar.gz']

            broken_config = config | {'external-ui-url': f'{base_url}/corrupt'}
            results['reload-corrupt-url'] = request(
                api, '/configs?force=true', 'PUT', value={'payload': json.dumps(broken_config)},
            )['status']
            results['corrupt-archive'] = request(api, '/upgrade/ui', 'POST')
            results['corrupt-keeps-assets'] = content(asset(api, index))
            status_config = config | {'external-ui-url': f'{base_url}/status.zip'}
            results['reload-status-url'] = request(
                api, '/configs?force=true', 'PUT', value={'payload': json.dumps(status_config)},
            )['status']
            results['archive-with-http-error-status'] = request(api, '/upgrade/ui', 'POST')
            results['body-installed-with-http-error-status'] = content(asset(api, index))
            results['log'] = ui_log(home)

        for label, root, name, expected_path in (
            ('root', 'panel', '', Path('panel/index.html')),
            ('name-only', '', 'bundle', Path('ui/bundle/index.html')),
        ):
            selected = config | {'external-ui': root, 'external-ui-name': name}
            with running_process(binary, json.dumps(selected), mixed) as (home, _):
                wait_for_controller(api)
                path = home / expected_path
                results[f'{label}-default-location'] = wait_for(
                    lambda: path.read_text(), '<main>first release</main>',
                )
                results[f'{label}-serving'] = content(asset(api, '/ui/'))
                results[f'{label}-log'] = ui_log(home)

        disabled = config | {'external-ui': '', 'external-ui-name': ''}
        with running_process(binary, json.dumps(disabled), mixed) as (home, _):
            wait_for_controller(api)
            results['default-no-autodownload'] = not (home / 'ui').exists()
            # Mihomo can accept controller requests before initializing the UI updater.
            results['default-manual'] = wait_for(
                lambda: request(api, '/upgrade/ui', 'POST'),
                {'status': 200, 'body': {'status': 'ok'}},
            )
            results['default-manual-location'] = (home / 'ui' / 'index.html').read_text()
            results['default-log'] = ui_log(home)
    return {f'controller-ui-update-{key}': value for key, value in results.items()}
