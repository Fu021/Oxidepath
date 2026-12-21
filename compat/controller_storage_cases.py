from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from urllib.parse import quote

from controller_cases import AUTH, LOOPBACK, SECRET, request
from controller_doh_cases import exchange
from controller_unix_cases import wait_unix
from reload_cases import available_ports, wait_for_controller


def operation(endpoint, key, method='GET', body=None, headers=AUTH):
    return exchange(endpoint, '/storage/' + quote(key, safe=''), method, body, headers)


def observation(reply):
    status, media, body = reply
    return [status, media, body.decode()]


def cache_log(directory):
    """The `[CacheFile]` log lines written so far by the running service, with
    logrus quoting kept as written (keys may hold Go `\\x` escapes)."""
    lines = []
    for raw in (directory / 'proxy.log').read_text(encoding='utf-8', errors='replace').splitlines():
        match = re.search(r'level=(\w+) msg=(".*"|\S+)$', raw)
        if match:
            message = match[2][1:-1] if match[2].startswith('"') else match[2]
            if message.startswith('[CacheFile]'):
                lines.append(f'{match[1]} {message}')
    return lines


def exercise_controller_storage(binary, running_process):
    mixed, api = available_ports(2)
    config = {
        'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}',
        'external-controller-unix': 'api.sock', 'secret': SECRET,
        'profile': {'store-selected': False, 'store-fake-ip': False},
    }
    results = {}
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        payload = b'{\n  "values": [1, true, null], "a": 2\n}'
        with running_process(binary, json.dumps(config), mixed, directory=directory):
            wait_for_controller(api)
            unix = directory / 'api.sock'
            wait_unix(unix)
            results['missing'] = observation(operation(api, 'missing'))
            results['unauthenticated'] = observation(operation(api, 'layout', headers={}))
            results['raw-put'] = operation(api, 'layout', 'PUT', payload, AUTH | {'Content-Type': 'text/plain'})[0]
            results['raw-get'] = observation(operation(api, 'layout'))
            results['unix-shared'] = observation(operation(unix, 'layout', headers={}))
            results['invalid-json'] = observation(operation(api, 'layout', 'PUT', b'{'))
            results['invalid-preserves-value'] = observation(operation(api, 'layout'))
            results['multiple-json-values'] = observation(operation(api, 'layout', 'PUT', b'1 2'))
            results['encoded-key'] = operation(api, 'a/b %雪', 'PUT', b' 17 ')[0]
            results['encoded-value'] = observation(operation(api, 'a/b %雪'))
            results['literal-percent-get'] = observation(operation(api, 'a%2Fb %雪'))
            results['byte-key-put'] = exchange(api, '/storage/%FF', 'PUT', b'true', AUTH)[0]
            results['byte-key-get'] = observation(exchange(api, '/storage/%FF', headers=AUTH))
            results['numeric-json'] = operation(api, 'number', 'PUT', b'1e900000')[0]
            results['numeric-raw'] = observation(operation(api, 'number'))
            with ThreadPoolExecutor(max_workers=8) as workers:
                def write(number):
                    return operation(api, f'parallel-{number}', 'PUT', str(number).encode())[0]

                results['parallel-writes'] = list(workers.map(write, range(8)))
            results['parallel-values'] = [
                operation(api, f'parallel-{number}')[2] == str(number).encode() for number in range(8)
            ]
            short, long = '雪' * 21 + 'a', '雪' * 21 + 'ab'
            results['64-byte-key-put'] = operation(api, short, 'PUT', b'false')[0]
            results['64-byte-key-get'] = observation(operation(api, short))
            results['65-byte-key-put'] = operation(api, long, 'PUT', b'false')[0]
            results['65-byte-key-get'] = observation(operation(api, long))
            results['delete-missing'] = operation(api, 'deleted', 'DELETE')[0]
            results['delete-existing'] = operation(api, 'a/b %雪', 'DELETE')[0]
            results['after-delete'] = observation(operation(api, 'a/b %雪'))
            results['method-not-allowed'] = operation(api, 'layout', 'POST')[0]
            replacement = config | {'mode': 'direct'}
            results['reload'] = request(
                api, '/configs?force=true', 'PUT', value={'payload': json.dumps(replacement)},
            )['status']
            results['after-reload'] = observation(operation(api, 'layout'))
            results['log'] = cache_log(directory)
        with running_process(binary, json.dumps(config), mixed, directory=directory):
            wait_for_controller(api)
            results['after-restart'] = observation(operation(api, 'layout'))
            results['removed-after-restart'] = observation(operation(api, 'a/b %雪'))
            big = b'"' + b'x' * 600000 + b'"'
            other = b'"' + b'y' * 600000 + b'"'
            results['keep-first-put'] = operation(api, 'layout', 'PUT', b'1')[0]
            results['drop-first-put'] = operation(api, 'old', 'PUT', b'1')[0]
            results['large-before-put'] = operation(api, 'large', 'PUT', big)[0]
            results['updated-kept-put'] = operation(api, 'layout', 'PUT', b'2')[0]
            results['large-after-put'] = operation(api, 'new', 'PUT', other)[0]
            results['old-evicted'] = operation(api, 'old')[2] == b'null'
            results['large-evicted'] = operation(api, 'large')[2] == b'null'
            results['kept-updated-value'] = observation(operation(api, 'layout'))
            results['new-value'] = operation(api, 'new')[2] == other
            exact = b'"' + b'z' * ((1 << 20) - 2) + b'"'
            over = b'"' + b'z' * ((1 << 20) - 1) + b'"'
            results['oversized'] = observation(operation(api, 'new', 'PUT', over))
            results['oversized-preserves'] = operation(api, 'new')[2] == other
            results['exact-limit-put'] = operation(api, 'max', 'PUT', exact)[0]
            results['exact-limit-get'] = operation(api, 'max')[2] == exact
            results['full-quota-evicts-other'] = operation(api, 'layout')[2] == b'null'
            # Entries written in parallel share a timestamp order chosen by the scheduler.
            evictions = cache_log(directory)
            parallel = [index for index, line in enumerate(evictions) if ' parallel-' in line]
            for index, line in zip(parallel, sorted(evictions[index] for index in parallel)):
                evictions[index] = line
            results['restart-log'] = evictions
    return {f'controller-storage-{key}': value for key, value in results.items()}
