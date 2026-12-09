import json
from pathlib import Path
from queue import Empty
import subprocess
import sys
import time

from controller_cases import LOOPBACK
from general_options_cases import stalled_listener
from outbound_cases import socks_upstream
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream


def exercise_dial_families(binary):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()), str(Path(binary).resolve())]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if completed.returncode:
        raise RuntimeError(f'dual-stack dialing cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def reached(server):
    try:
        server.requests.get_nowait()
    except Empty:
        return False
    return True


def probe(binary, running_service, ready, addresses, port, preference, concurrent):
    proxy, = available_ports(1)
    node = {'name': 'Relay', 'type': 'socks5', 'server': 'dual.test', 'port': port}
    if preference:
        node['ip-version'] = preference
    config = {
        'ipv6': True, 'tcp-concurrent': concurrent, 'mixed-port': proxy,
        'hosts': {'dual.test': addresses}, 'proxies': [node],
        'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Relay'],
    }
    with running_service(binary, json.dumps(config), proxy):
        wait_for_stream(proxy, ready)
        started = time.monotonic()
        try:
            success = stream_probe(proxy, LOOPBACK, 9, b'dual-stack', timeout=1.5)
        except (TimeoutError, ConnectionError):
            success = False
        return {'success': success, 'waited': time.monotonic() - started >= .2 if success else None}


def observe(binary, running_service):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    results = {}
    with stream_origin() as ready:
        for live, blocked in (('::1', '127.0.0.2'), (LOOPBACK, '::1')):
            with socks_upstream(host=live) as server:
                port = server.server_address[1]
                with stalled_listener(blocked, port):
                    family = 'v6' if ':' in live else 'v4'
                    for mode, preference, concurrent in (
                        ('default', '', False), ('concurrent', '', True),
                        ('prefer-v4', 'ipv4-prefer', False), ('prefer-v6', 'ipv6-prefer', False),
                        ('parallel-prefer-v4', 'ipv4-prefer', True), ('parallel-prefer-v6', 'ipv6-prefer', True),
                    ):
                        results[f'{family}-{mode}'] = probe(
                            binary, running_service, ready, [blocked, live], port, preference, concurrent,
                        )
                preference = 'ipv4-prefer' if family == 'v6' else 'ipv6-prefer'
                results[f'{family}-other-family-refused'] = probe(
                    binary, running_service, ready, [blocked, live], port, preference, True,
                )
        with socks_upstream() as v4, socks_upstream(host='::1', port=v4.server_address[1]) as v6:
            for label, preference in (('prefer-v4', 'ipv4-prefer'), ('prefer-v6', 'ipv6-prefer')):
                result = probe(binary, running_service, ready, [LOOPBACK, '::1'], v4.server_address[1], preference, True)
                results[f'both-{label}'] = result | {'ipv4': reached(v4), 'ipv6': reached(v6)}
    return {f'dial-family-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    print(json.dumps(observe(Path(sys.argv[1]), run.running_service)))
