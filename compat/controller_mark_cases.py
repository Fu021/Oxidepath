import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

from controller_cases import LOOPBACK, request
from reload_cases import available_ports, wait_for_controller
from signal_reload_cases import wait_for


SETTING = 'external-controller-routing-mark'
VARIABLE = 'CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK'


def exercise_controller_mark(binary):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()), str(Path(binary).resolve())]
    result = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise RuntimeError(f'controller routing mark cases failed:\n{result.stdout}\n{result.stderr}')
    return json.loads(result.stdout)


def marked_listeners(mark, ports):
    result = subprocess.run(
        ['ss', '-H', '-l', '-n', '-t', f'fwmark = {mark & 0xffffffff}'],
        capture_output=True, text=True, check=True,
    )
    listeners = {line.split()[3] for line in result.stdout.splitlines()}
    return [f'{LOOPBACK}:{port}' in listeners for port in ports]


def observe(binary, running_process):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    results = {}
    for mode, yaml_value, environment, flags, mark in (
        ('default', 0, {}, (), 0),
        ('yaml', 345, {}, (), 345),
        ('environment', 345, {VARIABLE: '347'}, (), 347),
        ('flag', 345, {VARIABLE: '347'}, ('-ext-ctl-routing-mark=349',), 349),
        ('flag-zero', 345, {VARIABLE: '347'}, ('-ext-ctl-routing-mark=0',), 345),
        ('negative', -1, {}, (), -1),
    ):
        mixed, plain, tls = available_ports(3)
        config = {
            'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{plain}',
            'external-controller-tls': f'{LOOPBACK}:{tls}', SETTING: yaml_value,
        }
        with running_process(binary, json.dumps(config), mixed, environment=environment,
                             extra_args=flags) as (directory, process):
            wait_for_controller(plain)
            ports = (plain, tls)
            results[mode] = wait_for(lambda: marked_listeners(mark, ports), [True, True])
            results[f'{mode}-mixed-unmarked'] = marked_listeners(0, (mixed,))[0]
            if mode == 'yaml':
                updated = config | {SETTING: 355, 'mode': 'global'}
                payload = {'payload': json.dumps(updated)}
                results['rest-reload'] = request(plain, '/configs?force=true', 'PUT', value=payload)['status']
                results['rest-keeps-mark'] = marked_listeners(mark, ports)
                results['rest-new-mark-unused'] = marked_listeners(355, ports)
                (directory / 'config.yaml').write_text(payload['payload'], encoding='utf-8')
                time.sleep(0.1)
                process.send_signal(signal.SIGHUP)
                results['sighup-new-mark'] = wait_for(lambda: marked_listeners(355, ports), [True, True])
                results['sighup-old-mark-unused'] = marked_listeners(mark, ports)
    mixed, tls = available_ports(2)
    with socket.create_server((LOOPBACK, 0)) as occupied:
        plain = occupied.getsockname()[1]
        config = {
            'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{plain}',
            'external-controller-tls': f'{LOOPBACK}:{tls}', SETTING: 345,
        }
        with running_process(binary, json.dumps(config), mixed):
            results['occupied-http-keeps-https'] = wait_for(lambda: marked_listeners(345, (tls,)), [True])[0]
            results['occupied-http-keeps-proxy'] = marked_listeners(0, (mixed,))[0]
    return {f'controller-mark-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    binary = Path(sys.argv[1])
    print(json.dumps(observe(binary, run.running_process)))
