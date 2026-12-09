import json
from pathlib import Path
import socket
import subprocess
import sys

from controller_cases import LOOPBACK, request
from dns_cases import dns_query, dns_upstream
from reload_cases import available_ports, wait_for_controller
from signal_reload_cases import wait_for


LOCAL_IP = '192.0.2.2'
ANSWER = '192.0.2.81'
NAME = 'local-answer.test.'
NETWORKS = ('tcp', 'udp')


def exercise_dns_listen(binary):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()), str(Path(binary).resolve())]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if completed.returncode:
        raise RuntimeError(f'DNS listen cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def can_query(address, port, protocol):
    try:
        reply = dns_query(port, NAME, 'A', protocol, timeout=.18, address=address)
    except OSError:
        return False
    return any(record[-1] == ANSWER for record in reply['answers'])


def configure(proxy, api, listen, upstream):
    return {
        'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}',
        'hosts': {NAME.rstrip('.'): ANSWER},
        'dns': {'enable': True, 'listen': listen,
                'nameserver': [f'{LOOPBACK}:{upstream.server_address[1]}']},
    }


def reload(api, config):
    return request(api, '/configs?force=true', 'PUT', value={'payload': json.dumps(config)})['status']


def observe(binary, running_process, check_config):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{LOCAL_IP}/32', 'dev', 'lo'], check=True)
    results = {}
    with dns_upstream() as upstream:
        for label, listen, responding in (
            ('localhost', 'localhost:{port}', (LOOPBACK,)),
            ('empty-host', ':{port}', (LOOPBACK, '::1', LOCAL_IP)),
            ('wildcard-v4', '0.0.0.0:{port}', (LOOPBACK, '::1', LOCAL_IP)),
            ('wildcard-v6', '[::]:{port}', (LOOPBACK, '::1', LOCAL_IP)),
            ('specific-ip', f'{LOCAL_IP}:{{port}}', (LOCAL_IP,)),
            ('invalid-host', 'local-answer.test:{port}', ()),
            ('invalid-port', '127.0.0.1:65536', ()),
            ('zero-port', '127.0.0.1:0', ()),
        ):
            proxy, api, dns = available_ports(3, dualstack=True)
            config = configure(proxy, api, listen.format(port=dns), upstream)
            serialized = json.dumps(config)
            results[f'{label}-check'] = check_config(binary, serialized)
            with running_process(binary, serialized, proxy):
                wait_for_controller(api)
                for endpoint, address in (('loopback', LOOPBACK), ('ipv6', '::1'), ('custom', LOCAL_IP)):
                    for network in NETWORKS:
                        result = (wait_for(lambda: can_query(address, dns, network), True)
                                  if address in responding else can_query(address, dns, network))
                        results[f'{label}-{endpoint}-{network}'] = result
        for blocked, free in (('tcp', 'udp'), ('udp', 'tcp')):
            proxy, api, dns, replacement = available_ports(4)
            config = configure(proxy, api, f'{LOOPBACK}:{dns}', upstream)
            kind = socket.SOCK_STREAM if blocked == 'tcp' else socket.SOCK_DGRAM
            with socket.socket(type=kind) as occupied:
                occupied.bind((LOOPBACK, dns))
                if blocked == 'tcp':
                    occupied.listen()
                with running_process(binary, json.dumps(config), proxy):
                    wait_for_controller(api)
                    results[f'busy-{blocked}-keeps-{free}'] = wait_for(lambda: can_query(LOOPBACK, dns, free), True)
                    occupied.close()
                    results[f'busy-{blocked}-reload-same'] = reload(api, config)
                    results[f'busy-{blocked}-same-not-rebound'] = not can_query(LOOPBACK, dns, blocked)
                    config['dns']['listen'] = f'localhost:{dns}'
                    results[f'busy-{blocked}-reload-alias'] = reload(api, config)
                    results[f'busy-{blocked}-alias-rebound'] = wait_for(lambda: can_query(LOOPBACK, dns, blocked), True)
                    config['dns']['listen'] = f'{LOOPBACK}:{replacement}'
                    results[f'busy-{blocked}-reload-new'] = reload(api, config)
                    for network in NETWORKS:
                        results[f'busy-{blocked}-new-{network}'] = wait_for(
                            lambda: can_query(LOOPBACK, replacement, network), True,
                        )
                        results[f'busy-{blocked}-removed-{network}'] = not can_query(LOOPBACK, dns, network)
    return {f'dns-listen-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    print(json.dumps(observe(Path(sys.argv[1]), run.running_process, run.check_config)))
