from http.client import HTTPConnection
import json

from controller_cases import AUTH, LOOPBACK, SECRET
from reload_cases import available_ports
from signal_reload_cases import wait_for


def status(host, port):
    connection = HTTPConnection(host, port, timeout=0.3)
    try:
        connection.request('GET', '/version', headers=AUTH)
        result = connection.getresponse()
        result.read()
        return result.status
    except (ConnectionError, TimeoutError):
        return None
    finally:
        connection.close()


def exercise_controller_address(binary, running_process, check_config):
    results = {}
    hosts = (LOOPBACK, '127.0.0.2', '::1')
    for name, host, visible in (
        ('ipv4', LOOPBACK, LOOPBACK),
        ('loopback-alias', '127.0.0.2', '127.0.0.2'),
        ('hostname', 'localhost', LOOPBACK),
        ('ipv6', '[::1]', '::1'),
        ('ipv4-wildcard', '0.0.0.0', LOOPBACK),
        ('ipv6-wildcard', '[::]', LOOPBACK),
        ('omitted-host', '', LOOPBACK),
        ('invalid', 'missing-port', None),
        ('override', 'missing-port', '127.0.0.2'),
    ):
        mixed, controller = available_ports(2, dualstack=True)
        address = host if host == 'missing-port' else f'{host}:{controller}'
        config = {'mixed-port': mixed, 'external-controller': address, 'secret': SECRET}
        configured = json.dumps(config)
        results[f'{name}-valid-config'] = check_config(binary, configured)
        arguments = (f'-ext-ctl=127.0.0.2:{controller}',) if name == 'override' else ()
        with running_process(binary, configured, mixed, extra_args=arguments):
            if visible is not None:
                wait_for(lambda: status(visible, controller), 200)
            results[f'{name}-hosts'] = [status(candidate, controller) for candidate in hosts]
    return {f'controller-address-{key}': value for key, value in results.items()}
