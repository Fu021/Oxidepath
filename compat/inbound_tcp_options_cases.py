from contextlib import closing
import ctypes
import errno
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

from controller_cases import LOOPBACK, request
from reload_cases import available_ports, wait_for_controller
from signal_reload_cases import wait_for


PIDFD_GETFD = 438  # arm64 and x86_64
IPPROTO_MPTCP = 262


def exercise_inbound_tcp_options(binary):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()), str(Path(binary).resolve())]
    result = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise RuntimeError(f'inbound TCP options cases failed:\n{result.stdout}\n{result.stderr}')
    return json.loads(result.stdout)


def process_sockets(process):
    libc = ctypes.CDLL(None, use_errno=True)
    pidfd = os.pidfd_open(process.pid)
    try:
        for name in Path(f'/proc/{process.pid}/fd').iterdir():
            fd = libc.syscall(PIDFD_GETFD, pidfd, int(name.name), 0)
            if fd < 0:
                error = ctypes.get_errno()
                if error == errno.EBADF:
                    continue
                raise OSError(error, os.strerror(error))
            try:
                sock = socket.socket(fileno=fd)
            except OSError as error:
                os.close(fd)
                if error.errno == errno.ENOTSOCK:
                    continue
                raise
            with sock:
                if sock.family in (socket.AF_INET, socket.AF_INET6):
                    yield sock
    finally:
        os.close(pidfd)


def socket_options(process, port):
    with closing(process_sockets(process)) as sockets:
        for sock in sockets:
            if not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                continue
            if sock.getsockname()[1] != port:
                continue
            protocol = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL)
            try:
                fastopen = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN)
            except OSError as error:
                if error.errno not in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
                    raise
                fastopen = None
            return [protocol, fastopen]
    return None


def wait_socket_options(process, port):
    # The TCP controller may become ready just before the final inbound listener.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        value = socket_options(process, port)
        if value is not None:
            return value
        time.sleep(.02)
    raise AssertionError(f'no listening socket on port {port}')


def socket_is_marked(port, network, mark):
    listeners = subprocess.run(
        ['ss', '-H', '-l', '-n', f'-{network}', f'fwmark = {mark & 0xffffffff}'],
        capture_output=True, text=True, check=True,
    )
    return any(line.split()[3] == f'{LOOPBACK}:{port}' for line in listeners.stdout.splitlines())


def observe_dns_and_tunnels(binary, running_process):
    mixed, api, dns, tunnel, named, new_dns, new_tunnel, origin = available_ports(8)
    config = {
        'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}',
        'inbound-tfo': True, 'inbound-mptcp': True,
        'dns': {'enable': True, 'listen': f'{LOOPBACK}:{dns}', 'listen-routing-mark': 357,
                'nameserver': [f'{LOOPBACK}:{origin}']},
        'tunnels': [f'tcp/udp,{LOOPBACK}:{tunnel},{LOOPBACK}:{origin}'],
        'listeners': [{'name': 'named', 'type': 'tunnel', 'listen': LOOPBACK, 'port': named,
                       'network': ['tcp', 'udp'], 'target': f'{LOOPBACK}:{origin}'}],
    }
    with running_process(binary, json.dumps(config), mixed) as (_, process):
        wait_for_controller(api)
        results = {
            'dns': wait_socket_options(process, dns),
            'dns-tcp-mark': socket_is_marked(dns, 't', 357),
            'dns-udp-mark': socket_is_marked(dns, 'u', 357),
            'global-tunnel': wait_socket_options(process, tunnel),
            'named-tunnel': wait_socket_options(process, named),
            'global-tunnel-unmarked': socket_is_marked(tunnel, 't', 0),
        }
        config['dns']['listen-routing-mark'] = -1
        config['inbound-tfo'] = False
        config['inbound-mptcp'] = False
        results['dns-tunnel-reload'] = request(api, '/configs?force=true', 'PUT', value={
            'payload': json.dumps(config),
        })['status']
        results['same-dns-tcp'] = wait_socket_options(process, dns)
        results['same-dns-tcp-mark'] = socket_is_marked(dns, 't', 357)
        results['same-dns-udp-mark'] = socket_is_marked(dns, 'u', 357)
        results['same-tunnel'] = wait_socket_options(process, tunnel)
        config['dns']['listen'] = f'{LOOPBACK}:{new_dns}'
        config['tunnels'] = [f'tcp/udp,{LOOPBACK}:{new_tunnel},{LOOPBACK}:{origin}']
        results['dns-tunnel-new-address'] = request(api, '/configs?force=true', 'PUT', value={
            'payload': json.dumps(config),
        })['status']
        results['new-dns-tcp'] = wait_socket_options(process, new_dns)
        results['new-dns-tcp-mark'] = socket_is_marked(new_dns, 't', -1)
        results['new-dns-udp-mark'] = socket_is_marked(new_dns, 'u', -1)
        results['new-dns-removed-tcp'] = socket_options(process, dns) is None
        results['new-dns-removed-udp'] = not socket_is_marked(dns, 'u', 357)
        results['new-tunnel-tcp'] = wait_socket_options(process, new_tunnel)
        results['new-tunnel-removed-tcp'] = socket_options(process, tunnel) is None
    return results


def observe(binary, running_process):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    Path('/proc/sys/net/core/somaxconn').write_text('73')
    multipath = Path('/proc/sys/net/mptcp/enabled')
    multipath.write_text('1')
    results = {}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM, IPPROTO_MPTCP) as check:
        check.bind((LOOPBACK, 0))
        check.listen()
    for mode, tfo, mptcp in (
        ('default', False, False), ('fast-open', True, False), ('multipath', False, True), ('combined', True, True),
    ):
        mixed, api, named, replacement = available_ports(4)
        config = {
            'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}',
            'listeners': [{'name': 'named', 'type': 'http', 'listen': LOOPBACK, 'port': named}],
            'inbound-tfo': tfo, 'inbound-mptcp': mptcp,
        }
        with running_process(binary, json.dumps(config), mixed) as (directory, process):
            wait_for_controller(api)
            settings = request(api, '/configs')['body']
            results[f'{mode}-config'] = [settings.get('inbound-tfo'), settings.get('inbound-mptcp')]
            results[f'{mode}-mixed'] = wait_socket_options(process, mixed)
            results[f'{mode}-named'] = wait_socket_options(process, named)
            results[f'{mode}-controller'] = wait_socket_options(process, api)
            if mode == 'default':
                results['patch'] = request(api, '/configs', 'PATCH', value={
                    'inbound-tfo': True, 'inbound-mptcp': True,
                })['status']
                settings = request(api, '/configs')['body']
                results['after-patch'] = [settings.get('inbound-tfo'), settings.get('inbound-mptcp')]
                results['after-patch-listener'] = wait_socket_options(process, mixed)
                config |= {'mixed-port': replacement, 'inbound-tfo': True, 'inbound-mptcp': True}
                results['reload'] = request(api, '/configs?force=true', 'PUT', value={
                    'payload': json.dumps(config),
                })['status']
                results['new-reload-listener'] = wait_socket_options(process, replacement)
                results['existing-reload-named'] = wait_socket_options(process, named)
                config['mode'] = 'global'
                (directory / 'config.yaml').write_text(json.dumps(config), encoding='utf-8')
                process.send_signal(signal.SIGHUP)
                wait_for(lambda: request(api, '/configs').get('body', {}).get('mode'), 'global')
                results['sighup-controller'] = wait_for(lambda: socket_options(process, api), [IPPROTO_MPTCP, 73])
    results.update(observe_dns_and_tunnels(binary, running_process))
    multipath.write_text('0')
    mixed, api = available_ports(2)
    config = {
        'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}',
        'inbound-tfo': True, 'inbound-mptcp': True,
    }
    with running_process(binary, json.dumps(config), mixed) as (_, process):
        results['mptcp-disabled-fallback'] = wait_socket_options(process, mixed)
    return {f'inbound-tcp-options-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    print(json.dumps(observe(Path(sys.argv[1]), run.running_process)))
