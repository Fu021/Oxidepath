import json
from pathlib import Path
import subprocess
import sys

from controller_cases import LOOPBACK, request
from direct_node_cases import EXTRA_IP, PROXY_FIELDS, inspect_socket, tcp_options
from http_outbound_cases import PREFACE, http_upstream
from outbound_cases import socks_upstream
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket


def exercise_tcp_proxy_options(binary):
    command = ['unshare', '-rn', sys.executable, '-B', str(Path(__file__).resolve()), str(Path(binary).resolve())]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if completed.returncode:
        raise RuntimeError(f'TCP proxy socket options cases failed:\n{completed.stdout}\n{completed.stderr}')
    return json.loads(completed.stdout)


def socks_udp_options(proxy, process, relay, socks_address):
    with udp_socket() as sender:
        address = socks_address(LOOPBACK, 10052)
        request = b'\x00\x00\x00' + address + b'proxy options'
        sender.sendto(request, (LOOPBACK, proxy))
        received, peer = relay.recvfrom(65535)
        assert received == request
        relay.sendto(received, peer)
        echoed, source = sender.recvfrom(65535)
        assert source == (LOOPBACK, proxy) and echoed == request
        return inspect_socket(process, local=peer[1])


def observe(binary, running_process, check_config, socks_address):
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'addr', 'add', f'{EXTRA_IP}/32', 'dev', 'lo'], check=True)
    mp = Path('/proc/sys/net/mptcp/enabled')
    Path('/proc/sys/net/ipv4/tcp_fastopen').write_text('3')
    results = {}
    with (
        stream_origin() as ready, http_upstream(host=EXTRA_IP) as http,
        udp_socket(EXTRA_IP) as relay, socks_upstream(host=EXTRA_IP, udp_relay=relay) as socks,
    ):
        for kind, upstream, greeting in (('http', http, PREFACE), ('socks5', socks, b'')):
            mp.write_text('1')
            options = {'tfo': True, 'mptcp': True, 'interface-name': 'lo', 'routing-mark': 893}
            for mode, node_settings in (
                ('default', {}), ('options', options), ('via-direct', options | {'dialer-proxy': 'DIRECT'}),
                ('via-named', options | {'dialer-proxy': 'Local'}),
                ('ipv6', {'ip-version': 'ipv6'}), ('ipv6-prefer', {'ip-version': 'ipv6-prefer'}),
                ('provider', options), ('no-mptcp', options),
            ):
                if mode == 'no-mptcp':
                    mp.write_text('0')
                proxy, api = available_ports(2)
                node = {
                    'name': 'Relay', 'type': kind, 'server': EXTRA_IP, 'port': upstream.server_address[1],
                } | node_settings
                if kind == 'socks5':
                    node['udp'] = True
                group = {'name': 'Choice', 'type': 'select', 'proxies': ['Relay']}
                config = {
                    'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}', 'ipv6': True,
                    'routing-mark': 771, 'proxy-groups': [group],
                    'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Choice'],
                }
                if mode == 'provider':
                    group.pop('proxies')
                    group['use'] = ['Fixture']
                    config['proxy-providers'] = {'Fixture': {'type': 'inline', 'payload': [node]}}
                else:
                    config['proxies'] = [node]
                    if mode == 'via-named':
                        config['proxies'].append({
                            'name': 'Local', 'type': 'direct', 'routing-mark': 917,
                            'interface-name': 'lo',
                        })
                serialized = json.dumps(config)
                prefix = f'{kind}-{mode}'
                results[f'{prefix}-config'] = check_config(binary, serialized)
                with running_process(binary, serialized, proxy) as (_, process):
                    wait_for_controller(api)
                    wait_for_stream(proxy, ready)
                    if mode == 'provider':
                        fields = request(api, '/providers/proxies/Fixture')['body']['proxies'][0]
                    else:
                        fields = request(api, '/proxies/Relay')['body']
                    results[f'{prefix}-view'] = {field: fields.get(field) for field in PROXY_FIELDS}
                    if mode == 'ipv6':
                        results[f'{prefix}-forwarded'] = stream_probe(
                            proxy, 'origin.invalid', 443, b'wrong family', greeting=greeting,
                        )
                        continue
                    results[f'{prefix}-tcp'] = tcp_options(
                        proxy, process, 'origin.invalid', 443, peer=upstream.server_address, greeting=greeting,
                    )
                    if kind == 'socks5' and mode in ('default', 'options', 'via-direct', 'via-named', 'provider'):
                        results[f'{prefix}-udp'] = socks_udp_options(proxy, process, relay, socks_address)
    return {f'tcp-proxy-options-{key}': value for key, value in results.items()}


if __name__ == '__main__':
    import run

    print(json.dumps(observe(Path(sys.argv[1]), run.running_process, run.check_config, run.socks_address)))
