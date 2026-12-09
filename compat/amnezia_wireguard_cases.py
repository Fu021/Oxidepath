from contextlib import contextmanager
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket
from wireguard_cases import (
    FIXTURE_PRIVATE, IPV4, IPV6, PRIVATE, PUBLIC, b64, capture_datagrams,
    echo_udp, wait_for_wireguard, wireguard_process,
)


@contextmanager
def amnezia_echo(fixture, options):
    port, = available_ports(1)
    with TemporaryDirectory() as temporary:
        setup = Path(temporary) / 'awg.ipc'
        setup.write_text(''.join(f'{name}={value}\n' for name, value in options.items()))
        with wireguard_process([fixture, 'amnezia', str(port), FIXTURE_PRIVATE.hex(), setup]) as endpoint:
            yield endpoint, port


def tag(value):
    lower, _, upper = str(value).partition('-')
    return range(int(lower), int(upper or lower) + 1)


def identify(packet, position, tags):
    return len(packet) >= position + 4 and struct.unpack_from('<I', packet, position)[0] in tags


def wire_shape(trace, options):
    result = {}
    to_peer = [packet for direction, packet in trace if direction == 'out']
    from_peer = [packet for direction, packet in trace if direction == 'in']
    initiation = [
        index for index, packet in enumerate(to_peer)
        if len(packet) == 148 + options['s1'] and identify(packet, options['s1'], tag(options['h1']))
    ]
    result['initiation'] = bool(initiation)
    result['junk'] = bool(initiation) and initiation[0] == options['jc'] and all(
        options['jmin'] <= len(packet) <= options['jmax']
        for packet in to_peer[:initiation[0]]
    )
    result['response'] = any(
        len(packet) == 92 + options['s2'] and identify(packet, options['s2'], tag(options['h2']))
        for packet in from_peer
    )
    for label, packets in (('sent', to_peer), ('received', from_peer)):
        padding = options['s4']
        lengths = [len(packet) - padding for packet in packets if identify(packet, padding, tag(options['h4']))]
        result[f'data-{label}'] = bool(lengths)
        result[f'data-{label}-aligned'] = bool(lengths) and all(length % 16 == 0 for length in lengths)
    return result


def exercise_amnezia_wireguard(binary, fixture, running_service, check_config, socks_address):
    results = {}
    with stream_origin() as ready:
        default = {
            'name': 'Amnezia', 'type': 'wireguard', 'server': LOOPBACK, 'port': 51820,
            'private-key': b64(PRIVATE), 'public-key': b64(PUBLIC),
            'ip': '10.88.0.2', 'ipv6': 'fd88::2', 'udp': True, 'mtu': 1380,
        }
        common = {'jc': 3, 'jmin': 31, 'jmax': 39, 's1': 13, 's2': 21, 's3': 7, 's4': 9}
        for label, overrides in (
            ('bad-key', {'header-protection-key': 'invalid'}),
            ('bad-header', {'h1': 'invalid'}),
            ('empty', {}),
            ('non-three-version', {'version': 17, 'h1': 31000000}),
        ):
            node = default | {'amnezia-wg-option': overrides}
            results[f'wireguard-amnezia-config-{label}'] = check_config(binary, json.dumps({'proxies': [node]}))
        for label, tags in (
            ('fixed', {'h1': 31000000, 'h2': 32000000, 'h3': 33000000, 'h4': 34000000}),
            ('ranges', {'h1': '41000000-41000016', 'h2': '42000000-42000016',
                        'h3': '43000000-43000016', 'h4': '44000000-44000016'}),
        ):
            options = common | tags
            with amnezia_echo(fixture, options) as (upstream, echo), capture_datagrams(upstream) as (ingress, wire):
                proxy, = available_ports(1, udp=True)
                config = {
                    'mixed-port': proxy, 'proxies': [default | {'port': ingress, 'amnezia-wg-option': options}],
                    'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Amnezia'],
                }
                prefix = f'wireguard-amnezia-{label}'
                with running_service(binary, json.dumps(config), proxy), udp_socket(timeout=2) as sender:
                    wait_for_stream(proxy, ready)
                    wait_for_wireguard(proxy, echo)
                    for name, host in (('ipv4', IPV4), ('ipv6', IPV6)):
                        try:
                            results[f'{prefix}-tcp-{name}'] = stream_probe(proxy, host, echo, b'amnezia peer')
                        except (ConnectionError, TimeoutError) as error:
                            error.add_note(f'{prefix}-tcp-{name}: {[(direction, len(packet)) for direction, packet in wire]}')
                            raise
                        results[f'{prefix}-udp-{name}'] = echo_udp(sender, proxy, socks_address(host, echo), b'amnezia udp')
                results[f'{prefix}-wire'] = wire_shape(wire, options)
    return results
