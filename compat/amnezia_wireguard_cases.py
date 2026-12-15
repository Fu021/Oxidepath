import base64
from contextlib import contextmanager
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import time

from controller_cases import LOOPBACK
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, stream_probe, wait_for_stream
from udp_cases import udp_socket
from wireguard_cases import (
    FIXTURE_PRIVATE, IPV4, IPV6, PRIVATE, PUBLIC, b64, capture_datagrams,
    echo_udp, probe_udp, shared_udp_port, udp_sources, wait_for_wireguard, wireguard_process,
)


LEGACY_NODE = {
    'name': 'Amnezia', 'type': 'wireguard', 'server': LOOPBACK, 'port': 51820,
    'private-key': b64(PRIVATE), 'public-key': b64(PUBLIC),
    'ip': '10.88.0.2', 'ipv6': 'fd88::2', 'udp': True, 'mtu': 1380,
}
LEGACY_PADDING = {'s1': 13, 's2': 21, 's3': 7, 's4': 9}
LEGACY_HEADERS = (
    ('fixed', {'h1': 31000000, 'h2': 32000000, 'h3': 33000000, 'h4': 34000000}),
    ('ranges', {'h1': '41000000-41000016', 'h2': '42000000-42000016',
                'h3': '43000000-43000016', 'h4': '44000000-44000016'}),
)


@contextmanager
def amnezia_echo(fixture, options, *, private=FIXTURE_PRIVATE, cookie=False, cookie_trailer=0, udp_trace=None):
    port, = available_ports(1)
    with TemporaryDirectory() as temporary:
        setup = Path(temporary) / 'awg.ipc'
        entries = []
        for name, value in options.items():
            if name == 'version':
                continue
            if name == 'header-protection-key':
                value = base64.b64decode(value).hex()
            if isinstance(value, bool):
                value = str(value).lower()
            entries.append(f"{name.replace('-', '_')}={value}\n")
        setup.write_text(''.join(entries))
        variant = 'amnezia-v3' if options.get('version') == 3 else 'amnezia'
        command = [fixture, variant, str(port), private.hex(), setup]
        if cookie:
            h3 = tag(options.get('h3', 3))
            reply_type = h3.stop - 1 if options.get('version') == 3 else h3.start
            command.extend([str(options.get('s1', 0)), str(options.get('s3', 0)), str(reply_type)])
            if options.get('version') == 3:
                hp_key = base64.b64decode(options.get('header-protection-key', '')).hex() or '-'
                allow_trailers = 'true' if options.get('random-trailers') else 'false'
                command.extend([hp_key, allow_trailers, str(cookie_trailer)])
        with wireguard_process(command, udp_trace=udp_trace) as endpoint:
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
        common = LEGACY_PADDING | {'jc': 3, 'jmin': 31, 'jmax': 39}
        for label, overrides in (
            ('bad-key', {'header-protection-key': 'invalid'}),
            ('bad-header', {'h1': 'invalid'}),
            ('empty', {}),
            ('non-three-version', {'version': 17, 'h1': 31000000}),
        ):
            node = LEGACY_NODE | {'amnezia-wg-option': overrides}
            results[f'wireguard-amnezia-config-{label}'] = check_config(binary, json.dumps({'proxies': [node]}))
        for label, tags in LEGACY_HEADERS:
            options = common | tags
            trace = []
            misses = {}
            with (
                amnezia_echo(fixture, options, udp_trace=trace) as (upstream, echo),
                capture_datagrams(upstream) as (ingress, wire),
            ):
                proxy, = available_ports(1, udp=True)
                config = {
                    'mixed-port': proxy, 'proxies': [LEGACY_NODE | {'port': ingress, 'amnezia-wg-option': options}],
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
                        start = len(wire)
                        status = probe_udp(sender, proxy, socks_address(host, echo), b'amnezia udp')
                        results[f'{prefix}-udp-{name}'] = status == 'ok'
                        if status != 'ok':
                            misses[name] = {
                                'status': status,
                                'wire': [(side, len(frame)) for side, frame in wire[start:]],
                            }
                results[f'{prefix}-wire'] = wire_shape(wire, options)
            if misses:
                print(f'{prefix}: {misses}, peer={trace}', file=sys.stderr)
            sources = udp_sources(trace)
            if not sources and not misses:
                raise AssertionError('Rebuild wireguard_fixture with UDP tracing enabled')
            results[f'{prefix}-udp-shared-port'] = shared_udp_port(sources)
    return results


def cookie_wire_shape(trace, options):
    initiation = [
        packet[options['s1']:] for direction, packet in trace
        if direction == 'out' and len(packet) == options['s1'] + 148
        and identify(packet, options['s1'], tag(options['h1']))
    ]
    cookies = [
        packet[options['s3']:] for direction, packet in trace
        if direction == 'in' and len(packet) == options['s3'] + 64
        and identify(packet, options['s3'], tag(options['h3']))
    ]
    return {
        'cookie-for-first': bool(cookies and initiation) and cookies[0][4:8] == initiation[0][4:8],
        'first-zero-mac2': bool(initiation) and initiation[0][-16:] == bytes(16),
        'retry-mac2': any(packet[-16:] != bytes(16) for packet in initiation[1:]),
        'response': any(
            len(packet) == options['s2'] + 92 and identify(packet, options['s2'], tag(options['h2']))
            for direction, packet in trace if direction == 'in'
        ),
    }


def exercise_amnezia_wireguard_cookie(binary, fixture, running_service, socks_address):
    results = {}
    with stream_origin() as ready:
        for label, headers in LEGACY_HEADERS:
            options = LEGACY_PADDING | headers
            with (
                amnezia_echo(fixture, options, cookie=True) as (peer, echo),
                capture_datagrams(peer) as (endpoint, trace),
            ):
                proxy, = available_ports(1, udp=True)
                settings = {
                    'mixed-port': proxy,
                    'proxies': [LEGACY_NODE | {'port': endpoint, 'amnezia-wg-option': options}],
                    'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Amnezia'],
                }
                prefix = f'wireguard-amnezia-cookie-{label}'
                with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=0.4) as sender:
                    wait_for_stream(proxy, ready)
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        if echo_udp(sender, proxy, socks_address(IPV4, echo), b'cookie response'):
                            results[f'{prefix}-udp-ipv4'] = True
                            break
                    else:
                        results[f'{prefix}-udp-ipv4'] = False
                    results[f'{prefix}-tcp-ipv6'] = stream_probe(
                        proxy, IPV6, echo, b'cookie challenge', timeout=5,
                    )
                results[f'{prefix}-wire'] = cookie_wire_shape(trace, options)
    return results
