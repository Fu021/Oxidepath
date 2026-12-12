import json
import time

from amnezia_wireguard_cases import LEGACY_NODE, amnezia_echo
from amnezia_wireguard_timing_cases import BASE
from reload_cases import available_ports
from shadowsocks_cases import stream_origin, wait_for_stream
from udp_cases import udp_socket
from wireguard_cases import IPV4, capture_datagrams, echo_udp


def observe_idle(binary, fixture, running_service, socks_address, ready, options, persistent, samples):
    with amnezia_echo(fixture, options) as (upstream, echo), capture_datagrams(upstream) as (endpoint, trace):
        proxy, = available_ports(1, udp=True)
        node = LEGACY_NODE | {'port': endpoint, 'amnezia-wg-option': options}
        if persistent:
            node['persistent-keepalive'] = 1
        else:
            node['amnezia-wg-option'] = options | {'keepalive-timeout': '1'}
        settings = {
            'mixed-port': proxy, 'proxies': [node],
            'rules': [f'AND,((NETWORK,TCP),(DST-PORT,{ready})),DIRECT', 'MATCH,Amnezia'],
        }
        with running_service(binary, json.dumps(settings), proxy), udp_socket(timeout=2) as sender:
            wait_for_stream(proxy, ready)
            target = socks_address(IPV4, echo)
            # Only start measuring once a data packet has been echoed. A cold
            # tunnel may send its own keepalive before any UDP payload arrives.
            if not any(echo_udp(sender, proxy, target, b'warm' + bytes([n])) for n in range(3)):
                raise RuntimeError('AmneziaWG v3 UDP session did not become ready')
            offset = options.get('s4', 0)
            lengths = []
            for index in range(samples):
                start = len(trace)
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    size = next((len(frame) for direction, frame in trace[start:]
                                 if direction == 'out' and frame[offset:offset + 4] == b'\x04\0\0\0'), None)
                    if size is not None:
                        lengths.append(size - offset)
                        break
                    time.sleep(0.02)
                else:
                    raise RuntimeError(f'AmneziaWG v3 idle packet missing after {lengths}')
                if not echo_udp(sender, proxy, target, b'after idle' + bytes([index])):
                    return lengths, False
            return lengths, True


def exercise_amnezia_keepalive(binary, fixture, running_service, socks_address):
    results = {}
    with stream_origin() as ready:
        for mode in ('timeout', 'persistent'):
            for label, overrides, minimum, maximum in (
                ('plain', {}, 32, 32),
                ('fixed', {'content-padding-addition': '17'}, 49, 49),
                ('range', {'s4': 9, 'content-padding-addition': '19-29'}, 51, 61),
                ('trailers', {'random-trailers': True}, 32, 499),
                ('both', {'s4': 9, 'content-padding-addition': '37', 'random-trailers': True}, 69, 69),
            ):
                samples = 3 if label == 'trailers' else 1
                lengths, relay = observe_idle(
                    binary, fixture, running_service, socks_address, ready, BASE | overrides,
                    mode == 'persistent', samples,
                )
                results[f'wireguard-amnezia-v3-idle-{mode}-{label}'] = {
                    'relay': relay,
                    'size': len(lengths) == samples and all(minimum <= n <= maximum for n in lengths),
                    'padding': any(n > 32 for n in lengths),
                }
    return results
