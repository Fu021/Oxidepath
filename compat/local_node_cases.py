import json
import socket
import struct

from controller_cases import LOOPBACK, request
from dns_cases import decode_dns_reply, dns_upstream, wire_name
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin, wait_for_stream
from udp_cases import udp_socket


NAME = 'canonical.test.'
PAYLOAD = struct.pack('!6H', 243, 0x0100, 1, 0, 0, 0) + wire_name(NAME) + struct.pack('!HH', 1, 1)
TARGET_PORT = 1053
PROXY_FIELDS = ('type', 'udp', 'tfo', 'mptcp', 'interface', 'routing-mark', 'dialer-proxy')


def summarize(payload):
    answer = decode_dns_reply(payload, NAME, 'A', 243)
    return {'flags': answer['flags'], 'addresses': [record[-1] for record in answer['answers']]}


def probe_tcp(proxy, host, open_local, socks_request):
    with open_local(proxy) as client, client.makefile('rb') as stream:
        handshake = socks_request(client, stream, 1, host, TARGET_PORT)
        try:
            client.sendall(struct.pack('!H', len(PAYLOAD)) + PAYLOAD)
            size = stream.read(2)
        except (BrokenPipeError, ConnectionResetError):
            size = b''
        response = summarize(stream.read(struct.unpack('!H', size)[0])) if size else None
        return {'reply': handshake['header'], 'dns': response}


def probe_udp(proxy, host, socks_address):
    with udp_socket(timeout=.55) as sender:
        sender.sendto(b'\x00\x00\x00' + socks_address(host, TARGET_PORT) + PAYLOAD, (LOOPBACK, proxy))
        try:
            response, source = sender.recvfrom(65535)
        except TimeoutError:
            return None
        assert source == (LOOPBACK, proxy)
        assert response[:4] == b'\x00\x00\x00\x01'
        origin = socket.inet_ntoa(response[4:8])
        assert struct.unpack('!H', response[8:10])[0] == TARGET_PORT
        return {'origin': origin, 'dns': summarize(response[10:])}


def dns_messages(binary, running_process, open_local, socks_request, socks_address):
    """复用同一 TCP 连接和同一 UDP 源端口，比对分帧、截断、内容及后续请求。"""
    from contextlib import closing
    import hashlib

    from dns_wire_cases import Upstream, padded_query, parse, q

    def observe(payload):
        reply = parse(payload)
        assert not reply.get('err') and not reply.get('trailing'), reply
        # TTL 可以随缓存时间减少。按原顺序核对每条记录的名称、类型、类别和内容。
        rows = [row[:4] + row[5:] for row in reply['rr']]
        return {
            'id': struct.unpack_from('!H', payload)[0],
            'flags': reply['flags'], 'length': reply['len'], 'counts': reply['counts'],
            'records': hashlib.sha256(json.dumps(rows).encode()).hexdigest(),
        }

    def frame(data):
        return struct.pack('!H', len(data)) + data

    def read(stream):
        size = stream.read(2)
        if not size:
            return None
        return observe(stream.read(struct.unpack('!H', size)[0]))

    target = '127.0.0.3'
    header = bytes(3) + socks_address(target, TARGET_PORT)
    results = {}
    with closing(Upstream()) as server, stream_origin() as ready:
        proxy, listener = available_ports(2, udp=True)
        config = json.dumps({
            'mixed-port': proxy, 'proxies': [{'name': 'Local', 'type': 'dns'}],
            'dns': {'enable': True, 'listen': f'{LOOPBACK}:{listener}',
                    'nameserver': [f'tcp://{LOOPBACK}:{server.port}']},
            'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Local'],
        })
        with running_process(binary, config, proxy):
            wait_for_stream(proxy, ready)
            with open_local(proxy) as client, client.makefile('rb') as stream, udp_socket(timeout=3) as sender:
                socks_request(client, stream, 1, target, TARGET_PORT)
                for i, name in enumerate(('bigtxt', 'longtxt', 'manya')):
                    for j, limit in enumerate((None, 512, 1232, 2048, 4096)):
                        ident = i * 10 + j + 1
                        query = q(f'{name}.local.test.', 1 if name == 'manya' else 16, ident=ident,
                                  edns=(limit, 0, b'') if limit else None)
                        label = f'{name}-{limit or "plain"}'
                        client.sendall(frame(query))
                        results[f'dns-tcp-{label}'] = read(stream)
                        sender.sendto(header + query, (LOOPBACK, proxy))
                        reply, source = sender.recvfrom(65535)
                        assert source == (LOOPBACK, proxy) and reply.startswith(header)
                        results[f'dns-udp-{label}'] = observe(reply[len(header):])
                client.sendall(frame(padded_query(16384)) + frame(padded_query(512)))
                results['dns-tcp-pipeline'] = [read(stream), read(stream)]
                try:
                    client.sendall(frame(padded_query(16385)))
                    results['dns-tcp-over-limit'] = read(stream)
                except (ConnectionResetError, BrokenPipeError):
                    results['dns-tcp-over-limit'] = None
            with open_local(listener) as client, client.makefile('rb') as stream:
                for size in (16384, 16385, 32768, 512):
                    client.sendall(frame(padded_query(size)))
                    results[f'dns-listener-{size}'] = read(stream)
    return results


def reload_dns(binary, running_process, open_local, socks_request, socks_address):
    """重载 DNS 时保留 TCP 连接和 UDP 源端口，用不同查询名检查是否还在访问旧上游。"""
    from dns_cases import upstream_response

    proxy, api = available_ports(2)
    stages = ('before', 'replace', 'disabled', 'enabled', 'restore')
    target = '127.0.0.3'

    def upstream(ip):
        records = {(f'{stage}.test.', 1): (ip, 60) for stage in stages}
        return dns_upstream(lambda req, hits, proto: upstream_response(req, hits, proto, records))

    def config(server, enabled=True):
        return json.dumps({
            'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}',
            'proxies': [{'name': 'Local', 'type': 'dns'}],
            'proxy-groups': [{'name': 'Choice', 'type': 'select', 'proxies': ['Local']}],
            'dns': {'enable': enabled, 'nameserver': [f'{LOOPBACK}:{server.server_address[1]}']},
            'rules': ['MATCH,Choice'],
        })

    def answers(tcp, stream, udp, name):
        payload = PAYLOAD[:12] + wire_name(name) + PAYLOAD[-4:]

        def read(packet):
            reply = decode_dns_reply(packet, name, 'A', 243)
            return [reply['flags'], [record[-1] for record in reply['answers']]]

        tcp.sendall(struct.pack('!H', len(payload)) + payload)
        size, = struct.unpack('!H', stream.read(2))
        tcp_reply = read(stream.read(size))
        address = socks_address(target, TARGET_PORT)
        udp.sendto(bytes(3) + address + payload, (LOOPBACK, proxy))
        response = udp.recv(65535)
        assert response.startswith(bytes(3) + address)
        return {'tcp': tcp_reply, 'udp': read(response[3 + len(address):])}

    results = {}
    with upstream('192.0.2.1') as old, upstream('192.0.2.2') as new, running_process(binary, config(old), proxy):
        wait_for_controller(api)
        with open_local(proxy) as tcp, tcp.makefile('rb') as stream, udp_socket(timeout=3) as udp:
            socks_request(tcp, stream, 1, target, TARGET_PORT)
            for stage in stages:
                if stage != 'before':
                    selected = old if stage == 'restore' else new
                    apply = request(api, '/configs', 'PUT', value={'payload': config(selected, stage != 'disabled')})
                    assert apply['status'] == 204, apply
                name = f'{stage}.test.'
                current = answers(tcp, stream, udp, name)
                with open_local(proxy) as fresh, fresh.makefile('rb') as reader, udp_socket(timeout=3) as sender:
                    socks_request(fresh, reader, 1, target, TARGET_PORT)
                    expected = answers(fresh, reader, sender, name)
                current['same-as-new'] = current == expected
                # 在原会话上重复第一轮的查询名，检查已缓存的数据也随当前配置切换。
                current['cached-same-as-new'] = answers(tcp, stream, udp, 'before.test.') == expected
                results[f'reload-{stage}'] = current
        for label, server in (('old', old), ('new', new)):
            results[f'reload-{label}-queries'] = sorted({name for _, name, _ in server.queries})
    return results


def exercise_local_nodes(binary, running_process, check_config, open_local, socks_request, socks_address):
    results = {}
    with stream_origin() as ready, dns_upstream() as upstream:
        for label, kind, dns_enabled in (('dns', 'dns', True), ('dns-disabled', 'dns', False), ('reject', 'reject', True)):
            proxy, api = available_ports(2)
            node = {
                'name': 'Local', 'type': kind, 'tfo': True, 'mptcp': True,
                'interface-name': 'unknown', 'routing-mark': 991, 'udp': False, 'drop': True,
            }
            config = {
                'mixed-port': proxy, 'external-controller': f'{LOOPBACK}:{api}', 'proxies': [node],
                'dns': {'enable': dns_enabled, 'nameserver': [f'{LOOPBACK}:{upstream.server_address[1]}']},
                'proxy-groups': [{'name': 'Choice', 'type': 'select', 'proxies': ['Local']}],
                'rules': [f'DST-PORT,{ready},DIRECT', 'MATCH,Choice'],
            }
            serialized = json.dumps(config)
            results[f'{label}-config'] = check_config(binary, serialized)
            with running_process(binary, serialized, proxy):
                wait_for_controller(api)
                wait_for_stream(proxy, ready)
                fields = request(api, '/proxies/Local')['body']
                results[f'{label}-view'] = {field: fields.get(field) for field in PROXY_FIELDS}
                for target, host in (('ip', '127.0.0.3'), ('host', 'unresolved-origin.invalid')):
                    results[f'{label}-{target}-tcp'] = probe_tcp(proxy, host, open_local, socks_request)
                    results[f'{label}-{target}-udp'] = probe_udp(proxy, host, socks_address)
    results.update(dns_messages(binary, running_process, open_local, socks_request, socks_address))
    results.update(reload_dns(binary, running_process, open_local, socks_request, socks_address))
    return {f'local-node-{key}': value for key, value in results.items()}
