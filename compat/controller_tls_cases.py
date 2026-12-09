from contextlib import contextmanager
import json
from pathlib import Path
import signal
import socket
import ssl
from tempfile import TemporaryDirectory

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from controller_unix_cases import exchange
from reload_cases import available_ports, is_closed
from signal_reload_cases import wait_for
from tls_fixtures import certificate_authority, issue_certificate
from v2ray_h2_cases import DATA, END_HEADERS, END_STREAM, HEADERS, PREFACE, SETTINGS


SERVER_NAME = 'controller-tls.test'


@contextmanager
def tls_connection(port, context):
    with socket.create_connection((LOOPBACK, port), TIMEOUT) as client:
        with context.wrap_socket(client, server_hostname=SERVER_NAME) as secured:
            yield secured


def tls_status(port, context, token=SECRET):
    try:
        with tls_connection(port, context) as client:
            return exchange(client, 'GET', '/configs', None, token)[0]
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
        return 'rejected'


def wait_for_tls(port, context):
    wait_for(lambda: tls_status(port, context), 200)


def frame(kind, flags=0, stream=0, payload=b''):
    return len(payload).to_bytes(3, 'big') + bytes((kind, flags)) + stream.to_bytes(4, 'big') + payload


def h2_json(port, context, path, *, method='GET', closes_connection=False):
    with tls_connection(port, context) as client, client.makefile('rb') as reader:
        alpn = client.selected_alpn_protocol()
        assert alpn == 'h2', alpn
        path, host = path.encode(), SERVER_NAME.encode()
        token = f'Bearer {SECRET}'.encode()
        # Indexed method and HTTPS, followed by literal values for :path, :authority and authorization.
        headers = (bytes(({'GET': 0x82, 'POST': 0x83}[method], 0x87, 0x04)) + bytes([len(path)]) + path
                   + b'\x01' + bytes([len(host)]) + host
                   + b'\x0f\x08' + bytes([len(token)]) + token)
        client.sendall(PREFACE + frame(SETTINGS) + frame(HEADERS, END_HEADERS | END_STREAM, 1, headers))
        data = bytearray()
        while True:
            header = reader.read(9)
            if not header and closes_connection and data:
                return [alpn, json.loads(data)]
            assert len(header) == 9, 'HTTP/2 controller closed before sending a response'
            size = int.from_bytes(header[:3], 'big')
            kind, flags, stream = header[3], header[4], int.from_bytes(header[5:], 'big') & 0x7fffffff
            payload = reader.read(size)
            if kind == SETTINGS and flags == 0:
                client.sendall(frame(SETTINGS, 1))
            if kind == DATA and stream == 1:
                data.extend(payload)
                if flags & END_STREAM:
                    return [alpn, json.loads(data)]


def exercise_controller_tls(binary, running_process, check_config):
    results = {}
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        authority = certificate_authority(directory)
        wrong = directory / 'wrong'
        wrong.mkdir()
        other = certificate_authority(wrong)
        extensions = f'subjectAltName=DNS:{SERVER_NAME}\nextendedKeyUsage=serverAuth\n'
        server = issue_certificate(directory, authority, 'server', extensions)
        replacement = issue_certificate(directory, authority, 'replacement', extensions)
        client = issue_certificate(directory, authority, 'client', 'extendedKeyUsage=clientAuth\n')
        wrong_client = issue_certificate(wrong, other, 'other-client', 'extendedKeyUsage=clientAuth\n')
        trusted = ssl.create_default_context(cafile=authority[0])
        trusted.set_alpn_protocols(['http/1.1'])
        tls12 = ssl.create_default_context(cafile=authority[0])
        tls12.maximum_version = ssl.TLSVersion.TLSv1_2
        h2 = ssl.create_default_context(cafile=authority[0])
        h2.set_alpn_protocols(['h2', 'http/1.1'])
        untrusted = ssl.create_default_context(cafile=other[0])
        valid_client = ssl.create_default_context(cafile=authority[0])
        valid_client.load_cert_chain(*client)
        invalid_client = ssl.create_default_context(cafile=authority[0])
        invalid_client.load_cert_chain(*wrong_client)
        unsecured = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unsecured.check_hostname = False
        unsecured.verify_mode = ssl.CERT_NONE
        files = {'server.pem': server[0].read_text(), 'server-key.pem': server[1].read_text(),
                 'client-ca.pem': authority[0].read_text()}
        material = {'certificate': 'server.pem', 'private-key': 'server-key.pem'}
        mixed, plain, tls, unused = available_ports(4)
        config = {'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{plain}',
                  'external-controller-tls': f'{LOOPBACK}:{tls}', 'secret': SECRET, 'tls': material}
        results['config-files'] = check_config(binary, json.dumps(config),
                                             files={name: contents.encode() for name, contents in files.items()})
        with running_process(binary, json.dumps(config), mixed, files=files) as (home, process):
            wait_for_tls(tls, trusted)
            results['h1-authenticated'] = tls_status(tls, trusted)
            with tls_connection(tls, trusted) as connection:
                results['h1-alpn'] = connection.selected_alpn_protocol()
            results['tls12-authenticated'] = tls_status(tls, tls12)
            results['h1-missing-token'] = tls_status(tls, trusted, None)
            results['h1-wrong-token'] = tls_status(tls, trusted, 'wrong')
            results['h1-untrusted-server'] = tls_status(tls, untrusted)
            protocol, body = h2_json(tls, h2, '/configs')
            results['h2-mode'] = [protocol, body['mode']]
            results['plain-controller'] = wait_for(lambda: request(plain, '/version')['status'], 200)
            with tls_connection(tls, trusted) as connection:
                status, _ = exchange(connection, 'PATCH', '/configs', {'mode': 'direct'}, SECRET)
            results['tls-patch'] = status
            results['plain-shared-mode'] = request(plain, '/configs')['body']['mode']
            with tls_connection(tls, trusted) as connection:
                before = connection.getpeercert(binary_form=True)
            (home / 'server.pem').write_text(replacement[0].read_text())
            results['mismatched-key-keeps-cert'] = current_cert(tls, trusted) == before
            (home / 'server-key.pem').write_text(replacement[1].read_text())
            next_certificate = ssl.PEM_cert_to_DER_cert(replacement[0].read_text())
            results['cert-file-refresh'] = wait_for(lambda: current_cert(tls, trusted), next_certificate) != before
            payload = json.dumps(config | {'secret': 'changed', 'mode': 'global',
                                           'external-controller-tls': f'{LOOPBACK}:{unused}'})
            results['rest-reload'] = request(plain, '/configs?force=true', 'PUT', value={'payload': payload})['status']
            results['rest-reload-keeps-tls-port-and-secret'] = tls_status(tls, trusted)
            results['rest-reload-ignores-new-tls-port'] = is_closed(unused)
            (home / 'config.yaml').write_text(payload, encoding='utf-8')
            process.send_signal(signal.SIGHUP)
            results['sighup-new-port-and-secret'] = wait_for(lambda: tls_status(unused, trusted, 'changed'), 200)
            results['sighup-old-token'] = tls_status(unused, trusted)
            results['sighup-old-listener-closed'] = is_closed(tls)
        for mode in ('require', 'require-and-verify', 'verify-if-given', 'request', 'require-any'):
            mtls = {
                'require': {'client-auth-cert': 'client-ca.pem'},
                'require-and-verify': {'client-auth-type': mode, 'client-auth-cert': 'client-ca.pem'},
                'verify-if-given': {'client-auth-type': mode, 'client-auth-cert': authority[0].read_text()},
                'request': {'client-auth-type': mode},
                'require-any': {'client-auth-type': mode},
            }[mode]
            config['tls'] = material | mtls
            with running_process(binary, json.dumps(config), mixed, files=files):
                wait_for_tls(tls, valid_client)
                for label, context in (('valid', valid_client), ('missing', trusted), ('untrusted', invalid_client)):
                    results[f'mtls-{mode}-{label}'] = tls_status(tls, context)
        inline = {'certificate': files['server.pem'], 'private-key': files['server-key.pem']}
        config['tls'] = inline
        config['external-controller-tls'] = f'{LOOPBACK}:{unused}'
        for source in ('environment', 'flag'):
            env = {'CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS': f'{LOOPBACK}:{tls if source == "environment" else unused}'}
            flags = (f'-ext-ctl-tls={LOOPBACK}:{tls}',) if source == 'flag' else ()
            with running_process(binary, json.dumps(config), mixed, environment=env, extra_args=flags):
                results[f'{source}-https'] = wait_for(lambda: tls_status(tls, trusted), 200)
                results[f'{source}-yaml-port-unused'] = is_closed(unused)
        for mode, material in (('generated', {}), ('invalid-pair', {'certificate': 'missing.pem'})):
            config['tls'] = material
            config['external-controller-tls'] = f'{LOOPBACK}:{tls}'
            results[f'{mode}-config'] = check_config(binary, json.dumps(config))
            with running_process(binary, json.dumps(config), mixed):
                if mode == 'generated':
                    wait_for_tls(tls, unsecured)
                    results['generated-default-not-trusted'] = tls_status(tls, trusted)
                    results['generated-default-no-verification'] = tls_status(tls, unsecured)
                else:
                    results['invalid-pair-no-tls-listener'] = is_closed(tls)
                    results['invalid-pair-plain-controller'] = wait_for(lambda: request(plain, '/version')['status'], 200)
    return {f'controller-tls-{key}': value for key, value in results.items()}


def current_cert(port, context):
    with tls_connection(port, context) as client:
        return client.getpeercert(binary_form=True)
