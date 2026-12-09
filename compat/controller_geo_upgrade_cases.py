import json
import threading

from controller_cases import LOOPBACK, SECRET, TIMEOUT, request
from geosite_cases import field, geosite_data
from reload_cases import available_ports, wait_for_controller
from remote_provider_cases import requests_for, rule_origin, set_response
from shadowsocks_cases import stream_origin, wait_for_stream


def exercise_controller_geo_upgrade(binary, running_process):
    results = {}
    mixed, api = available_ports(2)
    site = '/sites'
    initial = geosite_data()
    domains = field(2, field(1, 3) + field(2, 'replacement.geo.test'))
    replacement = field(1, field(1, 'CN') + domains) + field(1, field(1, 'FIXTURE') + domains)
    with rule_origin() as remote, stream_origin() as origin:
        url = f'http://{LOOPBACK}:{remote.server_address[1]}{site}'
        config = {
            'mixed-port': mixed, 'external-controller': f'{LOOPBACK}:{api}', 'secret': SECRET,
            'geox-url': {
                'geosite': url, 'geoip': url + '-geoip', 'mmdb': url + '-mmdb', 'asn': url + '-asn',
            },
        }
        with running_process(binary, json.dumps(config), mixed):
            wait_for_controller(api)
            results['get'] = request(api, '/upgrade/geo')['status']
            results['unauthorized'] = request(api, '/upgrade/geo', 'POST', headers={})['status']
            results['without-database'] = request(api, '/upgrade/geo', 'POST')['status']
            results['without-download'] = len(remote.requests) == 0

        config['rules'] = ['GEOSITE,FIXTURE,REJECT', 'MATCH,DIRECT']
        with running_process(binary, json.dumps(config), mixed, files={'GeoSite.dat': initial}) as (directory, _):
            wait_for_stream(mixed, origin)
            wait_for_controller(api)
            database = next(path for path in directory.iterdir() if path.name.lower() == 'geosite.dat')
            set_response(remote, site, replacement)
            gate = threading.Event(), threading.Event()
            with remote.lock:
                remote.blocked[site] = gate
            response = []
            worker = threading.Thread(target=lambda: response.append(request(api, '/upgrade/geo', 'POST')))
            worker.start()
            try:
                assert gate[0].wait(TIMEOUT)
                results['shared-concurrent-lock'] = request(api, '/configs/geo', 'POST')
                results['serving-previous-during-update'] = database.read_bytes() == initial
            finally:
                gate[1].set()
                worker.join(TIMEOUT)
                with remote.lock:
                    del remote.blocked[site]
            results['refresh'] = response
            results['replacement-installed'] = database.read_bytes() == replacement
            results['only-requested-database'] = len(requests_for(remote, site)) == len(remote.requests) == 1
            modified = database.stat().st_mtime_ns
            results['identical-refresh'] = [
                request(api, '/upgrade/geo', 'POST')['status'], database.stat().st_mtime_ns == modified,
            ]
            set_response(remote, site, b'invalid site file')
            results['invalid-refresh'] = request(api, '/upgrade/geo', 'POST')['status']
            results['invalid-keeps-database'] = database.read_bytes() == replacement
    return {f'controller-geo-upgrade-{key}': value for key, value in results.items()}
