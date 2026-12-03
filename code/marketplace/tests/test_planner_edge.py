import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from test_nginx import nginx_environment
from test_live import NetworkClient

pytestmark=pytest.mark.live


def test_edge_request_budget_returns_json_and_normal_routes_recover(tmp_path,record_property):
    with nginx_environment(tmp_path) as stack:
        _,port,ca,*_=stack
        client=NetworkClient(port,ca)
        # A concurrent burst tests the configured request budget independently of
        # TLS handshake speed on the machine running the suite.
        def burst(index):
            worker=NetworkClient(port,ca)
            return [worker.call('GET','/api/v1/products') for _ in range(22 if index<2 else 21)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            replies=[reply for group in pool.map(burst,range(8)) for reply in group]
        assert all(status in {200,429} for status,_,_ in replies)
        blocked=[body for status,body,_ in replies if status==429]
        assert blocked and all(set(body)=={'error','message'} for body in blocked)
        assert any(body['error']=='http_429' for body in blocked), 'The Nginx request budget must trigger before the app budget.'
        assert all('Too many' in body['message'] for body in blocked)
        assert client.call('GET','/api/v1/auth/csrf')[0]==200
        deadline=time.monotonic()+3
        while True:
            status,_,_=client.call('GET','/api/v1/products')
            if status==200: break
            assert time.monotonic()<deadline
            time.sleep(.1)
        record_property('edge_budget',f'{len(blocked)} rejected requests with 429 JSON; unaffected CSRF and resumed catalog reads succeed')
