"""Planner acceptance checks: meaningful errors without breaking ordinary actions."""
import json
from unittest.mock import patch

import pytest
from conftest import http, sign_in
from market.db import connect
from test_checkout import shop, product, order_body, coupon, BUY, QUOTE, stock, list_count


@pytest.mark.parametrize('scenario,expected', [
    ('guest_private',401),('bad_login',401),('wrong_role',403),('wrong_role_unknown_id',403),
    ('foreign_product',404),('draft_hidden',404),('invalid_path_id',404),('unknown_route',404),
    ('bad_quantity',400),('extra_price',400),('malformed_json',400),('duplicate_json',400),
    ('wrong_type',415),('oversized',413),('wrong_method',405),('csrf',403),
    ('self_buy',403),('early_delivery',409),('missing_coupon',409),('idempotency_conflict',409),
    ('upstream_tamper',502),('literal_search',200),('normal_decline',201),('normal_lifecycle',200),
])
def test_contextual_error_contract_and_normal_actions(shop,scenario,expected,record_property):
    item,seller,seller_csrf=product(shop)
    buyer=shop.test_client(); csrf=sign_in(buyer,'buyer')
    body=order_body(item)
    before=stock(shop,item)
    if scenario=='guest_private': response=http(shop.test_client(),'GET','/api/v1/orders')
    elif scenario=='bad_login':
        response=http(buyer,'POST','/api/v1/auth/login',{'email':'buyer@test.example','password':'Incorrect passphrase 123!'},csrf)
    elif scenario=='wrong_role': response=http(buyer,'GET','/api/v1/finance/payments')
    elif scenario=='wrong_role_unknown_id': response=http(buyer,'PATCH','/api/v1/admin/accounts/not-an-id/status',{'suspended':True},csrf)
    elif scenario=='foreign_product':
        outsider=shop.test_client(); outsider_csrf=sign_in(outsider,'draft')
        response=http(outsider,'PATCH',f'/api/v1/seller/products/{item}',{'price':'0.01'},outsider_csrf)
    elif scenario=='draft_hidden':
        draft,_,_=product(shop,published=False)
        response=http(shop.test_client(),'GET','/api/v1/products/'+draft)
    elif scenario=='invalid_path_id': response=http(buyer,'GET','/api/v1/orders/not-an-id')
    elif scenario=='unknown_route': response=http(buyer,'GET','/api/v1/private-export')
    elif scenario=='bad_quantity': response=http(buyer,'POST',BUY,order_body(item,items=[{'product_id':item,'quantity':True}]),csrf)
    elif scenario=='extra_price': response=http(buyer,'POST',BUY,{**body,'total_cents':1},csrf)
    elif scenario in {'malformed_json','duplicate_json'}:
        raw=b'{broken' if scenario=='malformed_json' else b'{"items":[],"items":[]}'
        response=http(buyer,'POST',QUOTE,token=csrf,data=raw,content_type='application/json')
    elif scenario=='wrong_type': response=http(buyer,'POST',BUY,token=csrf,data=b'items=x',content_type='application/x-www-form-urlencoded')
    elif scenario=='oversized': response=http(buyer,'POST',BUY,token=csrf,data=b'x'*16385,content_type='application/json')
    elif scenario=='wrong_method':
        response=http(buyer,'DELETE','/api/v1/products')
        assert 'GET' in response.headers['Allow']
    elif scenario=='csrf': response=http(buyer,'POST',BUY,body)
    elif scenario=='self_buy': response=http(seller,'POST',BUY,body,seller_csrf)
    elif scenario=='early_delivery':
        paid=http(buyer,'POST',BUY,body,csrf); assert paid.status_code==201
        response=http(buyer,'POST',f'/api/v1/orders/{paid.json["id"]}/deliver',{},csrf)
    elif scenario=='missing_coupon': response=http(buyer,'POST',QUOTE,{'items':body['items'],'coupon_code':'UNKNOWN'},csrf)
    elif scenario=='idempotency_conflict':
        assert http(buyer,'POST',BUY,body,csrf).status_code==201
        response=http(buyer,'POST',BUY,{**body,'shipping_address':'Changed destination Beirut'},csrf)
    elif scenario=='upstream_tamper':
        shop.config['PAYMENT_CLIENT'].change={'decision':'Declined'}
        response=http(buyer,'POST',BUY,body,csrf)
    elif scenario=='literal_search':
        response=http(buyer,'GET','/api/v1/products',query_string={'q':"' OR 1=1; $(whoami) <script>alert(1)</script>"})
        assert response.json['items']==[]
    elif scenario=='normal_decline':
        coupon(shop)
        response=http(buyer,'POST',BUY,order_body(item,card_label='TEST-DECLINE',coupon_code='HALF'),csrf)
        assert response.json['status']=='Failed'
        assert stock(shop,item)==before and list_count(shop,'coupon_redemptions')==0
    elif scenario=='normal_lifecycle':
        coupon(shop)
        body['coupon_code']='HALF'
        for _ in range(2):
            quote=http(buyer,'POST',QUOTE,{'items':body['items'],'coupon_code':'HALF'},csrf)
            assert quote.status_code==200 and quote.json['total_cents']==52
        assert list_count(shop,'coupon_redemptions')==0
        paid=http(buyer,'POST',BUY,body,csrf); assert paid.status_code==201
        replay=http(buyer,'POST',BUY,body,csrf)
        assert replay.status_code==200 and replay.json['id']==paid.json['id']
        order=paid.json['id']
        shipped=http(seller,'POST',f'/api/v1/seller/orders/{order}/ship',{'tracking_number':'PLANNER-123'},seller_csrf)
        assert shipped.status_code==200
        response=http(buyer,'POST',f'/api/v1/orders/{order}/deliver',{},csrf)
        assert response.json['status']=='Delivered' and stock(shop,item)==before-1
    assert response.status_code==expected,(scenario,response.status_code,response.json)
    assert response.is_json and response.headers['X-Request-ID']
    if expected>=400:
        assert set(response.json)=={'error','message'}
        assert all(isinstance(response.json[k],str) and response.json[k] for k in ('error','message'))
        assert all(word not in response.get_data(as_text=True) for word in ('Traceback','password_hash','sqlite3','DPAPI'))
        if scenario not in {'early_delivery','idempotency_conflict'}:
            assert stock(shop,item)==before and list_count(shop,'orders')==0
    record_property('observed_contract',json.dumps({'scenario':scenario,'status':expected,'error':response.json.get('error')}))


def test_catalog_read_budget_resists_forwarding_spoof_and_recovers(shop):
    client=shop.test_client()
    # Test the window boundary without sleeping or weakening production settings.
    with patch('market.http.time.time',return_value=100000):
        for i in range(180):
            assert http(client,'GET','/api/v1/products',headers={'X-Forwarded-For':f'203.0.113.{i}'}).status_code==200
        limited=http(client,'GET','/api/v1/products')
        assert limited.status_code==429 and int(limited.headers['Retry-After'])>0
        assert http(client,'GET','/api/v1/products/'+'f'*32).status_code==429
        assert http(client,'GET','/assets/app.js').status_code==200
    with patch('market.http.time.time',return_value=100061):
        assert http(client,'GET','/api/v1/products').status_code==200


def test_policy_target_and_committed_coupon_audit(shop,caplog):
    caplog.set_level('INFO',logger='market.audit')
    item,_,_=product(shop)
    rival=shop.test_client(); token=sign_in(rival,'draft')
    assert http(rival,'PATCH',f'/api/v1/seller/products/{item}',{'price':'0.01'},token).status_code==404
    buyer=shop.test_client(); csrf=sign_in(buyer,'buyer')
    coupon(shop)
    order=http(buyer,'POST',BUY,order_body(item,coupon_code='HALF'),csrf)
    assert order.status_code==201
    events=[json.loads(r.message) for r in caplog.records if r.name=='market.audit']
    assert any(e['event']=='authorization' and e.get('outcome')=='deny' and e.get('target')==item and e.get('policy')=='P1' for e in events)
    used=[e for e in events if e['event']=='coupon_redemption']
    assert len(used)==1 and used[0]['order_id']==order.json['id'] and used[0]['subject']==shop.config['IDS']['buyer']
    assert 'HALF' not in json.dumps(used)
