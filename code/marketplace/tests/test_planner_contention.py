"""Twenty simultaneous contenders on both supported database backends."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import uuid

import pytest
from conftest import PASSWORD, http
from market.accounts import insert_user
from market.app import create_app
from market.db import connect, transaction
from market.gateway import create_gateway
from market.local import load_secret
from test_checkout import shop, TestTransport, order_body
from test_postgres_live import postgres_stack


@pytest.fixture(params=['sqlite',pytest.param('postgres',marks=pytest.mark.live)])
def contender_shop(request):
    if request.param=='sqlite':
        return request.getfixturevalue('shop'),False
    root,_=request.getfixturevalue('postgres_stack')
    key=load_secret(root,'gateway_hmac')
    gateway=create_gateway(load_secret(root,'gateway_database').decode(),key=key)
    app=create_app(load_secret(root,'marketplace_database').decode(),pii_key=load_secret(root,'pii'),
        lookup_key=load_secret(root,'lookup'),payment_client=TestTransport(gateway,key))
    return app,True


@pytest.mark.parametrize('target',['stock','coupon','same_key'])
def test_twenty_concurrent_stock_coupon_and_retry_contenders(contender_shop,target,record_property):
    app,is_pg=contender_shop
    gateway_db=connect(app.config['PAYMENT_CLIENT'].app.config['DATABASE'])
    before_charges=gateway_db.execute('SELECT count(*) FROM charges').fetchone()[0]
    gateway_db.close()
    db=connect(app.config['DATABASE']); tag=uuid.uuid4().hex[:8]
    with app.app_context(),transaction(db,write=True):
        seller=insert_user(db,f'seller-{tag}@test.example','Race Seller','+96170123456',PASSWORD,'buyer','verified','Race Shop')
        buyers=[insert_user(db,f'race-{tag}-{i}@test.example',f'Race Buyer {i}','+96170123456',PASSWORD) for i in range(1 if target=='same_key' else 20)]
        item=uuid.uuid4().hex
        quantity=1 if target=='stock' else 20
        db.execute("INSERT INTO products(id,seller_id,name,description,price_cents,stock,status) VALUES (?,?,?,?,?,?,'Published')",
                   (item,seller,'Contended notebook','Last allocation test',105,quantity))
        code='RACE'+tag.upper()
        if target=='coupon':
            db.execute("INSERT INTO coupons(code,kind,value,starts,ends,max_uses) VALUES (?,'percentage',5000,'2020-01-01','2099-01-01',1)",(code,))
    db.close()
    clients=[]
    # Create real opaque sessions through the same helper used by the account service.
    # Distinct fixture addresses prevent one shared NAT budget from hiding DB contention.
    from flask import g
    from market.accounts import new_session
    for i in range(20):
        client=app.test_client(); client.environ_base['REMOTE_ADDR']=f'198.51.100.{i+1}'
        with app.test_request_context(base_url='https://127.0.0.1:8443'):
            g.session=None; g.user=None
            response=new_session(buyers[0] if target=='same_key' else buyers[i])
            csrf=response.json['csrf_token']
            cookie=response.headers['Set-Cookie'].split(';',1)[0].split('=',1)[1]
        client.set_cookie('__Host-market_session',cookie,domain='127.0.0.1',secure=True)
        clients.append((client,csrf))
    shared=order_body(item); barrier=Barrier(20)
    def send(i):
        body=shared if target=='same_key' else order_body(item,**({'coupon_code':code} if target=='coupon' else {}))
        barrier.wait(timeout=15)
        return http(clients[i][0],'POST','/api/v1/checkout',body,clients[i][1])
    with ThreadPoolExecutor(max_workers=20) as pool:
        responses=list(pool.map(send,range(20)))
    statuses=[r.status_code for r in responses]
    assert statuses.count(201)==1,statuses
    if target=='same_key':
        assert set(statuses)<={200,201,429} and statuses.count(200)==7 and statuses.count(429)==12,statuses
        assert len({r.json['id'] for r in responses if r.status_code<300})==1
    else:
        assert statuses.count(409)==19,statuses
    db=connect(app.config['DATABASE'])
    try:
        assert db.execute('SELECT stock FROM products WHERE id=?',(item,)).fetchone()[0]==quantity-1
        assert db.execute('SELECT count(*) FROM orders WHERE seller_id=?',(seller,)).fetchone()[0]==1
        if target=='coupon':
            assert db.execute('SELECT used FROM coupons WHERE code=?',(code,)).fetchone()[0]==1
            assert db.execute('SELECT count(*) FROM coupon_redemptions WHERE code=?',(code,)).fetchone()[0]==1
        order=db.execute('SELECT id FROM orders WHERE seller_id=?',(seller,)).fetchone()[0]
        assert db.execute('SELECT count(*) FROM payments WHERE order_id=?',(order,)).fetchone()[0]==1
    finally: db.close()
    gateway_db=connect(app.config['PAYMENT_CLIENT'].app.config['DATABASE'])
    try:
        assert gateway_db.execute('SELECT count(*) FROM charges').fetchone()[0]==before_charges+1
        from market.crypto import digest
        if target=='same_key':
            key=digest(f'marketplace-v1:{buyers[0]}:{shared["idempotency_key"]}')
            assert gateway_db.execute('SELECT count(*) FROM charges WHERE idempotency_key=?',(key,)).fetchone()[0]==1
    finally: gateway_db.close()
    record_property('contention',f'{"PostgreSQL" if is_pg else "SQLite"}: {target}; 20 simultaneous requests; statuses {statuses}; exactly one order/payment and one allocation')


@pytest.mark.parametrize('action',['ship','deliver'])
def test_twenty_simultaneous_order_transitions_have_one_winner(shop,action,record_property):
    from test_checkout import product
    from conftest import sign_in
    item,seller,seller_csrf=product(shop)
    buyer=shop.test_client(); buyer_csrf=sign_in(buyer,'buyer')
    order=http(buyer,'POST','/api/v1/checkout',order_body(item),buyer_csrf).json['id']
    ship=f'/api/v1/seller/orders/{order}/ship'
    if action=='deliver':
        assert http(seller,'POST',ship,{'tracking_number':'PLANNER-TRACK'},seller_csrf).status_code==200
    owner,csrf=(seller,seller_csrf) if action=='ship' else (buyer,buyer_csrf)
    cookie=owner.get_cookie('__Host-market_session',domain='127.0.0.1').value
    clients=[]
    for _ in range(20):
        client=shop.test_client(); client.set_cookie('__Host-market_session',cookie,domain='127.0.0.1',secure=True)
        clients.append(client)
    barrier=Barrier(20)
    def send(i):
        barrier.wait(timeout=10)
        return http(clients[i],'POST',ship if action=='ship' else f'/api/v1/orders/{order}/deliver',
                    {'tracking_number':'PLANNER-TRACK'} if action=='ship' else {},csrf)
    with ThreadPoolExecutor(max_workers=20) as pool: statuses=[r.status_code for r in pool.map(send,range(20))]
    assert statuses.count(200)==1 and statuses.count(409)==19,statuses
    detail=http(buyer,'GET',f'/api/v1/orders/{order}')
    assert detail.json['status']==('Shipped' if action=='ship' else 'Delivered')
    record_property('transition_race',f'{action}: one 200 and nineteen 409 conflicts; no repeated transition')
