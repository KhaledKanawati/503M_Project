"""Real HTTPS acceptance checks against a fresh demo, not a production/customer store."""
from datetime import datetime,timedelta,timezone
from http.client import HTTPSConnection
from http.cookies import SimpleCookie
from pathlib import Path
import base64,hashlib,hmac,json,secrets,ssl,struct,time
from urllib.parse import urlsplit


def totp(secret,at=None):
    raw=hmac.new(base64.b32decode(secret),struct.pack('>Q',int(time.time() if at is None else at)//30),hashlib.sha1).digest()
    offset=raw[-1]&15
    return f'{(struct.unpack(">I",raw[offset:offset+4])[0]&0x7fffffff)%1000000:06}'


class Client:
    def __init__(self,certificate,port=8443):
        self.context=ssl.create_default_context(cafile=str(certificate));self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.port=port;self.cookie=None;self.csrf=None

    def call(self,method,path,body=None,*,headers=None,host='127.0.0.1',port=None):
        values={**(headers or {})}
        if host=='127.0.0.1':
            if self.cookie:values['Cookie']=self.cookie
            if body is not None and self.csrf:values.setdefault('X-CSRF-Token',self.csrf)
        if body is not None and not isinstance(body,bytes):
            body=json.dumps(body).encode();values.setdefault('Content-Type','application/json')
        conn=HTTPSConnection(host,port or self.port,context=self.context,timeout=40)
        try:
            conn.request(method,path,body,values);response=conn.getresponse();raw=response.read(6*1024*1024)
            data=json.loads(raw) if raw and response.headers.get_content_type()=='application/json' else raw
            if response.getheader('Set-Cookie'):
                jar=SimpleCookie(response.getheader('Set-Cookie'))
                if '__Host-market_session' in jar:self.cookie='__Host-market_session='+jar['__Host-market_session'].value
            if isinstance(data,dict) and 'csrf_token' in data:self.csrf=data['csrf_token']
            return response.status,data,dict(response.headers)
        finally:conn.close()


def login_load(certificate,port=8443):
    from concurrent.futures import ThreadPoolExecutor
    guest=Client(certificate,port)
    assert guest.call('GET','/api/v1/auth/csrf')[0]==200
    def attempt(_):
        client=Client(certificate,port);client.cookie=guest.cookie;client.csrf=guest.csrf
        status,body,_=client.call('POST','/api/v1/auth/login',{'email':'bulk-check@market.example','password':'Wrong demo password 2026!'})
        assert status in {401,429} and isinstance(body,dict)
        return status
    with ThreadPoolExecutor(max_workers=24) as pool:statuses=list(pool.map(attempt,range(24)))
    assert guest.call('GET','/api/v1/products')[0]==200
    return statuses


def verify_api(certificate,tickets,*,port=8443,media_port=8444,stress=True):
    checks=[]
    def expect(client,method,path,body=None,status=200,**kwargs):
        actual,data,headers=client.call(method,path,body,**kwargs)
        if kwargs.get('host')=='localhost':
            assert not any(k.lower()=='set-cookie' for k in headers)
        assert actual==status,(method,path,actual,status,data.get('error') if isinstance(data,dict) else 'non-JSON')
        if status>=400:
            assert isinstance(data,dict) and isinstance(data.get('message'),str) and data['message']
            assert not any(s in json.dumps(data) for s in ('Traceback','sqlite3.','site-packages','gateway_hmac'))
        checks.append({'method':method,'path':path,'status':actual})
        return data
    guest=Client(certificate,port)
    expect(guest,'GET','/api/v1/admin/accounts',status=401)
    products=expect(guest,'GET','/api/v1/products')['items'];assert products
    expect(guest,'GET','/api/v1/products?q=%27%20OR%201%3D1--')
    clients={}
    passwords={'buyer':'Basket Buyer 2026!','seller':'Workshop Seller 2026!','draft':'Workshop Draft 2026!',
               'admin':'Compass Admin 2026!','finance':'Ledger Finance 2026!'}
    for role in passwords:
        client=clients[role]=Client(certificate,port)
        expect(client,'GET','/api/v1/auth/csrf')
        result=expect(client,'POST','/api/v1/auth/login',{'email':role+'@market.example','password':passwords[role]},202 if role in {'admin','finance'} else 200)
        if role in {'admin','finance'}:
            assert result['mfa_required']
            setup=expect(client,'POST','/api/v1/auth/mfa/enroll',{'enrollment_ticket':tickets[role+'@market.example']})
            verified=expect(client,'POST','/api/v1/auth/mfa/verify',{'code':totp(setup['enrollment_secret'])})
            assert len(verified['recovery_codes'])==10
    admin,finance,buyer,seller,draft=[clients[r] for r in ('admin','finance','buyer','seller','draft')]
    expect(admin,'POST','/api/v1/admin/bootstrap',{'current_password':passwords['admin'],
        'new_email':'checked-admin@market.example','new_password':'Docker Rotated Admin 2026!'})
    expect(admin,'GET','/api/v1/finance/payments',status=403)
    expect(finance,'GET','/api/v1/admin/accounts',status=403)
    expect(buyer,'POST','/api/v1/finance/coupons',{},status=403)
    accounts=expect(admin,'GET','/api/v1/admin/accounts')['items']
    applicant=next(row for row in accounts if row['seller_state']=='unverified')
    listing={'name':'Docker check item','description':'Literal <img src=x onerror=alert(1)> description.','price':'4.25','stock':3}
    product=expect(seller,'POST','/api/v1/seller/products',listing,201);pid=product['id']
    expect(guest,'GET','/api/v1/products/'+pid,status=404)
    expect(buyer,'GET','/api/v1/seller/products/'+pid,status=403)
    expect(draft,'GET','/api/v1/seller/products/'+pid,status=404)
    raw=(Path(__file__).resolve().parents[2]/'demo-photos/tote.jpg').read_bytes()
    photo=expect(seller,'PUT',f'/api/v1/seller/products/{pid}/photo',raw,headers={'Content-Type':'image/jpeg'})
    preview=urlsplit(photo['photo_url']);assert preview.hostname=='localhost' and preview.port==media_port
    image=expect(guest,'GET',preview.path,host='localhost',port=media_port,
        headers={'Cookie':'forged=must-be-stripped','Authorization':'Bearer must-be-stripped'})
    assert image.startswith(b'\xff\xd8\xff')
    expect(guest,'GET',preview.path+'X',host='localhost',port=media_port,status=404)
    expect(seller,'POST',f'/api/v1/seller/products/{pid}/publish',{})
    public=expect(guest,'GET','/api/v1/products/'+pid);assert public['description']==listing['description'] and public['stock']==3
    unverified=expect(draft,'POST','/api/v1/seller/products',listing,201)
    expect(draft,'POST',f'/api/v1/seller/products/{unverified["id"]}/publish',{},403)
    expect(admin,'POST',f'/api/v1/admin/accounts/{applicant["id"]}/verify',{})
    expect(draft,'POST',f'/api/v1/seller/products/{unverified["id"]}/publish',{})
    today=datetime.now(timezone.utc).date()
    coupon='CHECK'+secrets.token_hex(3).upper()
    expect(finance,'POST','/api/v1/finance/coupons',{'code':coupon,'kind':'fixed','value':'1.00',
        'starts':str(today),'ends':str(today+timedelta(days=1)),'max_uses':1},201)
    cart={'items':[{'product_id':pid,'quantity':1}],'coupon_code':coupon}
    quote=expect(buyer,'POST','/api/v1/checkout/quote',cart);assert quote['total_cents']==325
    checkout={**cart,'shipping_address':'Docker Check Street, Beirut','card_label':'TEST-APPROVE','idempotency_key':secrets.token_hex(16)}
    expect(seller,'POST','/api/v1/checkout',checkout,403)
    expect(buyer,'POST','/api/v1/checkout',{**checkout,'total_cents':1},400)
    order=expect(buyer,'POST','/api/v1/checkout',checkout,201);oid=order['id'];assert order['status']=='Paid' and order['total_cents']==325
    retry=expect(buyer,'POST','/api/v1/checkout',checkout);assert retry['id']==oid
    expect(buyer,'POST','/api/v1/checkout',{**checkout,'shipping_address':'Changed address'},409)
    expect(buyer,'POST',f'/api/v1/orders/{oid}/deliver',{},409)
    expect(draft,'POST',f'/api/v1/seller/orders/{oid}/ship',{'tracking_number':'CHECK-1'},404)
    expect(seller,'POST',f'/api/v1/seller/orders/{oid}/ship',{'tracking_number':'CHECK-1'})
    expect(seller,'POST',f'/api/v1/seller/orders/{oid}/ship',{'tracking_number':'CHECK-2'},409)
    delivered=expect(buyer,'POST',f'/api/v1/orders/{oid}/deliver',{});assert delivered['status']=='Delivered'
    before=expect(guest,'GET','/api/v1/products/'+pid)['stock'];assert before==2
    decline={k:v for k,v in checkout.items() if k!='coupon_code'}
    decline.update(card_label='TEST-DECLINE',idempotency_key=secrets.token_hex(16))
    failed=expect(buyer,'POST','/api/v1/checkout',decline,201);assert failed['status']=='Failed'
    assert expect(guest,'GET','/api/v1/products/'+pid)['stock']==before
    payments=expect(finance,'GET','/api/v1/finance/payments')['items']
    assert len([p for p in payments if p['order_id']==oid])==1
    # Media remains a scoped capability, and revocation checks its original session.
    expect(seller,'POST','/api/v1/auth/logout',{},204)
    expect(guest,'GET',preview.path,host='localhost',port=media_port,status=404)
    # Concurrent password work must be bounded without killing normal signed-in flows.
    if stress:
        statuses=login_load(certificate,port)
        checks.append({'method':'POST x24 concurrent','path':'/api/v1/auth/login','statuses':statuses})
    expect(buyer,'GET','/api/v1/orders')
    expect(guest,'GET','/api/v1/products')
    print('HTTPS normal flows, staff MFA, role/object denial, media, payment retry, coupon and workflow checks passed.')
    return checks
