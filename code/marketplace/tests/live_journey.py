"""Real HTTPS journeys for a fresh disposable store. No policy or rate-limit bypasses.

Called by docker.py verify --comprehensive. Only sanitized request evidence is retained.
"""
import ast
import hashlib
import json
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from deploy.docker.verify_stack import Client, totp

ROOT = Path(__file__).resolve().parents[1]
API = '/api/v1'


def slide_payloads():
    """Reuse the exact checked-in course payloads, without importing pytest fixtures."""
    tree = ast.parse((ROOT/'tests/test_slide_inputs.py').read_text(encoding='utf-8'))
    return {node.targets[0].id: ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id.endswith('_PROBES')}


class Journey:
    def __init__(self, certificate, tickets, checkpoint=None):
        self.certificate, self.tickets, self.checkpoint = certificate, tickets, checkpoint
        self.clients = {}
        self.cases = []
        self.secrets = set(tickets.values())
        self.samples = {}
        self.positive = set()

    def client(self, name):
        if name not in self.clients:
            self.clients[name] = Client(self.certificate)
        return self.clients[name]

    def clean(self, value):
        if isinstance(value, bytes):
            return {'binary_bytes': len(value), 'sha256': hashlib.sha256(value).hexdigest()}
        if isinstance(value, dict):
            return {k: '<redacted>' if k.lower() in {'password', 'current_password', 'new_password',
                    'enrollment_ticket', 'enrollment_secret', 'recovery_codes', 'csrf_token', 'code',
                    'cookie', 'set-cookie', 'x-csrf-token'} else self.clean(v) for k,v in value.items()}
        if isinstance(value, list):
            return [self.clean(v) for v in value]
        if isinstance(value, str):
            for secret in sorted(self.secrets, key=len, reverse=True):
                value = value.replace(secret, '<redacted>')
            # Signed photo capabilities are never included in shared evidence.
            return re.sub(r'/media/[A-Za-z0-9_.-]+', '/media/<redacted-capability>', value)
        return value

    def call(self, actor, name, method, path, body=None, status=200, *, category='legitimate', check=None, **kwargs):
        client = self.client(actor)
        actual, data, headers = client.call(method, path, body, **kwargs)
        for secret in (client.cookie, client.csrf):
            if secret: self.secrets.add(secret)
        if isinstance(data, dict):
            for field in ('enrollment_secret', 'csrf_token'):
                if data.get(field): self.secrets.add(data[field])
            self.secrets.update(data.get('recovery_codes', []))
        wanted = {status} if isinstance(status, int) else set(status)
        row = {'id': f'HTTP-{len(self.cases)+1:04}', 'actor': actor, 'scenario': name,
               'category': category, 'method': method, 'path': self.clean(path),
               'host': kwargs.get('host', '127.0.0.1'), 'port': kwargs.get('port', 8443),
               'request': self.clean(body), 'request_headers': self.clean(kwargs.get('headers', {})),
               'expected_status': sorted(wanted), 'actual_status': actual,
               'response': self.clean(data), 'passed': False}
        self.cases.append(row)
        try:
            assert actual in wanted, (name, actual, wanted, data if not isinstance(data, bytes) else 'binary')
            assert headers.get('X-Content-Type-Options') == 'nosniff', name
            assert 'no-store' in headers.get('Cache-Control', ''), name
            if actual >= 400 and method != 'HEAD':
                assert isinstance(data, dict) and data.get('error') and data.get('message'), name
                assert not any(term in json.dumps(data) for term in ('Traceback', 'site-packages', 'sqlite3.', 'gateway_hmac')), name
            if check is not None: assert check(data), name
            row['passed'] = True
            if category == 'legitimate' and actual < 400:
                self.positive.add((method.lower(), self.route(path)))
                self.samples.setdefault((method, self.route(path)), (actor,path,body,kwargs))
            return data
        finally:
            if self.checkpoint:
                self.checkpoint.write_text(json.dumps({'cases': self.cases}, indent=2)+'\n', encoding='utf-8')
            time.sleep(.065)  # Do not accidentally test an edge burst budget in a functional case.

    @staticmethod
    def route(path):
        path = path.split('?', 1)[0]
        if path.startswith('/media/'): return '/media/{token}'
        if path.startswith('/api/v1/admin/accounts/'):
            return re.sub(r'/[0-9a-f]{32}(?=/|$)', '/{account_id}', path)
        key = 'product_id' if '/products/' in path else 'order_id'
        return re.sub(r'/[0-9a-f]{32}(?=/|$)', '/{'+key+'}', path)

    def sign_in(self, actor, email, password, *, staff=False):
        self.call(actor, 'Get session-bound CSRF', 'GET', API+'/auth/csrf')
        data = self.call(actor, 'Password sign in', 'POST', API+'/auth/login',
                         {'email':email,'password':password}, 202 if staff else 200)
        if staff:
            self.call(actor, 'Password proof grants no staff access', 'GET', API+'/auth/me', status=401, category='attack')
            self.call(actor, 'Forged operator ticket is rejected', 'POST', API+'/auth/mfa/enroll',
                      {'enrollment_ticket':'A'*43},401,category='attack')
            setup = self.call(actor, 'Redeem operator enrollment ticket', 'POST', API+'/auth/mfa/enroll',
                             {'enrollment_ticket':self.tickets[email]})
            valid_codes={totp(setup['enrollment_secret'],time.time()+offset) for offset in (-30,0,30)}
            wrong_code=next(f'{n:06}' for n in range(4) if f'{n:06}' not in valid_codes)
            self.call(actor, 'Invalid second factor grants no identity', 'POST', API+'/auth/mfa/verify',
                      {'code':wrong_code},401,category='attack')
            self.call(actor, 'Verify authenticator and receive recovery codes', 'POST', API+'/auth/mfa/verify',
                      {'code':totp(setup['enrollment_secret'])}, check=lambda d: len(d['recovery_codes'])==10)
        return data


def run(certificate, tickets, checkpoint=None):
    j = Journey(certificate, tickets, checkpoint)
    call = j.call
    guest = j.client('guest')
    catalog = call('guest','Browse published listings','GET',API+'/products')['items']
    seed_id = catalog[0]['id']
    for role, password in [('admin','Compass Admin 2026!'),('finance','Ledger Finance 2026!'),
                           ('buyer','Basket Buyer 2026!'),('buyer2','Basket Second 2026!'),
                           ('seller','Workshop Seller 2026!'),('draft','Workshop Draft 2026!')]:
        j.sign_in(role, role+'@market.example', password, staff=role in {'admin','finance'})
    call('admin','Bootstrap gates staff operations','GET',API+'/admin/accounts',status=403,category='attack')
    call('admin','Rotate both default admin credentials','POST',API+'/admin/bootstrap',
         {'current_password':'Compass Admin 2026!', 'new_email':'journey-admin@market.example',
          'new_password':'Journey Rotated Admin 2026!'})
    call('owner','Create anonymous session','GET',API+'/auth/csrf')
    registration={'email':'journey-owner@market.example','full_name':'Journey Store Owner',
                  'phone':'+96170123456','password':'Journey Owner 2026!'}
    call('owner','Register a new Buyer','POST',API+'/auth/register',registration,202)
    j.sign_in('owner',registration['email'],registration['password'])
    owner_id=call('owner','Read own profile','GET',API+'/auth/me')['id']
    call('owner','Buyer applies to sell','POST',API+'/seller/application',{'store_name':'Journey Goods'},201)
    profile=call('owner','Seller retains Buyer permission','GET',API+'/auth/me')
    assert profile['roles']==['buyer','seller'] and profile['seller_state']=='unverified'
    listing={'name':'Journey product','description':'A real end-to-end listing.','price':'1.05','stock':20}
    product=call('owner','Create a Draft listing','POST',API+'/seller/products',listing,201);pid=product['id']
    base=API+'/seller/products/'+pid
    call('guest','Draft cannot be discovered','GET',API+'/products/'+pid,status=404,category='attack')
    call('owner','Unverified seller cannot publish','POST',base+'/publish',{},403,category='attack')
    photo=(ROOT/'demo-photos/tote.jpg').read_bytes()
    preview=call('owner','Upload and rebuild a product photo','PUT',base+'/photo',photo,headers={'Content-Type':'image/jpeg'})
    preview_path=urlsplit(preview['photo_url']).path
    call('guest','Owner preview renders without cookies','GET',preview_path,host='localhost',port=8444,
         check=lambda d:d.startswith(b'\xff\xd8\xff'))
    call('owner','Read own photo alias','GET',base+'/photo',status=302)
    call('owner','Edit own listing','PATCH',base,{'description':'Updated description, visible stock and photo.'})
    call('admin','List accounts','GET',API+'/admin/accounts')
    call('admin','Verify the new seller','POST',f'{API}/admin/accounts/{owner_id}/verify',{})
    call('owner','Verified owner publishes','POST',base+'/publish',{})
    call('guest','Published details are visible','GET',API+'/products/'+pid,
         check=lambda d:d['stock']==20 and d['description'].startswith('Updated'))
    call('guest','Public photo alias points to separate origin','GET',API+'/products/'+pid+'/photo',status=302)
    call('owner','Unpublish own product','POST',base+'/unpublish',{})
    call('guest','Unpublished photo remains private','GET',API+'/products/'+pid+'/photo',status=404,category='attack')
    call('owner','Republish own product','POST',base+'/publish',{})
    call('owner','Remove own photo','DELETE',base+'/photo',{},204)
    call('owner','Replace removed photo','PUT',base+'/photo',photo,headers={'Content-Type':'image/jpeg'})
    today=datetime.now(timezone.utc).date()
    coupon={'code':'JOURNEYHALF','kind':'percentage','value':'50.00','starts':str(today),
            'ends':str(today+timedelta(days=1)),'max_uses':2}
    call('finance','Create percentage coupon','POST',API+'/finance/coupons',coupon,201)
    call('finance','Create fixed coupon','POST',API+'/finance/coupons',
         {**coupon,'code':'JOURNEYFIX','kind':'fixed','value':'100.00'},201)
    cart={'items':[{'product_id':pid,'quantity':1}],'coupon_code':coupon['code']}
    quote=call('buyer','Preview coupon with half-up rounding','POST',API+'/checkout/quote',cart)
    assert quote['discount_cents']==53 and quote['total_cents']==52
    order_body={**cart,'shipping_address':'Journey Street 12, Beirut','card_label':'TEST-APPROVE',
                'idempotency_key':secrets.token_hex(16)}
    order=call('buyer','Approve payment and create Paid order','POST',API+'/checkout',order_body,201)
    oid=order['id']; assert order['status']=='Paid' and order['total_cents']==52
    call('buyer','Exact retry returns one original order','POST',API+'/checkout',order_body,
         check=lambda d:d['id']==oid)
    call('buyer','Changed retry payload is refused','POST',API+'/checkout',
         {**order_body,'shipping_address':'Other address'},409,category='attack')
    call('buyer','Delivery cannot skip shipping','POST',f'{API}/orders/{oid}/deliver',{},409,category='attack')
    for actor,path in [('buyer',API+'/orders'),('buyer',API+'/orders/'+oid),
                       ('owner',API+'/seller/orders'),('owner',API+'/seller/orders/'+oid)]:
        call(actor,'Read scoped orders and details','GET',path)
    call('owner','Ship a Paid order with tracking','POST',f'{API}/seller/orders/{oid}/ship',{'tracking_number':'JOURNEY-100'})
    call('buyer','Confirm Delivered after shipping','POST',f'{API}/orders/{oid}/deliver',{})
    call('owner','A Delivered order cannot ship again','POST',f'{API}/seller/orders/{oid}/ship',
         {'tracking_number':'JOURNEY-101'},409,category='attack')
    stock=call('guest','Approved purchase decrements stock exactly once','GET',API+'/products/'+pid)['stock']
    assert stock==19
    failed=call('buyer2','Declined payment creates Failed order','POST',API+'/checkout',
                {**order_body,'card_label':'TEST-DECLINE','idempotency_key':secrets.token_hex(16)},201)
    assert failed['status']=='Failed'
    assert call('guest','Decline leaves stock unchanged','GET',API+'/products/'+pid)['stock']==stock
    paid=call('buyer2','Decline did not consume coupon','POST',API+'/checkout',
              {**order_body,'idempotency_key':secrets.token_hex(16)},201)
    assert paid['status']=='Paid'
    payments=call('finance','Finance reads approved and declined payments','GET',API+'/finance/payments')['items']
    assert sum(p['order_id']==oid for p in payments)==1
    assert any(p['decision']=='Declined' for p in payments)
    call('buyer','Use a coupon with remaining global capacity','POST',API+'/checkout',
         {**order_body,'coupon_code':'WELCOME10','idempotency_key':secrets.token_hex(16)},201)
    call('owner','Seller can buy another seller’s listing','POST',API+'/checkout/quote',
         {'items':[{'product_id':seed_id,'quantity':1}]})
    call('guest','Load storefront','GET','/')
    for path in ('/assets/app.js','/assets/styles.css'):
        call('guest','Load fixed frontend asset','GET',path)
    call('finance','Staff reads complete API specification','GET','/openapi.json')
    call('owner','Read own product list','GET',API+'/seller/products')
    call('owner','Read own product details','GET',base)
    call('buyer2','Read profile before password change','GET',API+'/auth/me')
    stale=Client(certificate);stale.cookie=j.client('buyer2').cookie;stale.csrf=j.client('buyer2').csrf
    j.clients['old-buyer2-session']=stale
    call('buyer2','Change own password','POST',API+'/auth/password',
         {'current_password':'Basket Second 2026!','new_password':'Journey New Buyer Password 2026!'})
    call('old-buyer2-session','Password change revokes old sessions','GET',API+'/auth/me',status=401,category='attack')
    call('buyer2','Logout authenticated Buyer','POST',API+'/auth/logout',{},204)
    j.sign_in('buyer2','buyer2@market.example','Journey New Buyer Password 2026!')
    call('admin','Suspend new seller','PATCH',f'{API}/admin/accounts/{owner_id}/status',{'suspended':True})
    call('owner','Suspension immediately invalidates a live session','GET',API+'/auth/me',status=401,category='attack')
    call('guest','Suspended seller disappears from catalog','GET',API+'/products/'+pid,status=404,category='attack')
    call('admin','Reactivate seller','PATCH',f'{API}/admin/accounts/{owner_id}/status',{'suspended':False})
    j.sign_in('owner',registration['email'],registration['password'])
    current_public=call('guest','Reactivated listing is visible','GET',API+'/products/'+pid)
    # A HEAD request must have the same permission and status as its successful GET.
    for (method,route),(actor,path,body,kwargs) in list(j.samples.items()):
        if route=='/media/{token}':path=urlsplit(current_public['photo_url']).path
        if method=='GET':call(actor,'HEAD parity: '+route,'HEAD',path,status=302 if path.endswith('/photo') else 200,**kwargs)
    attacks(j,pid,oid,seed_id,photo,owner_id,order_body)
    call('owner','Normal owner edit still works after attacks','PATCH',base,{'stock':18})
    call('buyer','Normal catalog still works after attacks','GET',API+'/products/'+pid)
    free={**order_body,'coupon_code':'JOURNEYFIX','idempotency_key':secrets.token_hex(16)}
    call('buyer2','Fixed discount cannot exceed subtotal','POST',API+'/checkout/quote',
         {'items':free['items'],'coupon_code':'JOURNEYFIX'},check=lambda d:d['total_cents']==0 and d['discount_cents']==d['subtotal_cents'])
    final_order=call('buyer2','Normal checkout still works after attacks','POST',API+'/checkout',free,201)
    assert final_order['status']=='Paid' and final_order['total_cents']==0
    call('owner','Normal shipping still works after attacks','POST',f'{API}/seller/orders/{final_order["id"]}/ship',{'tracking_number':'POST-ATTACK-100'})
    call('buyer2','Normal delivery still works after attacks','POST',f'{API}/orders/{final_order["id"]}/deliver',{})
    call('buyer2','Logout authenticated Buyer','POST',API+'/auth/logout',{},204)
    call('buyer2','Logout revokes session','GET',API+'/auth/me',status=401,category='attack')
    return j


def attacks(j,pid,oid,seed_id,photo,owner_id,order_body):
    call=j.call; payloads=slide_payloads();base=API+'/seller/products/'+pid
    # Every disallowed role is tested against each concrete documented operation.
    route_actions={
        '/':'browse','/assets/app.js':'assets','/assets/styles.css':'assets','/openapi.json':'docs',
        API+'/auth/csrf':'csrf',API+'/auth/me':'me',API+'/auth/register':'register',
        API+'/auth/login':'login',API+'/auth/logout':'logout',API+'/auth/password':'password',
        API+'/auth/mfa/enroll':'mfa_verify',API+'/auth/mfa/verify':'mfa_verify',
        API+'/admin/bootstrap':'bootstrap',API+'/admin/accounts':'admin_accounts',
        API+'/admin/accounts/{account_id}/status':'account_status',API+'/admin/accounts/{account_id}/verify':'verify_seller',
        API+'/seller/application':'seller_apply',API+'/products':'browse',API+'/products/{product_id}':'browse',
        API+'/products/{product_id}/photo':'browse', '/media/{token}':'browse',
        API+'/checkout':'checkout',API+'/checkout/quote':'quote',API+'/orders':'buyer_orders',
        API+'/orders/{order_id}':'buyer_order',API+'/orders/{order_id}/deliver':'deliver',
        API+'/seller/orders':'seller_orders',API+'/seller/orders/{order_id}':'seller_order',
        API+'/seller/orders/{order_id}/ship':'ship',API+'/finance/coupons':'create_coupon',
        API+'/finance/payments':'payments'}
    rules=json.loads((ROOT/'market/policy.json').read_text())
    actors={'guest':{'guest'},'buyer':{'buyer'},'seller':{'buyer','seller'},'draft':{'buyer','seller'},
            'owner':{'buyer','seller'},'admin':{'admin'},'finance':{'finance'}}
    for (method,route),(actor,path,body,kwargs) in list(j.samples.items()):
        if route.startswith(API+'/seller/products'):
            action='create_product' if route==API+'/seller/products' and method=='POST' else (
                'seller_products' if route==API+'/seller/products' else 'publish_product' if route.endswith('/publish')
                else 'unpublish_product' if route.endswith('/unpublish') else 'read_product' if method in {'GET','HEAD'} else 'edit_product')
        else:action=route_actions.get(route)
        assert action,(method,route)
        for candidate,roles in actors.items():
            if not roles.intersection(rules[action]['roles']):
                call(candidate,'RBAC '+candidate+' denied '+method+' '+route,method,path,body,
                     401 if candidate=='guest' else 403,category='attack',**kwargs)
        if method not in {'GET','HEAD'} and action not in {'mfa_verify'}:
            call(actor,'Missing CSRF denies '+method+' '+route,method,path,body,403,category='attack',
                 **{**kwargs,'headers':{**kwargs.get('headers',{}),'X-CSRF-Token':'invalid'}})
    for method,path,body in [('GET',base,None),('PATCH',base,{'stock':1}),('POST',base+'/publish',{}),
                             ('POST',base+'/unpublish',{}),('PUT',base+'/photo',photo),('DELETE',base+'/photo',{}),
                             ('GET',base+'/photo',None),('GET',f'{API}/seller/orders/{oid}',None),
                             ('POST',f'{API}/seller/orders/{oid}/ship',{'tracking_number':'FOREIGN-1'})]:
        call('seller','Foreign seller ownership denies '+method+' '+path,method,path,body,404,category='attack',
             **({'headers':{'Content-Type':'image/jpeg'}} if method=='PUT' else {}))
    call('buyer2','Foreign Buyer cannot read order','GET',API+'/orders/'+oid,status=404,category='attack')
    call('buyer2','Foreign Buyer cannot deliver order','POST',API+'/orders/'+oid+'/deliver',{},404,category='attack')
    for headers in ({'Origin':'https://attacker.invalid'},{'Sec-Fetch-Site':'cross-site'},
                    {'Sec-Fetch-Site':'same-site'},{'X-CSRF-Token':'A'*43}):
        call('owner','Cross-origin or forged CSRF is denied','PATCH',base,{'stock':1},403,category='attack',headers=headers)
    forged=j.client('forged-cookie');forged.cookie='__Host-market_session='+secrets.token_urlsafe(32)
    call('forged-cookie','Guessed cookie grants no identity','GET',API+'/admin/accounts',status=401,category='attack',
         headers={'X-Role':'admin','X-User-ID':owner_id,'Referer':'https://127.0.0.1:8443/admin'})
    for field,value in [('seller_id',owner_id),('status','Published'),('price_cents',1),('role','admin')]:
        call('owner','Product mass assignment '+field,'PATCH',base,{field:value},400,category='attack')
    for key in ('SQL_PROBES','SHELL_PROBES','SSRF_PROBES'):
        for name,value in payloads[key]:
            call('guest',key+': '+name,'GET',API+'/products?'+urlencode({'q':value}),
                 status=400 if '\n' in value else 200,category='attack',
                 check=None if '\n' in value else lambda d:d['items']==[])
    for name,path in payloads['FILE_PROBES']:
        call('guest','File traversal/disclosure: '+name,'GET',path,status=400 if name=='null_extension' else 404,category='attack')
    for name,value in payloads['XSS_PROBES']:
        call('owner','Stored XSS is literal: '+name,'PATCH',base,{'description':value},category='attack')
        call('guest','Read stored XSS safely: '+name,'GET',API+'/products/'+pid,category='attack',check=lambda d,v=value:d['description']==v)
        call('guest','Reflected XSS absent from static page: '+name,'GET','/?'+urlencode({'q':value}),category='attack',
             check=lambda d,v=value:v.encode() not in d)
    for name,filename,raw,mimetype in payloads['UPLOAD_PROBES']:
        call('owner','Upload: '+name,'PUT',base+'/photo',raw,400 if mimetype in {'image/png','image/jpeg'} else 415,
             category='attack',headers={'Content-Type':mimetype,'Content-Disposition':'attachment; filename="'+filename+'"'})
    eicar=b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    call('owner','Actual EICAR scanner rejection','PUT',base+'/photo',eicar,400,category='attack',headers={'Content-Type':'image/jpeg'})
    call('owner','Empty image is rejected','PUT',base+'/photo',b'',413,category='attack',headers={'Content-Type':'image/jpeg'})
    call('owner','Oversized upload rejected at edge','PUT',base+'/photo',b'X'*(5*1024*1024+1),413,
         category='attack',headers={'Content-Type':'image/jpeg'})
    clean=call('owner','Trailing active data is removed by rebuilding','PUT',base+'/photo',photo+b'<?php echo "marker"; ?>',
               category='attack',headers={'Content-Type':'image/jpeg'})
    image=call('guest','Rebuilt image contains no appended script','GET',urlsplit(clean['photo_url']).path,
               host='localhost',port=8444,category='attack',check=lambda d:b'<?php' not in d and d.endswith(b'\xff\xd9'))
    for name,body in [('negative stock',{'stock':-1}),('boolean stock',{'stock':True}),('fractional stock',{'stock':1.2}),
                      ('negative price',{'price':'-1'}),('float price',{'price':1.1}),('exponent price',{'price':'1e3'}),
                      ('long description',{'description':'x'*1201}),('CRLF input',{'name':'safe\r\nFORGED_LOG'})]:
        call('owner','Validation: '+name,'PATCH',base,body,400,category='attack')
    call('owner','Duplicate JSON keys rejected','PATCH',base,b'{"stock":1,"stock":999}',400,category='attack',headers={'Content-Type':'application/json'})
    call('owner','Wrong request MIME rejected','PATCH',base,b'stock=1',415,category='attack',headers={'Content-Type':'text/plain'})
    for quantity in (0,-1,True,1.5,'1',1_000_001):
        call('buyer2','Quantity is a positive bounded integer','POST',API+'/checkout/quote',
             {'items':[{'product_id':pid,'quantity':quantity}]},400,category='attack')
    for name,body,status in [('duplicate item',{'items':[{'product_id':pid,'quantity':1}]*2},400),
                            ('empty cart',{'items':[]},400),('oversell',{'items':[{'product_id':pid,'quantity':9999}]},409),
                            ('mixed sellers',{'items':[{'product_id':pid,'quantity':1},{'product_id':seed_id,'quantity':1}]},400),
                            ('missing item',{'items':[{'product_id':'0'*32,'quantity':1}]},404)]:
        call('buyer',name,'POST',API+'/checkout/quote',body,status,category='attack')
    call('owner','No self-dealing','POST',API+'/checkout/quote',{'items':[{'product_id':pid,'quantity':1}]},403,category='attack')
    for actor,field,value in [('buyer','total_cents',1),('buyer','approved',True),('buyer2','discount_cents',999),
                              ('buyer2','status','Paid'),('draft','currency','EUR'),('draft','buyer_id',owner_id)]:
        call(actor,'Checkout rejects client-owned '+field,'POST',API+'/checkout',{**order_body,field:value},400,category='attack')
    for code in ('JOURNEYHALF','EXPIRED5','NO-SUCH-COUPON'):
        call('draft','Expired/exhausted/missing coupon denied: '+code,'POST',API+'/checkout/quote',
             {'items':[{'product_id':pid,'quantity':1}],'coupon_code':code},409,category='attack')
    call('buyer','Same buyer cannot reuse a coupon with spare global uses','POST',API+'/checkout/quote',
         {'items':[{'product_id':pid,'quantity':1}],'coupon_code':'WELCOME10'},409,category='attack')
    for path in (API+'/checkout/confirm',API+'/payment/success',API+'/admin/role','/charge','/decode','/rescan','/audit','/scan'):
        call('buyer','Unimplemented or private route is unreachable','POST',path,{'approved':True},404,category='attack')
    for method in ('PUT','DELETE','PATCH','TRACE','OPTIONS'):
        call('buyer','Unsupported method cannot bypass policy',''+method,API+'/admin/accounts',{},405,category='attack')
    for query in ('page=-1','page=1&page=2','sort=price_cents%3BDROP+TABLE+users','unknown=1'):
        call('guest','Query allowlist: '+query,'GET',API+'/products?'+query,status=400,category='attack')
    call('guest','Media signature tamper denied','GET','/media/forged.token.value',host='localhost',port=8444,status=404,category='attack')
    call('guest','Media origin cannot serve account APIs','GET',API+'/auth/me',host='localhost',port=8444,status=404,category='attack')
    call('buyer','Public documentation is restricted','GET','/openapi.json',status=403,category='attack')
    call('guest','Unknown Host rejected','GET','/',status=400,category='attack',headers={'Host':'attacker.invalid'})
    call('owner','Forged proxy headers do not change identity','GET',API+'/auth/me',category='attack',
         headers={'X-Forwarded-For':'8.8.8.8','X-Market-Client-IP':'8.8.8.8','X-Market-Proxy':'forged'},
         check=lambda d:d['id']==owner_id)
    today=datetime.now(timezone.utc).date()
    template={'code':'INVALIDCOUPON','kind':'percentage','value':'10.00','starts':str(today),
              'ends':str(today),'max_uses':1}
    for field,value in [('value','-1'),('value','100.01'),('value',1),('kind','script'),('max_uses',True),
                        ('starts','2026-02-30'),('ends','2000-01-01'),('code','x;DROP TABLE coupons')]:
        call('finance','Invalid coupon '+field,'POST',API+'/finance/coupons',{**template,field:value},400,category='attack')


def summary(journey, gateway_cases=()):
    expected={(m,p) for p,ops in json.loads((ROOT/'openapi.json').read_text())['paths'].items() for m in ops}
    covered=set(journey.positive)
    if gateway_cases:covered.add(('post','/charge'))
    missing=expected-covered
    assert not missing,('Missing legitimate wire operations', sorted(missing))
    assert all(row['passed'] for row in journey.cases)
    return {'scope':'Every documented operation, required roles/workflows and checked-in slide payload families. Finite evidence, not all possible attacks.',
            'passed':True,'documented_operations':len(expected),'legitimate_operations_covered':len(covered),
            'missing_operations':[],'http_requests':len(journey.cases),'gateway_cases':list(gateway_cases),
            'categories':{name:sum(c['category']==name for c in journey.cases) for name in ('legitimate','attack')},
            'cases':journey.cases}
