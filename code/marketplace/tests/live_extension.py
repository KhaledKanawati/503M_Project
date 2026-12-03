"""Additional slide boundaries and bounded checkout races on disposable demo data."""
import ast,secrets,time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from pathlib import Path

def extend(j):
    # Allow the real per-account checkout budgets to expire before the race scenarios.
    time.sleep(60)
    root=Path(__file__).resolve().parents[1]
    call=j.call;api='/api/v1'
    tree=ast.parse((root/'tests/test_slide_access.py').read_text())
    probes=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='ABSENT_API_PROBES' for t in n.targets))
    for name,method,path,body in probes:call('guest','Absent slide capability '+name,method,path,body,404,category='attack')
    for path,field in [('/profile/avatar','image_url'),('/webhooks','target_url'),('/files/import','source_url'),('/receipts/pdf','html')]:
        call('guest','Absent SSRF fetcher '+path,'POST',api+path,{field:'http://169.254.169.254/latest/meta-data/'},404,category='attack')
    call('buyer','XML external entity input is rejected','POST',api+'/checkout',b'<!DOCTYPE p [<!ENTITY e SYSTEM "http://169.254.169.254/">]><p>&e;</p>',415,category='attack',headers={'Content-Type':'application/xml'})
    def product(stock):
        row=call('owner','Prepare race listing','POST',api+'/seller/products',{'name':'Race check','description':'Disposable course demo','price':'2.00','stock':stock},201)
        call('owner','Publish race listing','POST',api+'/seller/products/'+row['id']+'/publish',{})
        return row['id']
    def race(pid,coupon=None,same=False):
        barrier=Barrier(2);key=secrets.token_hex(16)
        def attempt(actor):
            body={'items':[{'product_id':pid,'quantity':1}],'shipping_address':'Local race test address','card_label':'TEST-APPROVE','idempotency_key':key if same else secrets.token_hex(16)}
            if coupon:body['coupon_code']=coupon
            barrier.wait(timeout=10)
            return call(actor,'Concurrent '+('exact retry' if same else 'last stock or coupon use'),'POST',api+'/checkout',body,{200,201} if same else {201,409},category='attack')
        with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(attempt,['buyer','buyer' if same else 'seller']))
        if same:assert results[0]['id']==results[1]['id']
        else:assert sum('id' in result for result in results)==1
        return results
    pid=product(1);race(pid)
    assert call('guest','Last stock cannot become negative','GET',api+'/products/'+pid)['stock']==0
    pid=product(1);race(pid,'SINGLEUSE')
    assert call('guest','Last coupon race preserves exact stock','GET',api+'/products/'+pid)['stock']==0
    pid=product(5);race(pid,same=True)
    assert call('guest','Concurrent retry decrements once','GET',api+'/products/'+pid)['stock']==4
