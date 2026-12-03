"""Wire probes run inside disposable verification containers, never a normal store.

No keys, signatures, capabilities or account data are printed in the results.
"""
from http.client import HTTPSConnection
import json
from pathlib import Path
import secrets
import ssl
import sys
import time

from market.internal import signature
from market.local import load_secret
from market.payment import signed_headers, verify_reply, wire_json


def run(role):
    root=Path('/run/market')/role
    cases=[]
    def send(name, host, port, certificate, method, path, raw, headers, expected):
        context=ssl.create_default_context(cafile=str(root/'certificates'/certificate))
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        conn=HTTPSConnection(host,port,context=context,timeout=25)
        try:
            conn.request(method,path,raw,headers);response=conn.getresponse();body=response.read(6*1024*1024)
            cases.append({'scenario':name,'service':host,'method':method,'path':path,
                          'expected_status':expected,'actual_status':response.status,'passed':response.status==expected})
            assert response.status==expected,(name,response.status,expected)
            if expected>=400:
                problem=json.loads(body);assert problem.get('error') and problem.get('message')
            return body,dict(response.headers)
        finally:conn.close()
    def internal(host,port,certificate,key,purpose,raw,mime='application/json'):
        stamp=str(int(time.time()));nonce=secrets.token_hex(16)
        headers={'Content-Type':mime,'X-Internal-Time':stamp,'X-Internal-Nonce':nonce,
                 'X-Internal-MAC':signature(key,purpose,stamp,nonce,raw)}
        body,_=send('Authorized '+purpose,host,port,certificate,'POST','/'+purpose,raw,headers,200)
        send('Replay nonce denied '+purpose,host,port,certificate,'POST','/'+purpose,raw,headers,401)
        send('Forged MAC denied '+purpose,host,port,certificate,'POST','/'+purpose,raw,
             {**headers,'X-Internal-Nonce':secrets.token_hex(16),'X-Internal-MAC':'0'*64},401)
        send('Wrong method '+purpose,host,port,certificate,'GET','/'+purpose,b'',{},405)
        return body
    photo=Path('/app/demo-photos/tote.jpg').read_bytes()
    if role=='marketplace':
        key=load_secret(root,'gateway_hmac')
        data={'amount_cents':105,'currency':'USD','card_label':'TEST-APPROVE',
              'idempotency_key':secrets.token_hex(32),'checkout_digest':secrets.token_hex(32)}
        raw=wire_json(data);headers=signed_headers(raw,key,'request')
        result,result_headers=send('Signed gateway approval','gateway',18002,'gateway.pem','POST','/charge',raw,headers,200)
        verified=verify_reply(result,result_headers,key,data,raw);assert verified['decision']=='Approved'
        replay,_=send('Exact gateway retry is idempotent','gateway',18002,'gateway.pem','POST','/charge',raw,headers,200)
        assert json.loads(replay)['charge_id']==verified['charge_id']
        changed=wire_json({**data,'amount_cents':106})
        send('Gateway changed retry conflicts','gateway',18002,'gateway.pem','POST','/charge',changed,signed_headers(changed,key,'request'),409)
        for name,values in [('missing',{}),('forged',{**headers,'X-Signature':'0'*64}),
                            ('stale',signed_headers(raw,key,'request',now=int(time.time())-121)),
                            ('response reflection',signed_headers(raw,key,'response'))]:
            send('Gateway '+name+' signature denied','gateway',18002,'gateway.pem','POST','/charge',raw,values,401)
        for name,value in [('amount_cents',-1),('amount_cents',True),('currency','EUR'),('card_label','APPROVE')]:
            bad=wire_json({**data,name:value})
            send('Gateway validates '+name,'gateway',18002,'gateway.pem','POST','/charge',bad,signed_headers(bad,key,'request'),400)
        declined={**data,'card_label':'TEST-DECLINE','idempotency_key':secrets.token_hex(32)}
        declined_raw=wire_json(declined)
        result,result_headers=send('Signed gateway decline','gateway',18002,'gateway.pem','POST','/charge',declined_raw,
                                   signed_headers(declined_raw,key,'request'),200)
        assert verify_reply(result,result_headers,key,declined,declined_raw)['decision']=='Declined'
        internal('decoder',18003,'decoder.pem',load_secret(root,'upload_hmac'),'decode',photo,'image/jpeg')
        internal('decoder',18003,'decoder.pem',load_secret(root,'upload_hmac'),'rescan',photo,'image/jpeg')
        event=wire_json({'event':'verification_probe','outcome':'allow'})
        internal('collector',18004,'collector.pem',load_secret(root,'app_audit'),'audit',event)
        stamp=str(int(time.time()));nonce=secrets.token_hex(16);malformed=b'{bad json'
        send('Malformed authenticated audit is 400','collector',18004,'collector.pem','POST','/audit',malformed,
             {'X-Internal-Time':stamp,'X-Internal-Nonce':nonce,'X-Internal-MAC':signature(load_secret(root,'app_audit'),'audit',stamp,nonce,malformed)},400)
        send('App cannot impersonate gateway audit producer','collector',18004,'collector.pem','POST','/gateway-audit',event,{},403)
    elif role=='gateway':
        internal('collector',18004,'collector.pem',load_secret(root,'gateway_audit'),'gateway-audit',
                 wire_json({'event':'verification_probe','outcome':'allow'}))
    elif role=='decoder':
        key=load_secret(root,'decoder_scan')
        internal('scanner',18005,'scanproxy.pem',key,'scan',photo,'application/octet-stream')
        internal('scanner',18005,'scanproxy.pem',key,'scan-health',b'{}')
    else:raise ValueError('Use a verification caller role')
    return cases


if __name__=='__main__':
    print(json.dumps(run(sys.argv[1])))
