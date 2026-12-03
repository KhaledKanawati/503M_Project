"""Fixed Linux service wiring; application RBAC, ABAC and checkout stay shared."""
from pathlib import Path
import os,stat
from flask import request
from market.app import create_app
from market.gateway import create_gateway
from market.local import load_secret
from market.secret_store import pii_keys, lookup_keys
from market.audit_store import AuditStore, AuditClient
from market.internal import Authentication, service
from market.http import Problem, decode_json
from market.payment import PaymentClient
from market.decoder_service import RemotePhotos, RemoteScanner, create_decoder
from .topology import peers, PORTS, UIDS
from .scanning import RemoteAV, create_scan_proxy


def root_for(role):return Path('/run/market')/role


def collector(root, data):
    path=root/'secrets/signing.key'
    info=path.stat()
    if os.name=='posix' and (info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077):
        raise RuntimeError('Collector signing key must belong only to the collector')
    # Linux keys are protected by per-role UID, private volumes and read-only mounts, not DPAPI.
    store=AuditStore(data/'audit',path,owner='Marketplace team operator',key_codec=(lambda raw,label:raw,lambda raw:raw))
    def append(raw,producer):
        try:
            event=decode_json(raw)
            if type(event) is not dict or 'producer' in event:raise ValueError('Invalid event')
            return {'sequence':store.append({**event,'producer':producer})}
        except (ValueError,RecursionError):
            raise Problem(400,'invalid_event','Invalid audit event.') from None
    app=service(load_secret(root,'app_audit'),'audit',lambda raw:append(raw,'marketplace'),4096,
        peers=peers('app_audit','marketplace'),hosts=['collector','localhost','127.0.0.1'])
    auth=Authentication(load_secret(root,'gateway_audit'),'gateway-audit')
    @app.post('/gateway-audit')
    def gateway_audit():
        if not request.is_secure or request.remote_addr not in peers('gateway_audit','gateway'):
            raise Problem(403,'internal_only','Access denied.')
        raw=request.get_data();auth.verify(request.headers,raw)
        return append(raw,'gateway')
    app.config['AUDIT_STORE']=store
    return app


def build(role):
    root=root_for(role);data=Path('/var/lib/market')
    if role=='collector':return collector(root,data)
    if role=='scanproxy':return create_scan_proxy(load_secret(root,'decoder_scan'))
    if role=='decoder':
        return create_decoder(load_secret(root,'upload_hmac'),RemoteAV(root/'certificates/scanproxy.pem',load_secret(root,'decoder_scan')),
            peers=peers('photos','marketplace'),hosts=['decoder','localhost','127.0.0.1'])
    if role=='gateway':
        app=create_gateway(data/'gateway.db',key=load_secret(root,'gateway_hmac'))
        app.config.update(GATEWAY_PEERS=frozenset(peers('payments','marketplace')),
                          TRUSTED_HOSTS=['gateway','localhost','127.0.0.1'])
    elif role=='marketplace':
        app=create_app(data/'marketplace.db',pii_key=load_secret(root,'pii'),lookup_key=load_secret(root,'lookup'),
            pii_keyring=pii_keys(root),lookup_keyring=lookup_keys(root),
            media_key=load_secret(root,'media'),media_origin='https://localhost:8444',
            proxy_token=load_secret(root,'proxy_token').decode('ascii'),proxy_peers=peers('edge_app','edge'),
            payment_client=PaymentClient(PORTS['gateway'],root/'certificates/gateway.pem',load_secret(root,'gateway_hmac'),host='gateway'),
            photo_processor=RemotePhotos(PORTS['decoder'],root/'certificates/decoder.pem',load_secret(root,'upload_hmac'),host='decoder'))
    else:raise ValueError('Unknown container service')
    channel='app_audit' if role=='marketplace' else 'gateway_audit'
    app.config['AUDIT_SINK']=AuditClient(PORTS['collector'],root/'certificates/collector.pem',
        load_secret(root,channel),host='collector',purpose='audit' if role=='marketplace' else 'gateway-audit')
    return app


def main():
    import sys
    role=sys.argv[1] if len(sys.argv)==2 else ''
    if role not in PORTS or os.name!='posix' or os.geteuid()!=UIDS[role]:
        raise SystemExit('Use the configured nonroot Compose service.')
    os.umask(0o077)
    app=build(role)
    if role=='marketplace':
        from market.rescan import Rescanner
        root=root_for(role)
        Rescanner(app,RemoteScanner(PORTS['decoder'],root/'certificates/decoder.pem',
            load_secret(root,'upload_hmac'),host='decoder')).start()
    from market.server import https_server
    # Eight Argon2 workers fit the app's memory cap; extra requests wait in a bounded queue.
    https_server(app,root_for(role),role,PORTS[role],host='0.0.0.0',threads=4,max_threads=8).start()


if __name__=='__main__':main()
