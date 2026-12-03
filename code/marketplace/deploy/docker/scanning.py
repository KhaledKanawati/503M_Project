"""Authenticated TLS around ClamAV; its unauthenticated port stays namespace-local."""
import json,threading
from flask import request
from market.http import Problem
from market.internal import InternalClient,Authentication,service
from market.upload_security import ClamAV,MAX_UPLOAD
from .topology import peers


class RemoteAV:
    def __init__(self,certificate,key):
        self.scan_client=InternalClient(18005,certificate,key,'scan',maximum=1024,timeout=9,host='scanner')
        self.health_client=InternalClient(18005,certificate,key,'scan-health',maximum=1024,timeout=5,host='scanner')

    def healthy(self):
        try:
            status,body=self.health_client.post(b'{}')
            if status==200 and json.loads(body)=={'ready':True}:return
        except (OSError,ValueError):pass
        raise Problem(503,'scanner_unavailable','Photo scanner signatures are unavailable or stale.')

    def scan(self,raw):
        if not 0<len(raw)<=MAX_UPLOAD:raise Problem(413,'image_size','Choose a photo up to 5 MiB.')
        try:
            status,body=self.scan_client.post(raw,'application/octet-stream')
            if status==200 and json.loads(body)=={'clean':True}:return
            if status==400:raise Problem(400,'unsafe_image','The photo was rejected by the malware scanner.')
        except (OSError,ValueError):pass
        raise Problem(503,'scanner_unavailable','Photo scanning is unavailable. Please try later.')


def create_scan_proxy(key,scanner=None):
    scanner=scanner or ClamAV(3310)
    slots=threading.BoundedSemaphore(2)
    def scan(raw):
        if not slots.acquire(blocking=False):raise Problem(503,'scanner_busy','Photo scanning is busy. Please try later.')
        try:scanner.scan(raw);return {'clean':True}
        finally:slots.release()
    app=service(key,'scan',scan,MAX_UPLOAD,peers=peers('scanning','decoder'),hosts=['scanner','scanproxy','127.0.0.1','localhost'])
    auth=Authentication(key,'scan-health')
    @app.post('/scan-health')
    def health():
        if not request.is_secure or request.remote_addr not in peers('scanning','decoder'):
            raise Problem(403,'internal_only','Access denied.')
        raw=request.get_data()
        if len(raw)>128:raise Problem(413,'body_size','Request is too large.')
        auth.verify(request.headers,raw);scanner.healthy();return {'ready':True}
    return app
