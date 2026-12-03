from flask import Response, request

from .http import Problem
from .internal import Authentication, InternalClient, service
from .upload_security import SecurePhotos, ClamAV, MAX_UPLOAD


class RemotePhotos:
    def __init__(self, port, certificate, key, *, host="127.0.0.1"):
        self.client = InternalClient(port, certificate, key, "decode", maximum=MAX_UPLOAD, timeout=22, host=host)

    def __call__(self, raw, mimetype):
        if mimetype not in {"image/jpeg", "image/png"}:
            raise Problem(415, "image_type", "Choose a JPEG or PNG photo.")
        if not 0 < len(raw) <= MAX_UPLOAD:
            raise Problem(413, "image_size", "Choose a photo up to 5 MiB.")
        try:
            status, clean = self.client.post(raw, mimetype)
            if status == 200 and clean.startswith(b"\xff\xd8\xff") and clean.endswith(b"\xff\xd9"):
                return clean
            if status in {400, 413, 415}:
                raise Problem(status, "unsafe_image", "The photo could not be accepted.")
        except (OSError, ValueError):
            pass
        raise Problem(503, "photo_service_unavailable", "Photo scanning and processing are unavailable. Please try later.")


def create_decoder(key, scanner=None, *, peers=None, hosts=None):
    scanner = scanner or ClamAV()
    processor = SecurePhotos(scanner)
    def handle(raw):
        return Response(processor(raw, request.mimetype), mimetype="image/jpeg")
    app = service(key, "decode", handle, MAX_UPLOAD, peers=peers, hosts=hosts)
    auth = Authentication(key, "rescan")
    @app.post("/rescan")
    def rescan():
        if not request.is_secure or request.remote_addr not in app.config["INTERNAL_PEERS"]:
            raise Problem(403, "internal_only", "Access denied.")
        raw = request.get_data()
        auth.verify(request.headers, raw)
        scanner.scan(raw)
        return {"clean": True}
    return app


class RemoteScanner:
    def __init__(self, port, certificate, key, *, host="127.0.0.1"):
        self.client = InternalClient(port, certificate, key, "rescan", maximum=1024, timeout=10, host=host)

    def scan(self, raw):
        import json
        try:
            status, body = self.client.post(raw, "image/jpeg")
            if status == 200 and json.loads(body) == {"clean": True}:
                return
            if status == 400:
                raise Problem(400, "unsafe_image", "Stored photo rejected by malware scanner.")
        except (OSError, ValueError):
            pass
        raise Problem(503, "scanner_unavailable", "Stored photo scanning is unavailable.")
