"""Fixed loopback HTTPS clients and authenticated internal service requests."""
import hashlib
import hmac
from http.client import HTTPSConnection
import secrets
import ssl
import threading
import time

from flask import Flask, request

from .http import Problem
from .service_network import destination, peer_addresses


def signature(key, purpose, timestamp, nonce, raw):
    message = f"{purpose}\n{timestamp}\n{nonce}\n".encode("ascii") + hashlib.sha256(raw).digest()
    return hmac.new(key, message, "sha256").hexdigest()


class Authentication:
    def __init__(self, key, purpose):
        self.key, self.purpose = key, purpose
        self.seen = {}
        self.lock = threading.Lock()

    def verify(self, headers, raw):
        import re
        stamp, nonce, mac = [headers.get("X-Internal-" + name, "") for name in ("Time", "Nonce", "MAC")]
        if (not re.fullmatch(r"[0-9]{10}", stamp) or not re.fullmatch(r"[0-9a-f]{32}", nonce)
                or not re.fullmatch(r"[0-9a-f]{64}", mac) or abs(time.time() - int(stamp)) > 30
                or not hmac.compare_digest(mac, signature(self.key, self.purpose, stamp, nonce, raw))):
            raise Problem(401, "internal_auth", "Service authentication failed.")
        with self.lock:
            now = time.time()
            self.seen = {n: t for n, t in self.seen.items() if now - t <= 61}
            if nonce in self.seen or len(self.seen) >= 4096:
                raise Problem(401, "internal_auth", "Service authentication failed.")
            self.seen[nonce] = now


class InternalClient:
    def __init__(self, port, certificate, key, purpose, *, maximum=4096, timeout=3, host="127.0.0.1"):
        if type(port) is not int or not 1024 <= port <= 65535 or len(key) != 32:
            raise ValueError("Invalid internal client configuration")
        self.port, self.key, self.purpose = port, key, purpose
        self.host = destination(host, {"audit": "collector", "gateway-audit": "collector", "decode": "decoder", "rescan": "decoder",
                                       "scan": "scanner", "scan-health": "scanner"}[purpose])
        self.maximum, self.timeout = maximum, timeout
        self.tls = ssl.create_default_context(cafile=str(certificate))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2

    def post(self, raw, content_type="application/json"):
        stamp, nonce = str(int(time.time())), secrets.token_hex(16)
        headers = {"Content-Type": content_type, "X-Internal-Time": stamp, "X-Internal-Nonce": nonce,
                   "X-Internal-MAC": signature(self.key, self.purpose, stamp, nonce, raw)}
        conn = HTTPSConnection(self.host, self.port, context=self.tls, timeout=self.timeout)
        try:
            conn.request("POST", "/" + self.purpose, raw, headers)
            response = conn.getresponse()
            body = response.read(self.maximum + 1)
            if len(body) > self.maximum:
                raise ValueError("Oversized internal response")
            return response.status, body
        finally:
            conn.close()


def service(key, purpose, handler, maximum, *, peers=None, hosts=None):
    app = Flask("internal-" + purpose, static_folder=None)
    allowed_peers = peer_addresses(peers)
    app.config.update(MAX_CONTENT_LENGTH=maximum, TRUSTED_HOSTS=hosts or ["127.0.0.1", "localhost"], DEBUG=False,
                      INTERNAL_PEERS=allowed_peers,
                      PROVIDE_AUTOMATIC_OPTIONS=False)
    auth = Authentication(key, purpose)

    @app.post("/" + purpose)
    def process():
        if not request.is_secure or request.remote_addr not in allowed_peers:
            raise Problem(403, "internal_only", "Access denied.")
        raw = request.get_data()
        auth.verify(request.headers, raw)
        return handler(raw)

    @app.errorhandler(Problem)
    def rejection(error):
        return {"error": error.code, "message": error.message}, error.status

    @app.errorhandler(Exception)
    def failure(error):
        from werkzeug.exceptions import HTTPException
        status = error.code if isinstance(error, HTTPException) else 503
        return {"error": "service_unavailable", "message": "Internal service unavailable."}, status

    @app.after_request
    def headers(response):
        response.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                 "Content-Security-Policy": "default-src 'none'; sandbox"})
        return response
    return app
