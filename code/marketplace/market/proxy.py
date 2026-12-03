import hmac
import ipaddress
import json
import logging
from datetime import datetime, timezone
from .service_network import peer_addresses


class NginxOnly:
    """Accept application requests only from the authenticated local reverse proxy."""

    def __init__(self, app, token, *, peers=None):
        if type(token) is not str or len(token) < 43 or not token.isascii():
            raise ValueError("The Nginx proxy credential must be a strong ASCII token.")
        self.app = app
        self.token = token
        self.peers = peer_addresses(peers)

    def __call__(self, environ, start_response):
        supplied = environ.pop("HTTP_X_MARKET_PROXY", "")
        peer = environ.get("REMOTE_ADDR", "")
        if peer not in self.peers or not hmac.compare_digest(supplied.encode("utf-8"), self.token.encode("ascii")):
            logging.getLogger("market.audit").info(json.dumps({
                "time": datetime.now(timezone.utc).isoformat(), "event": "authorization",
                "action": "proxy_entry", "outcome": "deny", "policy": "nginx_only",
            }))
            body = b'{"error":"proxy_required","message":"Use the marketplace HTTPS address."}'
            start_response("403 Forbidden", [("Content-Type", "application/json"),
                           ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                           ("X-Content-Type-Options", "nosniff")])
            return [body]
        # Only Nginx may supply the client address used for IP rate limits.
        try:
            client_ip = str(ipaddress.ip_address(environ.pop("HTTP_X_MARKET_CLIENT_IP", "")))
        except ValueError:
            start_response("400 Bad Request", [("Content-Length", "0")])
            return [b""]
        for key in tuple(environ):
            if key.startswith("HTTP_X_FORWARDED_") or key == "HTTP_FORWARDED":
                del environ[key]
        environ["REMOTE_ADDR"] = client_ip
        return self.app(environ, start_response)
