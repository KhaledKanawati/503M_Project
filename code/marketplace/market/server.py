from cheroot import wsgi
from cheroot.ssl.builtin import BuiltinSSLAdapter
from datetime import datetime, timezone
import json
import logging
import sys

from .local import HOST, server_tls


class InternalServer(wsgi.Server):
    def error_log(self, msg="", level=logging.INFO, traceback=False):
        # Server diagnostics also avoid request contents, secrets and local paths.
        error = sys.exception()
        logging.getLogger("market.audit").log(level, json.dumps({
            "time": datetime.now(timezone.utc).isoformat(), "event": "wsgi_server_event",
            "error_class": type(error).__name__ if error else "server_event",
        }))


def https_server(app, root, service, port=0, *, host=HOST, threads=8, max_threads=16):
    """Create a WSGI service with bounded workers, request sizes and verified TLS identity."""
    cert = "marketplace-server.pem" if service == "marketplace" else service + ".pem"
    if host not in {HOST, "0.0.0.0"}:
        raise ValueError("Invalid service binding")
    if type(threads) is not int or type(max_threads) is not int or not 1<=threads<=max_threads<=16:
        raise ValueError("Invalid worker bounds")
    server = InternalServer((host, port), app, numthreads=threads, max=max_threads,
                         request_queue_size=32, timeout=10, shutdown_timeout=5)
    adapter = BuiltinSSLAdapter(str(root / "certificates" / cert),
                               str(root / "secrets" / (service + ".pem")))
    adapter.context = server_tls(root, service)
    server.ssl_adapter = adapter
    server.max_request_header_size = 16384
    server.max_request_body_size = 5 * 1024 * 1024
    return server
