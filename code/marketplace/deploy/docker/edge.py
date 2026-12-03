"""Reuse the reviewed edge rules with container paths and a pinned upstream identity."""
from pathlib import Path
from market.nginx import configuration as native_configuration
from .topology import PORTS


def configuration(root, token):
    # Generate privately in the networkless initializer, never from request headers.
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as temp:
        old=Path(temp).resolve()
        port=PORTS['marketplace']
        rendered=native_configuration(old,8443,port,token,8080,8444).read_text(encoding='utf-8')
        rendered=rendered.replace((old/'nginx').as_posix(),'/tmp/nginx')
        rendered=rendered.replace((old/'certificates').as_posix(),'/run/market/edge/certificates')
        rendered=rendered.replace((old/'secrets').as_posix(),'/run/market/edge/secrets')
        # Host ports are loopback-only; inside the edge container it must accept the mapped traffic.
        rendered=rendered.replace('listen 127.0.0.1:', 'listen 0.0.0.0:')
        rendered=rendered.replace(f'https://127.0.0.1:{port}',f'https://marketplace:{port}')
        rendered=rendered.replace('proxy_ssl_name localhost;', 'proxy_ssl_name marketplace;')
        # Nginx initializes compiled protocol temp paths even when those handlers are unused.
        rendered=rendered.replace('proxy_temp_path "/tmp/nginx/proxy";',
            'proxy_temp_path "/tmp/nginx/proxy";\n    fastcgi_temp_path /tmp/nginx/fastcgi;\n'
            '    uwsgi_temp_path /tmp/nginx/uwsgi;\n    scgi_temp_path /tmp/nginx/scgi;')
        rendered=rendered.replace('ssl_trusted_certificate "/run/market/edge/certificates/marketplace.pem"',
                                  'ssl_trusted_certificate "/run/market/edge/certificates/backend.pem"')
        # These logs contain only method/status/correlation, never URLs, tokens or bodies.
        rendered=rendered.replace('access_log "/tmp/nginx/logs/access.log" audit;', 'access_log /dev/stdout audit;')
        rendered=rendered.replace('error_log "/tmp/nginx/logs/error.log" crit;', 'error_log /dev/stderr crit;')
        return rendered
