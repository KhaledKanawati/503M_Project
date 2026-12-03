#!/bin/sh
set -eu
umask 077
mkdir -p /tmp/nginx/temp /tmp/nginx/body /tmp/nginx/proxy /tmp/nginx/logs /tmp/nginx/fastcgi /tmp/nginx/uwsgi /tmp/nginx/scgi
exec nginx -c /run/market/edge/nginx.conf -g 'daemon off;'
