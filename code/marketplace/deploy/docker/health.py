"""Local TLS liveness without a public health endpoint or bypass token."""
from pathlib import Path
import socket,ssl,sys
from .topology import PORTS


def check(role):
    root=Path('/run/market')/role
    certificate='marketplace.pem' if role=='marketplace' else role+'.pem'
    context=ssl.create_default_context(cafile=str(root/'certificates'/certificate))
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    with socket.create_connection(('127.0.0.1',PORTS[role]),timeout=3) as raw:
        with context.wrap_socket(raw,server_hostname='127.0.0.1'):pass
    if role=='decoder':
        from .scanning import RemoteAV
        from market.local import load_secret
        RemoteAV(root/'certificates/scanproxy.pem',load_secret(root,'decoder_scan')).healthy()


if __name__=='__main__':check(sys.argv[1])
