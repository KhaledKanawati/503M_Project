"""Deployment-only destinations and peer allowlists; never populated from an HTTP request."""
import ipaddress


def destination(host, service):
    if type(host) is not str or host not in {"127.0.0.1", service}:
        raise ValueError("Use the fixed loopback or Compose service destination")
    return host


def peer_addresses(peers=None):
    peers = ("127.0.0.1",) if peers is None else peers
    if not isinstance(peers, (tuple, list, set, frozenset)) or not peers or len(peers) > 4:
        raise ValueError("Supply a bounded list of exact service addresses")
    if any(type(p) is not str for p in peers):
        raise ValueError("Peer addresses must be IP strings")
    result = frozenset(str(ipaddress.ip_address(p)) for p in peers)
    if any(ipaddress.ip_address(p).is_unspecified or ipaddress.ip_address(p).is_multicast for p in result):
        raise ValueError("Wildcard and multicast peers are forbidden")
    return result
