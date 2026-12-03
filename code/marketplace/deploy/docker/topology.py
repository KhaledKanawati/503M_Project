"""Fixed service topology; these values are never taken from a shop request."""
UIDS = {"marketplace": 10101, "gateway": 10102, "decoder": 10103,
        "collector": 10104, "edge": 10105, "scanner": 10106, "updater": 10106, "scanproxy": 10107}
PORTS = {"marketplace": 18001, "gateway": 18002, "decoder": 18003, "collector": 18004, "scanproxy": 18005}
NETWORKS = {
    "edge_app": {"edge": "172.30.11.2", "marketplace": "172.30.11.3"},
    "payments": {"marketplace": "172.30.12.2", "gateway": "172.30.12.3"},
    "photos": {"marketplace": "172.30.13.2", "decoder": "172.30.13.3"},
    "app_audit": {"marketplace": "172.30.14.2", "collector": "172.30.14.3"},
    "gateway_audit": {"gateway": "172.30.15.2", "collector": "172.30.15.3"},
    "scanning": {"decoder": "172.30.16.2", "scanner": "172.30.16.3"},
}


def peers(network, service):
    return (NETWORKS[network][service],)
