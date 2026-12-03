"""Fixed-port entry points for the native service deployment."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from market.app import create_app
from market.audit_store import AuditClient, create_collector
from market.decoder_service import RemotePhotos, RemoteScanner, create_decoder
from market.gateway import create_gateway
from market.local import load_secret
from market.payment import PaymentClient
from market.secret_store import pii_keys, lookup_keys
from market.server import https_server
from market import nginx


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=("marketplace", "gateway", "decoder", "collector", "nginx", "clamd", "freshclam"))
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    # The service supervisor attaches resource limits before authorizing startup.
    if sys.stdin.buffer.readline(16) != b"START\n":
        raise SystemExit("Service startup was not authorized by its supervisor.")
    root, role = args.root, args.role
    if (root / "POSTGRES_RESTORE_REQUIRED.txt").exists():
        raise SystemExit("PostgreSQL restore must be completed before starting services.")
    config = json.loads((root / "service.json").read_text(encoding="utf-8"))
    if role == "nginx":
        process = nginx.launch(config["nginx"], root / "nginx" / "nginx.conf")
        raise SystemExit(process.wait())
    if role in {"clamd", "freshclam"}:
        executable = config[role]
        arguments = [executable, "--config-file=" + str(root / (role + ".conf"))]
        if role == "freshclam":
            arguments.extend(["--daemon", "--checks=12"])
        raise SystemExit(subprocess.call(arguments, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW))
    if role == "collector":
        app = create_collector(root, load_secret(root, "audit_hmac"), owner=config["owner"])
    elif role == "decoder":
        from market.upload_security import ClamAV
        app = create_decoder(load_secret(root, "upload_hmac"),
                             scanner=ClamAV(expected_service="NT SERVICE\\MarketSquareClamd"))
    elif role == "gateway":
        database = (load_secret(root, "gateway_database").decode() if (root / "secrets" / "gateway_database.dpapi").exists()
                    else root / "data" / "gateway.db")
        app = create_gateway(database, key=load_secret(root, "gateway_hmac"))
    else:
        database = (load_secret(root, "marketplace_database").decode() if (root / "secrets" / "marketplace_database.dpapi").exists()
                    else root / "data" / "marketplace.db")
        app = create_app(database, pii_key=load_secret(root, "pii"), lookup_key=load_secret(root, "lookup"),
                         pii_keyring=pii_keys(root), lookup_keyring=lookup_keys(root), proxy_token=load_secret(root, "proxy_token").decode(),
                         payment_client=PaymentClient(18002, root / "certificates" / "gateway.pem", load_secret(root, "gateway_hmac")),
                         photo_processor=RemotePhotos(18003, root / "certificates" / "decoder.pem", load_secret(root, "upload_hmac")),
                         media_origin="https://localhost:8444")
        if (root / "secrets" / "catalog_database.dpapi").exists():
            app.config["CATALOG_DATABASE"] = load_secret(root, "catalog_database").decode()
    if role in {"marketplace", "gateway"}:
        app.config["AUDIT_SINK"] = AuditClient(18004, root / "certificates" / "collector.pem", load_secret(root, "audit_hmac"))
    server = https_server(app, root, role, {"marketplace": 18001, "gateway": 18002, "decoder": 18003, "collector": 18004}[role])
    if role == "marketplace":
        from market.rescan import Rescanner
        Rescanner(app, RemoteScanner(18003, root / "certificates" / "decoder.pem", load_secret(root, "upload_hmac"))).start()
    server.start()


if __name__ == "__main__":
    main()
