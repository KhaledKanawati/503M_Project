import argparse
import logging
import multiprocessing
import secrets
from queue import Empty
from pathlib import Path

from market.app import create_app
from market.gateway import create_gateway
from market.local import HOST, MARKET_PORT, load_secret, prepare, prepare_hardening
from market.payment import PaymentClient
from market.server import https_server
from market.upload_security import ClamAV
from market.secret_store import pii_keys, lookup_keys
from market.decoder_service import RemotePhotos, RemoteScanner, create_decoder
from market.audit_store import AuditClient, create_collector
from market import nginx, clamav
from seed import ROOT, seed


def serve(service, root, ports, proxy_token, queue, media_port):
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if service == "collector":
        app = create_collector(root, load_secret(root, "audit_hmac"))
        port = 0
    elif service == "decoder":
        app = create_decoder(load_secret(root, "upload_hmac"), scanner=ClamAV(ports["scanner"]))
        port = 0
    elif service == "gateway":
        key = load_secret(root, "gateway_hmac")
        database = (load_secret(root, "gateway_database").decode() if (root / "secrets" / "gateway_database.dpapi").exists()
                    else root / "data" / "gateway.db")
        app = create_gateway(database, key=key)
        port = ports["gateway"]
    else:
        client = PaymentClient(ports["gateway"], root / "certificates" / "gateway.pem", load_secret(root, "gateway_hmac"))
        photos = RemotePhotos(ports["decoder"], root / "certificates" / "decoder.pem", load_secret(root, "upload_hmac"))
        database = (load_secret(root, "marketplace_database").decode() if (root / "secrets" / "marketplace_database.dpapi").exists()
                    else root / "data" / "marketplace.db")
        app = create_app(database, pii_key=load_secret(root, "pii"),
                         lookup_key=load_secret(root, "lookup"), payment_client=client,
                         proxy_token=proxy_token, photo_processor=photos,
                         media_origin=f"https://localhost:{media_port}", pii_keyring=pii_keys(root), lookup_keyring=lookup_keys(root))
        if (root / "secrets" / "catalog_database.dpapi").exists():
            app.config["CATALOG_DATABASE"] = load_secret(root, "catalog_database").decode()
        port = 0
    if service in {"marketplace", "gateway"}:
        app.config["AUDIT_SINK"] = AuditClient(ports["collector"], root / "certificates" / "collector.pem",
                                               load_secret(root, "audit_hmac"))
    # Bind both demo services to loopback and load their own TLS certificates.
    server = https_server(app, root, service, port)
    server.prepare()
    rescanner = None
    if service == "marketplace":
        from market.rescan import Rescanner
        rescanner = Rescanner(app, RemoteScanner(ports["decoder"], root / "certificates" / "decoder.pem", load_secret(root, "upload_hmac")))
        rescanner.start()
    queue.put((service, server.bind_addr[1]))
    try:
        server.serve()
    except KeyboardInterrupt:
        pass
    finally:
        if rescanner:
            rescanner.stop.set()
        server.stop()


def main():
    parser = argparse.ArgumentParser(description="Start Nginx and the internal HTTPS services.")
    parser.add_argument("--runtime", type=Path, default=ROOT)
    parser.add_argument("--port", type=int, default=MARKET_PORT)
    parser.add_argument("--http-port", type=int, default=8080, help="Local HTTP-to-HTTPS redirect port.")
    parser.add_argument("--media-port", type=int, default=8444, help="Cookie-free localhost image origin.")
    parser.add_argument("--gateway-port", type=int, default=0,
                        help="Private loopback gateway port. Default assigns an unused port.")
    parser.add_argument("--nginx", help="Path to the Nginx executable, if installed elsewhere.")
    parser.add_argument("--prepare-certificates", action="store_true",
                        help="Generate the local HTTPS certificates, then exit.")
    args = parser.parse_args()
    if (args.port == args.gateway_port or args.http_port in {args.port, args.gateway_port}
            or not 1024 <= args.http_port <= 65535 or not 1024 <= args.port <= 65535
            or (args.gateway_port != 0 and not 1024 <= args.gateway_port <= 65535)):
        parser.error("Choose two different ports between 1024 and 65535.")
    root = args.runtime.resolve()
    if (root / "POSTGRES_RESTORE_REQUIRED.txt").exists():
        raise SystemExit("Complete the separate PostgreSQL database restore before starting this runtime. See extra documentation/technical-notes/HARDENING.md.")
    if args.media_port in {args.port, args.http_port, args.gateway_port} or not 1024 <= args.media_port <= 65535:
        parser.error("The media origin needs its own port between 1024 and 65535.")
    if args.prepare_certificates:
        prepare(root)
        print(f"Browser trust certificate: {root / 'certificates' / 'marketplace.cer'}")
        return
    try:
        binary = nginx.executable(root, args.nginx)
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
    try:
        with nginx.runtime_lock(root):
            run_stack(root, args, binary)
    except RuntimeError as error:
        raise SystemExit(str(error)) from None


def run_stack(root, args, binary):
    if (root / "secrets" / "marketplace_database.dpapi").exists():
        prepare(root)
    else:
        seed(root)
    prepare_hardening(root)
    context = multiprocessing.get_context("spawn")
    queue = context.Queue()
    processes = []
    proxy = None
    config = None
    scanner_process = scanner_job = None
    proxy_token = secrets.token_urlsafe(48)
    ports = {"gateway": args.gateway_port}
    try:
        scanner_process, scanner_job, ports["scanner"] = clamav.start(root)
        for service in ("collector", "decoder", "gateway", "marketplace"):
            process = context.Process(target=serve, name=service,
                                      args=(service, root, ports.copy(), proxy_token, queue, args.media_port))
            process.start()
            processes.append(process)
            for _ in range(60):
                try:
                    ready, port = queue.get(timeout=0.5)
                    if ready == service:
                        ports[service] = port
                        if service == "marketplace":
                            config = nginx.configuration(root, args.port, port, proxy_token, args.http_port, args.media_port)
                        break
                except Empty:
                    if not process.is_alive():
                        raise SystemExit(f"The {service} service could not start.")
            else:
                raise SystemExit(f"The {service} service did not become ready.")
        proxy = nginx.launch(binary, config)
        print(f"Open the store at https://{HOST}:{args.port}", flush=True)
        print("Nginx is the entry point. Marketplace and gateway use private loopback listeners.", flush=True)
        print(f"Local trust certificates: {root / 'certificates'}", flush=True)
        print(f"Browser trust certificate: {root / 'certificates' / 'marketplace.cer'}", flush=True)
        while proxy.poll() is None and scanner_process.poll() is None and all(process.is_alive() for process in processes):
            processes[-1].join(timeout=0.5)
        raise SystemExit("A service stopped. The local stack has been shut down.")
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if proxy is not None:
                nginx.stop(binary, config, proxy)
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
            for process in processes:
                process.join()
            queue.close()
            if scanner_job:
                scanner_job.close()
            if scanner_process:
                scanner_process.wait(timeout=5)


if __name__ == "__main__":
    main()

