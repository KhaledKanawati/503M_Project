"""Actual ClamAV, isolated broker, collector, HTTPS proxy and separate media origin."""
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
import secrets
import socket
from threading import Thread
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request

from PIL import Image
import pytest

from market.app import create_app
from market.audit_store import AuditClient, create_collector, verify
from market.decoder_service import RemotePhotos, create_decoder
from market.gateway import create_gateway
from market.local import load_secret, prepare_hardening
from market.payment import PaymentClient
from market.server import https_server
from market.upload_security import ClamAV
from market import clamav, nginx
from seed import seed
from test_live import NetworkClient

pytestmark = pytest.mark.live


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def secure_environment(root):
    seed(root)
    prepare_hardening(root)
    scanner_process, scanner_job, scanner_port = clamav.start(root)
    servers, threads = [], []
    proxy = None
    binary = nginx.executable(root)
    def add(app, name):
        server = https_server(app, root, name)
        server.prepare()
        servers.append(server)
        thread = Thread(target=server.serve, daemon=True)
        thread.start()
        threads.append(thread)
        return server.bind_addr[1]
    try:
        audit_key = load_secret(root, "audit_hmac")
        collector_port = add(create_collector(root, audit_key), "collector")
        decoder_port = add(create_decoder(load_secret(root, "upload_hmac"), ClamAV(scanner_port)), "decoder")
        gateway = create_gateway(root / "data" / "gateway.db", key=load_secret(root, "gateway_hmac"))
        gateway.config["AUDIT_SINK"] = AuditClient(collector_port, root / "certificates" / "collector.pem", audit_key)
        gateway_port = add(gateway, "gateway")
        port, media_port, http_port = unused_port(), unused_port(), unused_port()
        token = secrets.token_urlsafe(48)
        app = create_app(root / "data" / "marketplace.db", pii_key=load_secret(root, "pii"), lookup_key=load_secret(root, "lookup"),
                         proxy_token=token, media_origin=f"https://localhost:{media_port}",
                         photo_processor=RemotePhotos(decoder_port, root / "certificates" / "decoder.pem", load_secret(root, "upload_hmac")),
                         payment_client=PaymentClient(gateway_port, root / "certificates" / "gateway.pem", load_secret(root, "gateway_hmac")))
        app.config["AUDIT_SINK"] = AuditClient(collector_port, root / "certificates" / "collector.pem", audit_key)
        backend_port = add(app, "marketplace")
        config = nginx.configuration(root, port, backend_port, token, http_port, media_port)
        proxy = nginx.launch(binary, config)
        ca = root / "certificates" / "marketplace.pem"
        from time import sleep
        for _ in range(50):
            try:
                assert NetworkClient(port, ca).call("GET", "/api/v1/products")[0] == 200
                break
            except (OSError, AssertionError):
                sleep(0.1)
        else:
            raise AssertionError("Secure stack did not become ready")
        yield {"root": root, "port": port, "media_port": media_port, "ca": ca, "scanner_port": scanner_port,
               "servers": servers, "decoder_port": decoder_port, "collector_port": collector_port,
               "backend_port": backend_port, "gateway_port": gateway_port}
    finally:
        if proxy:
            nginx.stop(binary, config, proxy)
        for server in reversed(servers):
            server.stop()
        for thread in threads:
            thread.join(timeout=5)
        scanner_job.close()
        scanner_process.wait(timeout=5)


def raw(client, method, path, data=None, headers=None):
    request = Request(client.base + path, data=data, method=method, headers=headers or {})
    try:
        response = client.opener.open(request, timeout=25)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.read(), dict(response.headers.items())


def test_full_upload_scan_media_and_staff_mfa_through_https(tmp_path):
    with secure_environment(tmp_path) as stack:
        seller = NetworkClient(stack["port"], stack["ca"])
        seller.login("seller@market.example", "Workshop Seller 2026!")
        status, product, _ = seller.call("POST", "/api/v1/seller/products", {"name": "Security photo", "description": "A genuine product", "price": "1.05", "stock": 3})
        assert status == 201
        path = "/api/v1/seller/products/" + product["id"] + "/photo"
        image = BytesIO()
        Image.new("RGB", (64, 64), "white").save(image, "PNG")
        headers = {"Content-Type": "image/png", "X-CSRF-Token": seller.csrf}
        accepted = raw(seller, "PUT", path, image.getvalue(), headers)
        assert accepted[0] == 200
        private_url = __import__("json").loads(accepted[1])["photo_url"]
        assert private_url.startswith("https://localhost:")
        media = NetworkClient(stack["media_port"], stack["ca"])
        media.base = f'https://localhost:{stack["media_port"]}'
        preview = raw(media, "GET", urlsplit(private_url).path)
        assert preview[0] == 200 and preview[1].startswith(b"\xff\xd8\xff")
        assert "Set-Cookie" not in preview[2] and "sandbox" in preview[2]["Content-Security-Policy"]
        assert raw(seller, "GET", urlsplit(private_url).path)[0] == 404
        tampered = urlsplit(private_url).path[:-1] + ("a" if not private_url.endswith("a") else "b")
        assert raw(media, "GET", tampered)[0] == 404
        sample = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}" + bytes([36]) + b"EICAR-" +
                  b"STANDARD-ANTIVIRUS-TEST-FILE!" + bytes([36]) + b"H+H*")
        assert raw(seller, "PUT", path, sample, headers)[0] == 400
        assert raw(media, "GET", urlsplit(private_url).path)[1] == preview[1]
        assert seller.call("POST", "/api/v1/seller/products/" + product["id"] + "/publish", {})[0] == 200
        guest = NetworkClient(stack["port"], stack["ca"])
        listing = guest.call("GET", "/api/v1/products/" + product["id"])[1]
        assert raw(media, "GET", urlsplit(listing["photo_url"]).path)[0] == 200
        assert seller.call("POST", "/api/v1/auth/logout", {})[0] == 204
        assert raw(media, "GET", urlsplit(private_url).path)[0] == 404
        finance = NetworkClient(stack["port"], stack["ca"])
        finance.login("finance@market.example", "Ledger Finance 2026!")
        assert finance.call("GET", "/api/v1/finance/payments")[0] == 200
        # Broker and collector refuse unauthenticated calls even from loopback.
        for name, route in (("decoder", "decode"), ("collector", "audit")):
            client = NetworkClient(stack[name + "_port"], tmp_path / "certificates" / (name + ".pem"))
            assert client.call("POST", "/" + route, {})[0] == 401
        assert verify(tmp_path / "audit", (tmp_path / "audit" / "verification.pub").read_bytes())[0] > 20


def test_scanner_and_audit_outages_fail_closed(tmp_path):
    with secure_environment(tmp_path) as stack:
        seller = NetworkClient(stack["port"], stack["ca"])
        seller.login("seller@market.example", "Workshop Seller 2026!")
        product = seller.call("GET", "/api/v1/seller/products")[1]["items"][0]
        # Kill the broker. The old published photo must remain intact.
        stack["servers"][1].stop()
        image = BytesIO()
        Image.new("RGB", (32, 32)).save(image, "PNG")
        response = raw(seller, "PUT", "/api/v1/seller/products/" + product["id"] + "/photo", image.getvalue(),
                       {"Content-Type": "image/png", "X-CSRF-Token": seller.csrf})
        assert response[0] == 503
        stack["servers"][0].stop()
        response = seller.call("PATCH", "/api/v1/seller/products/" + product["id"], {"stock": 999})
        assert response[0] == 503
        from market.db import connect
        db = connect(tmp_path / "data" / "marketplace.db")
        assert db.execute("SELECT stock FROM products WHERE id=?", (product["id"],)).fetchone()[0] == product["stock"]
        db.close()
