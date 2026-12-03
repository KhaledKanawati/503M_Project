from concurrent.futures import ThreadPoolExecutor
import http.cookiejar
import json
import ssl
from pathlib import Path
from threading import Barrier, Thread
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, HTTPSHandler, ProxyHandler, Request, build_opener

import pytest
import pyotp
from werkzeug.serving import make_server, WSGIRequestHandler

from market.app import create_app
from market.gateway import create_gateway
from market.local import HOST, load_secret, server_tls
from market.payment import PaymentClient, PaymentError
from seed import seed
from test_checkout import order_body

pytestmark = pytest.mark.live


class LocalRequestHandler(WSGIRequestHandler):
    """Quiet, bounded fixture server. The application itself uses Cheroot."""
    timeout = 10

    def log_request(self, code="-", size="-"):
        pass


@pytest.fixture
def services(tmp_path):
    seed(tmp_path)
    key = load_secret(tmp_path, "gateway_hmac")
    gateway_cert = tmp_path / "certificates" / "gateway.pem"
    market_cert = tmp_path / "certificates" / "marketplace.pem"
    gateway = create_gateway(tmp_path / "data" / "gateway.db", key=key)
    servers = [make_server(HOST, 0, gateway, threaded=True, request_handler=LocalRequestHandler,
                           ssl_context=server_tls(tmp_path, "gateway"))]
    gateway_port = servers[0].server_port
    client = PaymentClient(gateway_port, gateway_cert, key)
    app = create_app(tmp_path / "data" / "marketplace.db", pii_key=load_secret(tmp_path, "pii"),
                     lookup_key=load_secret(tmp_path, "lookup"), payment_client=client)
    servers.append(make_server(HOST, 0, app, threaded=True, request_handler=LocalRequestHandler,
                               ssl_context=server_tls(tmp_path, "marketplace")))
    threads = [Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()
    try:
        yield servers[1].server_port, market_cert, gateway_port, gateway_cert, key
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)


class NetworkClient:
    recovery = {}
    def __init__(self, port, cert):
        self.base = f"https://{HOST}:{port}"
        ctx = ssl.create_default_context(cafile=str(cert))
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ctx),
                                   HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = None
        self.runtime = Path(cert).parent.parent

    def call(self, method, path, body=None, headers=None):
        headers = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
            if self.csrf:
                headers["X-CSRF-Token"] = self.csrf
        request = Request(self.base + path, data=data, method=method, headers=headers)
        try:
            reply = self.opener.open(request, timeout=8)
        except HTTPError as error:
            reply = error
        with reply:
            content = reply.read()
            return reply.status, json.loads(content) if content else None, dict(reply.headers.items())

    def login(self, email, password):
        self.csrf = self.call("GET", "/api/v1/auth/csrf")[1]["csrf_token"]
        status, result, headers = self.call("POST", "/api/v1/auth/login", {"email": email, "password": password})
        if status == 202 and result.get("mfa_required"):
            self.csrf = result["csrf_token"]
            cache_key = (self.base, email)
            if result["enrollment_required"]:
                from market.secret_store import unprotect
                ticket = json.loads(unprotect((self.runtime / "operator-secrets" / "mfa-tickets.dpapi").read_bytes()))[email]
                setup_status, setup, _ = self.call("POST", "/api/v1/auth/mfa/enroll", {"enrollment_ticket": ticket})
                assert setup_status == 200, setup
                code = pyotp.TOTP(setup["enrollment_secret"]).now()
            else:
                code = self.recovery[cache_key].pop()
            status, result, headers = self.call("POST", "/api/v1/auth/mfa/verify", {"code": code})
            if result.get("recovery_codes"):
                self.recovery[cache_key] = result["recovery_codes"]
        assert status == 200, result
        cookie = headers["Set-Cookie"]
        assert all(field in cookie for field in ("Secure", "HttpOnly", "SameSite=Lax", "__Host-market_session"))
        self.csrf = result["csrf_token"]


def test_full_flow_over_verified_tls(services):
    market_port, market_cert, gateway_port, gateway_cert, key = services
    buyer, seller, finance, admin = [NetworkClient(market_port, market_cert) for _ in range(4)]
    assert NetworkClient(gateway_port, gateway_cert).call("POST", "/charge", {})[0] == 401
    with pytest.raises(PaymentError):
        PaymentClient(gateway_port, market_cert, key).charge({})
    buyer.login("buyer@market.example", "Basket Buyer 2026!")
    seller.login("seller@market.example", "Workshop Seller 2026!")
    finance.login("finance@market.example", "Ledger Finance 2026!")
    admin.login("admin@market.example", "Compass Admin 2026!")
    assert admin.call("GET", "/api/v1/admin/accounts")[0] == 403
    setup = {"new_email": "admin2@market.example", "new_password": "My rotated admin passphrase!",
             "current_password": "Compass Admin 2026!"}
    status, result, _ = admin.call("POST", "/api/v1/admin/bootstrap", setup)
    assert status == 200
    admin.csrf = result["csrf_token"]
    assert admin.call("GET", "/api/v1/finance/payments")[0] == 403
    assert finance.call("GET", "/api/v1/admin/accounts")[0] == 403
    seller_products = seller.call("GET", "/api/v1/seller/products")[1]["items"]
    product = next(row for row in seller_products if row["name"] == "Pocket notebook")
    body = order_body(product["id"], coupon_code="HALFUP")
    assert buyer.call("POST", "/api/v1/checkout", {**body, "approved": True})[0] == 400
    assert buyer.call("POST", "/api/v1/checkout", body, {"Origin":"https://evil.invalid"})[0] == 403
    status, paid, _ = buyer.call("POST", "/api/v1/checkout", body)
    assert status == 201 and paid["status"] == "Paid" and paid["total_cents"] == 52
    assert buyer.call("POST", "/api/v1/checkout", body)[:2] == (200, paid)
    buyer_path = f"/api/v1/orders/{paid['id']}/deliver"
    seller_path = f"/api/v1/seller/orders/{paid['id']}/ship"
    assert buyer.call("POST", buyer_path, {})[0] == 409
    assert seller.call("POST", seller_path, {"tracking_number": "QA-112"})[1]["status"] == "Shipped"
    assert buyer.call("POST", buyer_path, {})[1]["status"] == "Delivered"
    payments = finance.call("GET", "/api/v1/finance/payments")[1]["items"]
    assert len(payments) == 1 and payments[0]["decision"] == "Approved"
    buyer_id = buyer.call("GET", "/api/v1/auth/me")[1]["id"]
    suspend_path = f"/api/v1/admin/accounts/{buyer_id}/status"
    assert admin.call("PATCH", suspend_path, {"suspended": True})[0] == 200
    assert buyer.call("GET", "/api/v1/orders")[0] == 401


def test_simultaneous_checkout_over_real_http_requests(services):
    port, cert, _, _, _ = services
    seller, buyer, other = [NetworkClient(port, cert) for _ in range(3)]
    seller.login("seller@market.example", "Workshop Seller 2026!")
    buyer.login("buyer@market.example", "Basket Buyer 2026!")
    other.login("buyer2@market.example", "Basket Second 2026!")
    code = "/api/v1/seller/products"
    product = seller.call("POST", code, {"name": "Only one", "description": "Race-test product", "price": "10.01", "stock": 1})[1]
    assert seller.call("POST", f"{code}/{product['id']}/publish", {})[0] == 200
    ready = Barrier(2)

    def attempt(client):
        ready.wait(timeout=4)
        return client.call("POST", "/api/v1/checkout", order_body(product["id"], coupon_code="SINGLEUSE"))

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(attempt, buyer), pool.submit(attempt, other)
        results = [first.result(timeout=15), second.result(timeout=15)]
    assert sorted(status for status, _, _ in results) == [201, 409]
    assert buyer.call("GET", "/api/v1/products/" + product["id"])[1]["stock"] == 0

