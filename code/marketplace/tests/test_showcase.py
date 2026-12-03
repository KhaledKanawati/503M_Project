"""Reproducible attack transcript using disposable data and certificate-verified HTTPS."""

from concurrent.futures import ThreadPoolExecutor
import json
from threading import Barrier
from urllib.parse import urlencode

import pytest

from test_checkout import order_body
from test_live import NetworkClient, services

pytestmark = pytest.mark.live
API = "/api/v1"
AUTH = API + "/auth"
PRODUCTS = API + "/products"
SELLER = API + "/seller/products"
CHECKOUT = API + "/checkout"
QUOTE = CHECKOUT + "/quote"


def observe(label, **fields):
    print("EVIDENCE " + json.dumps({"case": label, **fields}, sort_keys=True))


def checked(label, client, method, path, expected, body=None, headers=None):
    status, result, _ = client.call(method, path, body, headers)
    assert status == expected, (label, status, result)
    observe(label, status=status, **({"error": result["error"]} if status >= 400 else {}))
    return result


def client_for(services, account=None):
    client = NetworkClient(*services[:2])
    if account:
        name, password = {
            "buyer": ("buyer", "Basket Buyer 2026!"),
            "other": ("buyer2", "Basket Second 2026!"),
            "seller": ("seller", "Workshop Seller 2026!"),
            "draft": ("draft", "Workshop Draft 2026!"),
            "admin": ("admin", "Compass Admin 2026!"),
            "finance": ("finance", "Ledger Finance 2026!"),
        }[account]
        client.login(f"{name}@market.example", password)
    return client


def test_access_attack_transcript(services):
    guest, buyer, seller, draft, admin, finance = [
        client_for(services, role) for role in (None, "buyer", "seller", "draft", "admin", "finance")
    ]
    checked("A01", guest, "GET", AUTH + "/me", 401,
            headers={"Cookie": "__Host-market_session=eyJhbGciOiJub25lIn0.eyJhZG1pbiI6dHJ1ZX0.",
                     "Authorization": "Bearer eyJhbGciOiJub25lIn0.eyJhZG1pbiI6dHJ1ZX0."})
    checked("A02", buyer, "GET", API + "/finance/payments", 403,
            headers={"Referer": "https://127.0.0.1/admin", "X-Role": "finance"})
    checked("A03", admin, "GET", API + "/admin/accounts", 403)
    admin.csrf = checked("A04", admin, "POST", API + "/admin/bootstrap", 200, {
        "current_password": "Compass Admin 2026!", "new_email": "rotated@market.example",
        "new_password": "A different demo passphrase!",
    })["csrf_token"]
    checked("A05", finance, "GET", API + "/admin/accounts", 403)
    checked("A06", admin, "GET", API + "/finance/payments", 403)
    private_id = draft.call("GET", SELLER)[1]["items"][0]["id"]
    checked("A07", guest, "GET", PRODUCTS + "/" + private_id, 404)
    path = SELLER + "/" + private_id + "/publish"
    checked("A08", seller, "POST", path, 404, {})
    checked("A09", draft, "POST", path, 403, {})
    checked("A10", draft, "GET", path, 405, headers={"X-HTTP-Method-Override": "POST"})
    draft_id = draft.call("GET", AUTH + "/me")[1]["id"]
    checked("A11", admin, "POST", API + "/admin/accounts/" + draft_id + "/verify", 200, {})
    checked("A12", draft, "POST", path, 200, {})
    target = buyer.call("GET", AUTH + "/me")[1]["id"]
    endpoint = API + "/admin/accounts/" + target + "/status"
    checked("A13", admin, "PATCH", endpoint, 200, {"suspended": True})
    checked("A14", buyer, "GET", API + "/orders", 401)
    checked("A15", admin, "PATCH", endpoint, 200, {"suspended": False})
    checked("A16", buyer, "GET", API + "/orders", 401)


def test_checkout_attack_transcript(services):
    buyer = client_for(services, "buyer")
    other = client_for(services, "other")
    seller = client_for(services, "seller")
    finance = client_for(services, "finance")
    product = next(row for row in buyer.call("GET", PRODUCTS)[1]["items"] if row["name"] == "Pocket notebook")
    url = PRODUCTS + "/" + product["id"]
    stock = lambda: buyer.call("GET", url)[1]["stock"]
    starting_stock = stock()
    packet = order_body(product["id"], coupon_code="HALFUP")
    lines = packet["items"]
    checked("B01", buyer, "POST", CHECKOUT, 403, packet, {"Origin": "https://evil.invalid"})
    checked("B02", buyer, "POST", CHECKOUT, 400, {**packet, "total_cents": 1, "approved": True})
    checked("B03", buyer, "POST", CHECKOUT, 400,
            {**packet, "items": [{"product_id": product["id"], "quantity": -1}]})
    checked("B04", seller, "POST", CHECKOUT, 403, packet)
    checked("B05", buyer, "POST", QUOTE, 409, {"items": lines, "coupon_code": "EXPIRED5"})
    quote = checked("B06", buyer, "POST", QUOTE, 200, {"items": lines, "coupon_code": "HALFUP"})
    assert (quote["subtotal_cents"], quote["discount_cents"], quote["total_cents"]) == (105, 53, 52)
    observe("B06_STATE", subtotal=105, discount=53, total=52)
    failed = checked("B07", buyer, "POST", CHECKOUT, 201,
                     order_body(product["id"], coupon_code="HALFUP", card_label="TEST-DECLINE"))
    assert failed["status"] == "Failed" and stock() == starting_stock
    observe("B07_STATE", order_status=failed["status"], stock_before=starting_stock, stock_after=stock())
    paid = checked("B08", buyer, "POST", CHECKOUT, 201, packet)
    assert paid["status"] == "Paid" and paid["total_cents"] == 52 and stock() == starting_stock - 1
    observe("B08_STATE", order_status=paid["status"], stock_after=stock(), total=paid["total_cents"])
    assert checked("B09", buyer, "POST", CHECKOUT, 200, packet)["id"] == paid["id"]
    checked("B10", buyer, "POST", CHECKOUT, 409, {**packet, "shipping_address": "A different address"})
    checked("B11", buyer, "POST", QUOTE, 409, {"items": lines, "coupon_code": "HALFUP"})
    buyer_order = API + "/orders/" + paid["id"]
    seller_ship = API + "/seller/orders/" + paid["id"] + "/ship"
    checked("B12", other, "GET", buyer_order, 404)
    checked("B13", buyer, "POST", buyer_order + "/deliver", 409, {})
    assert checked("B14", seller, "POST", seller_ship, 200, {"tracking_number": "DEMO-501"})["status"] == "Shipped"
    checked("B15", seller, "POST", seller_ship, 409, {"tracking_number": "DEMO-502"})
    assert checked("B16", buyer, "POST", buyer_order + "/deliver", 200, {})["status"] == "Delivered"
    ledger = finance.call("GET", API + "/finance/payments")[1]["items"]
    assert sorted(row["decision"] for row in ledger) == ["Approved", "Declined"]
    observe("B17", charges=len(ledger), decisions=sorted(row["decision"] for row in ledger))


def test_race_and_input_attack_transcript(services):
    buyer, other, seller, finance = [client_for(services, role) for role in ("buyer", "other", "seller", "finance")]
    gate = NetworkClient(*services[2:4])
    checked("C01", gate, "POST", "/charge", 401, {"card_label": "TEST-APPROVE", "amount_cents": 1})
    for label, payload in (
        ("C02", "' OR 1=1 --"), ("C03", "' UNION SELECT * FROM users --"),
        ("C04", "x && nslookup demo.invalid"), ("C05", "<svg onload=alert(1)>"),
        ("C06", "http://169.254.169.254/latest/meta-data/"),
    ):
        result = checked(label, buyer, "GET", PRODUCTS + "?" + urlencode({"q": payload}), 200)
        assert result["items"] == []
        observe(label + "_STATE", rows=len(result["items"]))
    checked("C07", buyer, "GET", "/assets/%2e%2e%5cmarket.sql", 404)
    checked("C08", buyer, "POST", "/upload", 404, {})
    checked("C09", buyer, "POST", CHECKOUT, 413, {"oversized": "a" * 17000})

    for label, name, initial_stock, coupon, blocker in (
        ("C10", "One item", 1, {}, "insufficient_stock"),
        ("C11", "One coupon", 4, {"coupon_code": "SINGLEUSE"}, "coupon_unavailable"),
    ):
        product = seller.call("POST", SELLER, {
            "name": name, "description": "Isolated security demo", "stock": initial_stock, "price": "10.01",
        })[1]
        assert seller.call("POST", SELLER + "/" + product["id"] + "/publish", {})[0] == 200
        ready = Barrier(2)

        def submit(client):
            ready.wait(timeout=5)
            return client.call("POST", CHECKOUT, order_body(product["id"], **coupon))

        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(submit, client) for client in (buyer, other)]
            results = [attempt.result(timeout=15) for attempt in attempts]
        statuses = sorted(status for status, _, _ in results)
        blocks = [body["error"] for status, body, _ in results if status == 409]
        remaining = buyer.call("GET", PRODUCTS + "/" + product["id"])[1]["stock"]
        assert statuses == [201, 409] and blocks == [blocker] and remaining == initial_stock - 1
        observe(label, statuses=statuses, rejection=blocks[0], remaining_stock=remaining)
    payments = finance.call("GET", API + "/finance/payments")[1]["items"]
    assert len(payments) == 2
    observe("C12", total_charges=len(payments))
