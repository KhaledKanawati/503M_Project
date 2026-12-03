from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
import secrets
import uuid

import pytest

from market.db import connect
from market.gateway import create_gateway
from market.payment import PaymentClient, signed_headers, wire_json
from conftest import configure_admin, http, sign_in
from test_catalog import SELLER, create
from test_gateway import charge_count

BUY = "/api/v1/checkout"
QUOTE = BUY + "/quote"
FINANCE = "/api/v1/finance"
ORDERS = "/api/v1/orders"
SELLER_ORDERS = "/api/v1/seller/orders"


class TestTransport(PaymentClient):
    __test__ = False

    def __init__(self, app, key):
        self.app, self.key = app, key
        self.change = None
        self.authenticate_change = False

    def exchange(self, raw, headers):
        with self.app.test_client() as client:
            response = http(client, "POST", "/charge", data=raw, headers=headers)
        assert response.status_code == 200
        result, response_headers = response.data, response.headers.copy()
        if self.change:
            result = wire_json({**response.json, **self.change})
            if self.authenticate_change:
                response_headers = signed_headers(result, self.key, "response")
        return result, response_headers


@pytest.fixture
def shop(app, tmp_path):
    key = secrets.token_bytes(32)
    gateway = create_gateway(tmp_path / "gateway.db", key=key)
    app.config["PAYMENT_CLIENT"] = TestTransport(gateway, key)
    return app


def list_count(app, name):
    # The caller only supplies test-defined table names.
    lookup = {field: f"SELECT count(*) FROM {field}" for field in ("coupons", "orders", "payments", "coupon_redemptions")}
    db = connect(app.config["DATABASE"])
    try:
        return db.execute(lookup[name]).fetchone()[0]
    finally:
        db.close()


def get_buyer(app, buyer="buyer"):
    client = app.test_client()
    return client, sign_in(client, buyer)


def product(app, *, price="1.05", stock=4, owner="seller", published=True):
    seller = app.test_client()
    token = sign_in(seller, owner)
    product_id = create(seller, token, price=price, stock=stock)
    if published:
        assert http(seller, "POST", f"{SELLER}/{product_id}/publish", {}, token).status_code == 200
    return product_id, seller, token


def order_body(product_id, **changes):
    return {"items": [{"product_id": product_id, "quantity": 1}], "shipping_address": "42 Orchard Road, Beirut",
            "card_label": "TEST-APPROVE", "idempotency_key": uuid.uuid4().hex, **changes}


def coupon_body(**overrides):
    today = datetime.now(timezone.utc).date()
    return {"code": "HALF", "kind": "percentage", "value": "50.00",
            "starts": (today - timedelta(days=1)).isoformat(), "ends": (today + timedelta(days=1)).isoformat(),
            "max_uses": 4, **overrides}


def coupon(app, **overrides):
    finance, token = get_buyer(app, "finance")
    response = http(finance, "POST", FINANCE + "/coupons", coupon_body(**overrides), token)
    assert response.status_code == 201, response.json
    return finance, token


def stock(app, item):
    return http(app.test_client(), "GET", f"/api/v1/products/{item}").json["stock"]


def test_decline_does_not_consume_then_signed_approval_and_no_reuse(shop):
    item, seller, _ = product(shop, stock=1)
    finance, _ = coupon(shop)
    buyer, token = get_buyer(shop)
    body = order_body(item, coupon_code="half", card_label="TEST-DECLINE")
    quote = http(buyer, "POST", QUOTE, {"items": body["items"], "coupon_code": "HALF"}, token)
    assert quote.json == {"subtotal_cents": 105, "discount_cents": 53, "total_cents": 52, "currency": "USD"}
    failed = http(buyer, "POST", BUY, body, token)
    assert failed.status_code == 201 and failed.json["status"] == "Failed"
    assert list_count(shop, "coupon_redemptions") == 0 and stock(shop, item) == 1
    assert http(seller, "GET", f"{SELLER_ORDERS}/{failed.json['id']}").json["shipping_address"] is None
    assert http(buyer, "POST", BUY, body, token).json["id"] == failed.json["id"]
    approved = http(buyer, "POST", BUY, order_body(item, coupon_code="HALF"), token)
    assert approved.status_code == 201 and approved.json["status"] == "Paid"
    assert approved.json["total_cents"] == 52
    assert stock(shop, item) == 0 and list_count(shop, "coupon_redemptions") == 1
    rows = http(finance, "GET", FINANCE + "/payments").json["items"]
    assert {(r["amount_cents"], r["decision"]) for r in rows} == {(52, "Declined"), (52, "Approved")}
    assert len({r["charge_id"] for r in rows}) == 2
    assert all(set(r) == {"order_id", "charge_id", "amount_cents", "currency", "decision", "created_at"} for r in rows)


def test_coupon_scope_expiry_once_per_buyer_and_cap(shop):
    item, _, _ = product(shop)
    coupon(shop, code="BIG", kind="fixed", value="999.00", max_uses=3)
    yesterday = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
    coupon(shop, code="OLD", starts=yesterday, ends=yesterday)
    tomorrow = (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()
    coupon(shop, code="FUTURE", starts=tomorrow, ends=tomorrow)
    buyer, token = get_buyer(shop)
    other, other_token = get_buyer(shop, "other")
    for code in ("OLD", "FUTURE", "MISSING"):
        response = http(buyer, "POST", QUOTE, {"items": order_body(item)["items"], "coupon_code": code}, token)
        assert response.status_code == 409 and response.json["error"] == "coupon_unavailable"
    first = http(buyer, "POST", BUY, order_body(item, coupon_code="BIG"), token)
    assert first.status_code == 201 and first.json["total_cents"] == 0
    assert http(buyer, "POST", BUY, order_body(item, coupon_code="BIG"), token).status_code == 409
    assert http(other, "POST", BUY, order_body(item, coupon_code="BIG"), other_token).status_code == 201


def test_checkout_server_reprices_after_quote_and_preserves_snapshot(shop):
    item, seller, seller_token = product(shop, price="10.00")
    buyer, token = get_buyer(shop)
    body = order_body(item)
    assert http(buyer, "POST", QUOTE, {"items": body["items"]}, token).json["total_cents"] == 1000
    assert http(seller, "PATCH", f"{SELLER}/{item}", {"price": "20.00"}, seller_token).status_code == 200
    response = http(buyer, "POST", BUY, body, token)
    assert response.status_code == 201 and response.json["total_cents"] == 2000
    assert http(seller, "PATCH", f"{SELLER}/{item}", {"price": "99.00"}, seller_token).status_code == 200
    replay = http(buyer, "POST", BUY, body, token)
    assert replay.status_code == 200 and replay.json == response.json
    assert http(buyer, "POST", BUY, {**body, "shipping_address": "Another address"}, token).status_code == 409
    assert charge_count(shop.config["PAYMENT_CLIENT"].app) == 1


def test_checkout_p3_mixed_sellers_draft_and_suspension(shop):
    item, seller, seller_token = product(shop)
    draft, _, _ = product(shop, owner="draft", published=False)
    buyer, token = get_buyer(shop)
    admin = shop.test_client()
    admin_token = configure_admin(admin)
    assert http(admin, "POST", f"/api/v1/admin/accounts/{shop.config['IDS']['draft']}/verify", {},
                admin_token).status_code == 200
    second, _, _ = product(shop, owner="draft")
    for path in (QUOTE, BUY):
        own = order_body(item) if path == BUY else {"items": order_body(item)["items"]}
        assert http(seller, "POST", path, own, seller_token).json["error"] == "self_dealing"
    assert http(buyer, "POST", BUY, order_body(draft), token).status_code == 404
    mixed = order_body(item, items=[{"product_id": p, "quantity": 1} for p in (item, second)])
    assert http(buyer, "POST", BUY, mixed, token).status_code == 400
    assert http(admin, "PATCH", f"/api/v1/admin/accounts/{shop.config['IDS']['seller']}/status",
                {"suspended": True}, admin_token).status_code == 200
    assert http(buyer, "POST", BUY, order_body(item), token).status_code == 404
    assert charge_count(shop.config["PAYMENT_CLIENT"].app) == 0


@pytest.mark.parametrize("tamper", ["quantity", "trusted_fields", "strings", "duplicates"])
def test_checkout_attack_payloads_never_charge(shop, tamper):
    item, _, _ = product(shop)
    buyer, token = get_buyer(shop)
    valid = order_body(item)
    attacks = {
        "quantity": [{**valid, "items": [{"product_id": item, "quantity": q}]} for q in (-1, 0, 0.5, True, "1", 5, 10**20)],
        "trusted_fields": [{**valid, field: value} for field, value in {
            "approved": True, "status": "Paid", "amount": 1, "price": "0.01", "currency": "USD",
            "total_cents": 0, "buyer_id": "other", "seller_id": "other", "charge_id": "stolen",
            "payment_url": "http://127.0.0.1:9443/charge", "discount": 1000,
        }.items()] + [{**valid, "items": [{**valid["items"][0], "price": "0.01"}]}],
        "strings": [{**valid, "idempotency_key": key} for key in ("", "../", "' OR 1=1 --")] +
                   [{**valid, "card_label": "4111111111111111"}, {**valid, "card_label": ["TEST-APPROVE"]},
                    {**valid, "shipping_address": "a\x00address"}, {**valid, "coupon_code": ["ONE", "TWO"]}],
        "duplicates": [{**valid, "items": valid["items"] * n} for n in (0, 2, 21)],
    }[tamper]
    for number, body in enumerate(attacks):
        # Use different pre-seeded buyers when the number of scenarios exceeds the checkout quota.
        if number == 8:
            buyer, token = get_buyer(shop, "other")
        assert http(buyer, "POST", BUY, body, token).status_code in (400, 409)
    assert list_count(shop, "orders") == 0 and stock(shop, item) == 4
    assert charge_count(shop.config["PAYMENT_CLIENT"].app) == 0


@pytest.mark.parametrize("target", ["stock", "coupon", "buyer_coupon", "same_key"])
def test_parallel_checkout_serializes_stock_coupon_and_idempotency(shop, target):
    item, _, _ = product(shop, stock=1 if target == "stock" else 4)
    coupon(shop, code="RACE", max_uses=1 if target == "coupon" else 3)
    first, a = get_buyer(shop)
    second, b = get_buyer(shop, "buyer" if target in {"buyer_coupon", "same_key"} else "other")
    params = {"coupon_code": "RACE"} if target != "stock" else {}
    body = order_body(item, **params)
    second_body = body if target == "same_key" else order_body(item, **params)
    start = Barrier(2)

    def send(client, token, value):
        start.wait(timeout=4)
        return http(client, "POST", BUY, value, token)

    with ThreadPoolExecutor(max_workers=2) as pool:
        one = pool.submit(send, first, a, body)
        two = pool.submit(send, second, b, second_body)
        results = [one.result(timeout=15), two.result(timeout=15)]
    assert sorted(r.status_code for r in results) == ([200, 201] if target == "same_key" else [201, 409])
    assert list_count(shop, "orders") == 1
    assert charge_count(shop.config["PAYMENT_CLIENT"].app) == 1
    assert list_count(shop, "coupon_redemptions") == (0 if target == "stock" else 1)
    assert stock(shop, item) == (0 if target == "stock" else 3)


def test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge(shop):
    item, _, _ = product(shop)
    buyer, token = get_buyer(shop)
    coupon(shop)
    transport = shop.config["PAYMENT_CLIENT"]
    body = order_body(item, coupon_code="HALF")
    transport.change = {"decision": "Declined"}
    assert http(buyer, "POST", BUY, body, token).status_code == 502
    transport.change, transport.authenticate_change = {"amount_cents": 1}, True
    assert http(buyer, "POST", BUY, body, token).status_code == 502
    assert stock(shop, item) == 4 and list_count(shop, "coupon_redemptions") == list_count(shop, "orders") == 0
    transport.change = None
    assert http(buyer, "POST", BUY, body, token).status_code == 201
    finance, _ = get_buyer(shop, "finance")
    charge_id = http(finance, "GET", FINANCE + "/payments").json["items"][0]["charge_id"]
    transport.change = {"charge_id": charge_id}
    assert http(buyer, "POST", BUY, order_body(item), token).status_code == 502
    assert stock(shop, item) == 3 and list_count(shop, "payments") == 1


def test_order_state_machine_and_all_order_views_are_scoped(shop):
    item, seller, seller_token = product(shop)
    buyer, token = get_buyer(shop)
    other, unrelated_token = get_buyer(shop, "other")
    unverified, wrong_seller_token = get_buyer(shop, "draft")
    paid = http(buyer, "POST", BUY, order_body(item), token).json
    path = f"{ORDERS}/{paid['id']}"
    seller_path = f"{SELLER_ORDERS}/{paid['id']}"
    ship, deliver = seller_path + "/ship", path + "/deliver"
    assert http(buyer, "POST", deliver, {}, token).status_code == 409
    assert http(other, "GET", path).status_code == 404
    assert http(unverified, "GET", seller_path).status_code == 404
    assert http(unverified, "POST", ship, {"tracking_number": "ABC-01"}, wrong_seller_token).status_code == 404
    assert http(other, "POST", deliver, {}, unrelated_token).status_code == 404
    assert http(buyer, "POST", ship, {"tracking_number": "ABC-01"}, token).status_code == 403
    assert http(seller, "GET", path).status_code == 404
    assert http(seller, "POST", ship, {"tracking_number": "ABC-01", "status": "Delivered"}, seller_token).status_code == 400
    assert http(seller, "POST", ship, {"tracking_number": "ABC-01"}, seller_token).json["status"] == "Shipped"
    assert http(seller, "POST", ship, {"tracking_number": "ABC-02"}, seller_token).status_code == 409
    assert http(buyer, "POST", deliver, {}, token).json["status"] == "Delivered"
    assert http(buyer, "POST", deliver, {}, token).status_code == 409
    assert http(other, "GET", ORDERS).json["items"] == []
    assert http(unverified, "GET", SELLER_ORDERS).json["items"] == []
    assert http(buyer, "GET", ORDERS).json["items"][0]["tracking_number"] == "ABC-01"
    assert "shipping_address" not in http(seller, "GET", SELLER_ORDERS).json["items"][0]
    failed = http(buyer, "POST", BUY, order_body(item, card_label="TEST-DECLINE"), token).json["id"]
    assert http(seller, "POST", f"{SELLER_ORDERS}/{failed}/ship",
                {"tracking_number": "ABC-03"}, seller_token).status_code == 409


def test_finance_and_admin_matrix_and_coupon_bounds(shop):
    officer, officer_token = get_buyer(shop, "finance")
    admin = shop.test_client()
    admin_token = configure_admin(admin)
    buyer, buyer_token = get_buyer(shop)
    for client, token in ((admin, admin_token), (buyer, buyer_token)):
        assert http(client, "POST", FINANCE + "/coupons", coupon_body(), token).status_code == 403
        assert http(client, "GET", FINANCE + "/payments").status_code == 403
    assert http(officer, "GET", "/api/v1/admin/accounts").status_code == 403
    assert http(officer, "POST", "/api/v1/seller/application", {"store_name": "Privilege theft"}, officer_token).status_code == 403
    assert http(officer, "POST", BUY, order_body("f" * 32), officer_token).status_code == 403
    for change in ({"value": "-1"}, {"value": "100.01"}, {"value": "0"}, {"max_uses": True},
                   {"starts": "2999-02-31"}, {"starts": "2999-01-01"},
                   {"used": 10}, {"kind": []}, {"code": "a' OR 1=1 --"}):
        assert http(officer, "POST", FINANCE + "/coupons", coupon_body(**change), officer_token).status_code == 400
    assert http(officer, "POST", FINANCE + "/coupons", coupon_body(), officer_token).status_code == 201
    assert http(officer, "POST", FINANCE + "/coupons", coupon_body(code="half"), officer_token).status_code == 409


@pytest.mark.parametrize("path,limit", [(QUOTE, 12), (BUY, 8)])
def test_coupon_and_checkout_rate_limits_are_per_account(shop, path, limit):
    item, _, _ = product(shop)
    buyer, token = get_buyer(shop)
    for attempt in range(limit + 1):
        body = {"items": order_body(item)["items"], "coupon_code": f"MISS-{attempt}"}
        if path == BUY:
            body = order_body(item, coupon_code=f"MISS-{attempt}")
        result = http(buyer, "POST", path, body, token, {"X-Forwarded-For": f"203.0.113.{attempt}"})
        assert result.status_code == (409 if attempt < limit else 429)
    assert "Retry-After" in result.headers
    assert charge_count(shop.config["PAYMENT_CLIENT"].app) == 0

