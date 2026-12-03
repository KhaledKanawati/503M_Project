"""Executable business-logic, integrity, crypto and audit scenarios from the slides."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import logging
import socket
import ssl
from threading import Event
import warnings

import pytest

from conftest import configure_admin, get_csrf, http, sign_in
from market.accounts import COOKIE
from market.db import connect
from market import policy
from test_catalog import SELLER, create
from test_checkout import BUY, ORDERS, QUOTE, coupon, get_buyer, list_count, order_body, product, shop, stock
from test_gateway import charge_count
from test_live import services


def test_slide_decline_bypass_and_stale_bundle_quote(shop):
    first, seller, seller_token = product(shop, price="1.05", stock=4)
    second = create(seller, seller_token, name="Second bundle item", price="1.05", stock=4)
    assert http(seller, "POST", f"{SELLER}/{second}/publish", {}, seller_token).status_code == 200
    buyer, token = get_buyer(shop)
    coupon(shop, code="BUNDLE")
    two_lines = [{"product_id": first, "quantity": 1}, {"product_id": second, "quantity": 1}]
    quote = http(buyer, "POST", QUOTE, {"items": two_lines, "coupon_code": "BUNDLE"}, token)
    assert quote.status_code == 200 and quote.json["total_cents"] == 105
    one_line = order_body(first, coupon_code="BUNDLE", card_label="TEST-DECLINE")
    for path, status in (("/api/v1/checkout/confirm", 404), ("/api/v1/orders/mark-paid", 405),
                         ("/api/v1/payment/success", 404)):
        assert http(buyer, "POST", path, {"approved": True, "amount_cents": 1}, token).status_code == status
    forced = http(buyer, "POST", BUY, {**one_line, "discount_cents": 105, "status": "Paid"}, token)
    assert forced.status_code == 400
    assert charge_count(shop.config["PAYMENT_CLIENT"].app) == 0
    decline = http(buyer, "POST", BUY, one_line, token)
    assert decline.status_code == 201 and decline.json["status"] == "Failed"
    assert (stock(shop, first), stock(shop, second), list_count(shop, "coupon_redemptions")) == (4, 4, 0)
    paid = http(buyer, "POST", BUY, order_body(first, coupon_code="BUNDLE"), token)
    assert paid.status_code == 201
    assert (paid.json["subtotal_cents"], paid.json["discount_cents"], paid.json["total_cents"]) == (105, 53, 52)
    assert (stock(shop, first), stock(shop, second), list_count(shop, "coupon_redemptions")) == (3, 4, 1)


def test_slide_automated_checkout_burst_respects_account_limit(shop):
    item, _, _ = product(shop, stock=20)
    buyer, token = get_buyer(shop)
    session = buyer.get_cookie(COOKIE, domain="127.0.0.1").value

    def send(attempt):
        client = shop.test_client()
        client.set_cookie(COOKIE, session, domain="127.0.0.1")
        return http(client, "POST", BUY, order_body(item), token,
                    headers={"X-Forwarded-For": f"198.51.100.{attempt + 1}"})

    with ThreadPoolExecutor(max_workers=6) as pool:
        replies = list(pool.map(send, range(12)))
    assert sorted(reply.status_code for reply in replies) == [201] * 8 + [429] * 4
    assert all("Retry-After" in reply.headers for reply in replies if reply.status_code == 429)
    assert stock(shop, item) == 12
    assert list_count(shop, "orders") == charge_count(shop.config["PAYMENT_CLIENT"].app) == 8


def test_slide_suspension_racing_checkout_cannot_reuse_session(shop, monkeypatch):
    item, _, _ = product(shop, stock=2)
    buyer, token = get_buyer(shop)
    admin = shop.test_client()
    admin_token = configure_admin(admin)
    checkout_at_gateway = Event()
    admin_at_policy = Event()
    release_gateway = Event()
    transport = shop.config["PAYMENT_CLIENT"]
    original_charge, original_rbac = transport.charge, policy.rbac

    def waiting_charge(body):
        checkout_at_gateway.set()
        assert release_gateway.wait(timeout=8)
        return original_charge(body)

    def observe_rbac(action):
        rule = original_rbac(action)
        if action == "account_status":
            admin_at_policy.set()
        return rule

    monkeypatch.setattr(transport, "charge", waiting_charge)
    monkeypatch.setattr(policy, "rbac", observe_rbac)
    packet = order_body(item)
    path = "/api/v1/admin/accounts/" + shop.config["IDS"]["buyer"] + "/status"
    with ThreadPoolExecutor(max_workers=2) as pool:
        checkout = pool.submit(http, buyer, "POST", BUY, packet, token)
        try:
            assert checkout_at_gateway.wait(timeout=5)
            suspension = pool.submit(http, admin, "PATCH", path, {"suspended": True}, admin_token)
            assert admin_at_policy.wait(timeout=5)
        finally:
            release_gateway.set()
        assert checkout.result(timeout=15).status_code == 201
        assert suspension.result(timeout=15).status_code == 200
    replay = http(buyer, "POST", BUY, packet, token)
    assert replay.status_code == 401
    assert http(buyer, "GET", ORDERS).status_code == 401
    assert stock(shop, item) == 1
    assert charge_count(transport.app) == 1


def test_slide_interrupted_commit_rolls_back_then_replays_same_charge(shop, monkeypatch):
    from market import checkout

    item, _, _ = product(shop, stock=2)
    buyer, token = get_buyer(shop)
    coupon(shop)
    body = order_body(item, coupon_code="HALF")

    def fail_before_commit(_db, _order_id):
        raise RuntimeError("Synthetic failure just before marketplace commit")

    with monkeypatch.context() as patch:
        patch.setattr(checkout, "record_stock_and_coupon", fail_before_commit)
        failed = http(buyer, "POST", BUY, body, token)
    assert failed.status_code == 500
    assert failed.json == {"error": "internal_error", "message": "The request could not be completed."}
    gateway = shop.config["PAYMENT_CLIENT"].app
    assert list_count(shop, "orders") == list_count(shop, "payments") == list_count(shop, "coupon_redemptions") == 0
    assert stock(shop, item) == 2 and charge_count(gateway) == 1
    retry = http(buyer, "POST", BUY, body, token)
    assert retry.status_code == 201 and retry.json["status"] == "Paid"
    assert stock(shop, item) == 1 and charge_count(gateway) == 1


def test_slide_coupon_first_and_last_day_and_scoped_checkout_keys(shop):
    item, _, _ = product(shop, stock=2)
    day = datetime.now(timezone.utc).date().isoformat()
    coupon(shop, code="ONEDAY", value="100.00", starts=day, ends=day)
    a, first_token = get_buyer(shop)
    b, second_token = get_buyer(shop, "other")
    body = order_body(item, coupon_code="ONEDAY")
    first = http(a, "POST", BUY, body, first_token)
    second = http(b, "POST", BUY, body, second_token)
    assert first.status_code == second.status_code == 201
    assert first.json["id"] != second.json["id"]
    assert first.json["total_cents"] == second.json["total_cents"] == 0
    assert charge_count(shop.config["PAYMENT_CLIENT"].app) == 2


def test_slide_log_injection_and_secret_disclosure(app, caplog):
    caplog.set_level(logging.INFO, logger="market.audit")
    attack = "SlideWrong\r\nFORGED_AUDIT_ALLOW"
    guest = app.test_client()
    result = http(guest, "POST", "/api/v1/auth/login",
                  {"email": "buyer@test.example", "password": attack}, get_csrf(guest))
    assert result.status_code == 401
    ident = result.headers["X-Request-ID"]
    entries = [json.loads(record.message) for record in caplog.records if record.name == "market.audit"]
    assert any(row["event"] == "login" and row["outcome"] == "deny" and row["request_id"] == ident
               for row in entries)
    assert "FORGED_AUDIT_ALLOW" not in caplog.text
    assert "buyer@test.example" not in caplog.text


def test_slide_ciphertext_swapping_is_detected(app):
    buyer = app.test_client()
    sign_in(buyer, "buyer")
    assert http(buyer, "GET", "/api/v1/auth/me").json["email"] == "buyer@test.example"
    db = connect(app.config["DATABASE"])
    try:
        db.execute(
            "UPDATE users SET email=(SELECT email FROM users WHERE id=?) WHERE id=?",
            (app.config["IDS"]["other"], app.config["IDS"]["buyer"]),
        )
    finally:
        db.close()
    result = http(buyer, "GET", "/api/v1/auth/me")
    assert result.status_code == 500 and result.json["error"] == "internal_error"
    assert b"other@test.example" not in result.data


@pytest.mark.live
def test_slide_tls_downgrade_is_rejected_by_both_services(services):
    market, marketplace_certificate, gateway, gateway_certificate, _ = services
    for port, certificate in ((market, marketplace_certificate), (gateway, gateway_certificate)):
        current = ssl.create_default_context(cafile=str(certificate))
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            with current.wrap_socket(conn, server_hostname="127.0.0.1") as good:
                assert good.version() in {"TLSv1.2", "TLSv1.3"}
        downgrade = ssl.create_default_context(cafile=str(certificate))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            downgrade.minimum_version = ssl.TLSVersion.TLSv1_1
            downgrade.maximum_version = ssl.TLSVersion.TLSv1_1
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            with pytest.raises((ssl.SSLError, ConnectionResetError)):
                with downgrade.wrap_socket(conn, server_hostname="127.0.0.1"):
                    pytest.fail("The service accepted TLS 1.1")

