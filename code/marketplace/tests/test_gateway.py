from concurrent.futures import ThreadPoolExecutor
import secrets
import time

import pytest

from market.db import connect
from market.gateway import create_gateway
from market.payment import PaymentError, signed_headers, verify_reply, wire_json
from conftest import http

CHARGE = {"idempotency_key": "a" * 64, "checkout_digest": "b" * 64, "currency": "USD", "amount_cents": 123,
          "card_label": "TEST-APPROVE"}


@pytest.fixture
def gateway(tmp_path):
    key = secrets.token_bytes(32)
    return create_gateway(tmp_path / "gateway.db", key=key), key


def submit(gateway, data=None, *, body=None, modify=None, purpose="request", now=None):
    app, key = gateway
    body = body if body is not None else wire_json(data if data is not None else CHARGE)
    headers = signed_headers(body, key, purpose, now)
    if modify:
        headers.update(modify)
    with app.test_client() as client:
        return http(client, "POST", "/charge", data=body, headers=headers)


def charge_count(app):
    conn = connect(app.config["DATABASE"])
    try:
        return conn.execute("SELECT count(*) FROM charges").fetchone()[0]
    finally:
        conn.close()


def test_gateway_rejects_unsigned_forged_wrong_purpose_and_stale(gateway):
    app, key = gateway
    with app.test_client() as client:
        assert http(client, "POST", "/charge", CHARGE).status_code == 401
        stale = signed_headers(wire_json(CHARGE), key, "request")
        assert http(client, "POST", "/charge", {**CHARGE, "amount_cents": 1}, headers=stale).status_code == 401
        assert http(client, "GET", "/charge").status_code == 405
    assert submit(gateway, modify={"X-Signature": "0" * 64}).status_code == 401
    assert submit(gateway, purpose="response").status_code == 401
    assert submit(gateway, now=int(time.time()) - 121).status_code == 401
    assert submit(gateway, now=int(time.time()) + 121).status_code == 401
    assert charge_count(app) == 0


@pytest.mark.parametrize("change", [
    {"amount_cents": -1}, {"amount_cents": 0.01}, {"amount_cents": True}, {"amount_cents": 10**15},
    {"currency": "EUR"}, {"card_label": "4111111111111111"}, {"approved": True},
    {"checkout_digest": "missing"}, {"idempotency_key": ""},
])
def test_gateway_validates_signed_request(gateway, change):
    assert submit(gateway, {**CHARGE, **change}).status_code == 400
    assert charge_count(gateway[0]) == 0


def test_gateway_idempotency_concurrent_replay_and_payload_binding(gateway):
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: submit(gateway), range(4)))
    assert [r.status_code for r in results] == [200] * 4
    assert len({r.json["charge_id"] for r in results}) == 1
    assert charge_count(gateway[0]) == 1
    for change in ({"amount_cents": 124}, {"card_label": "TEST-DECLINE"}, {"checkout_digest": "c" * 64}):
        assert submit(gateway, {**CHARGE, **change}).status_code == 409
    declined = submit(gateway, {**CHARGE, "idempotency_key": "c" * 64, "card_label": "TEST-DECLINE"})
    assert declined.json["decision"] == "Declined"
    assert declined.json["charge_id"] != results[0].json["charge_id"]


def test_gateway_reply_bound_to_amount_currency_key_request_and_decision(gateway):
    _, key = gateway
    response = submit(gateway)
    raw = wire_json(CHARGE)
    result = verify_reply(response.data, response.headers, key, CHARGE, raw)
    assert result["decision"] == "Approved"
    for change in ({"amount_cents": 0}, {"currency": "EUR"}, {"idempotency_key": "c" * 64},
                   {"request_digest": "c" * 64}, {"decision": ["Approved"]}, {"charge_id": "../gateway.db"}):
        forged = wire_json({**result, **change})
        with pytest.raises(PaymentError):
            verify_reply(forged, signed_headers(forged, key, "response"), key, CHARGE, raw)
    with pytest.raises(PaymentError):
        verify_reply(response.data.replace(b"Approved", b"Declined"), response.headers, key, CHARGE, raw)
    with pytest.raises(PaymentError):
        verify_reply(response.data, signed_headers(response.data, key, "response", int(time.time()) - 180),
                     key, CHARGE, raw)

