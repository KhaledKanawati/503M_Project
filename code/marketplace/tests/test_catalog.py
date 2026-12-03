import json
import logging
from urllib.parse import urlencode

import pytest

from conftest import configure_admin, http, sign_in

PUBLIC = "/api/v1/products"
SELLER = "/api/v1/seller/products"
PRODUCT = {"name": "Wool pouch", "description": "Woven by hand", "price": "21.01", "stock": 4}


def create(client, token, **overrides):
    response = http(client, "POST", SELLER, {**PRODUCT, **overrides}, token)
    assert response.status_code == 201, response.json
    return response.json["id"]


def test_p1_and_p2_draft_ownership_and_publish_fail_closed(app, caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger="market.audit")
    seller, unverified, admin, guest = [app.test_client() for _ in range(4)]
    verified_token = sign_in(seller, "seller")
    unverified_token = sign_in(unverified, "draft")
    target = create(unverified, unverified_token)
    mine = create(seller, verified_token)
    path = f"{SELLER}/{target}"
    assert http(guest, "GET", f"{PUBLIC}/{target}").status_code == 404
    assert http(unverified, "GET", path).status_code == 200
    assert http(seller, "GET", path).status_code == 404
    assert http(seller, "PATCH", path, {"stock": 0}, verified_token).status_code == 404
    assert http(seller, "POST", f"{path}/publish", {}, verified_token).status_code == 404
    assert http(unverified, "POST", f"{path}/publish", {}, unverified_token).status_code == 403
    assert http(guest, "GET", SELLER).status_code == 401
    assert [item["id"] for item in http(seller, "GET", SELLER).json["items"]] == [mine]
    verify = f"/api/v1/admin/accounts/{app.config['IDS']['draft']}/verify"
    assert http(unverified, "POST", verify, {}, unverified_token).status_code == 403
    assert http(admin, "POST", verify, {}, configure_admin(admin)).status_code == 200
    with monkeypatch.context() as patch:
        patch.setitem(app.config["POLICIES"]["publish_product"], "policies", ["bad_policy"])
        assert http(unverified, "POST", f"{path}/publish", {}, unverified_token).status_code == 403
        assert http(guest, "GET", f"{PUBLIC}/{target}").status_code == 404
    assert http(unverified, "POST", f"{path}/publish", {}, unverified_token).status_code == 200
    assert http(guest, "GET", f"{PUBLIC}/{target}").status_code == 200
    assert http(unverified, "POST", f"{path}/unpublish", {}, unverified_token).status_code == 200
    assert http(guest, "GET", f"{PUBLIC}/{target}").status_code == 404
    events = [json.loads(event.message) for event in caplog.records if event.name == "market.audit"]
    decisions = {(event.get("policy"), event.get("outcome")) for event in events}
    assert {("P1", "allow"), ("P1", "deny"), ("P1+P2", "allow"), ("P2", "deny"),
            ("policy_error", "deny")} <= decisions


@pytest.mark.parametrize("overrides", [
    {"seller_id": "somebody"}, {"status": "Published"}, {"verified": True},
    {"price": "-1.50"}, {"price": "1.001"}, {"price": 1.25},
    {"stock": True}, {"stock": -1}, {"stock": 1000001}, {"name": "a\r\nb"},
])
def test_catalog_rejects_mass_assignment_and_invalid_values(app, overrides):
    client = app.test_client()
    token = sign_in(client, "seller")
    assert http(client, "POST", SELLER, {**PRODUCT, **overrides}, token).status_code == 400
    assert http(client, "GET", SELLER).json["items"] == []


def test_catalog_pagination_literal_search_and_second_order_injection(app):
    seller, guest = app.test_client(), app.test_client()
    token = sign_in(seller, "seller")
    stored = "Pouch'); UPDATE products SET stock=0; --"
    public_id = create(seller, token, name=stored)
    create(seller, token, name="Hidden pouch")
    assert http(seller, "POST", f"{SELLER}/{public_id}/publish", {}, token).status_code == 200
    for q in ["' OR 1=1 --", "' UNION SELECT * FROM users --", "' ORDER BY 9 --",
              "' AND SUBSTR('s',1,1)='s' --", "' AND randomblob(99999999) --",
              "' AND 1/0 --", "xp_dirtree", "%", "_", "Hidden"]:
        assert http(guest, "GET", PUBLIC + "?" + urlencode({"q": q})).json["items"] == []
    listed = http(guest, "GET", PUBLIC + "?" + urlencode({"q": stored})).json["items"]
    assert len(listed) == 1
    assert listed[0]["name"] == stored and listed[0]["stock"] == 4
    assert set(listed[0]) == {"id", "name", "description", "price_cents", "stock", "store_name", "photo_url"}
    assert http(guest, "GET", PUBLIC + "?page=1&page=2").status_code == 400
    assert http(guest, "GET", PUBLIC + "?sort=name%20DESC").status_code == 400


def test_wrong_http_methods_and_override_cannot_publish(app):
    seller = app.test_client()
    token = sign_in(seller, "seller")
    product = create(seller, token)
    path = f"{SELLER}/{product}/publish"
    for method in ("GET", "HEAD", "PUT", "OPTIONS", "PATCH", "DELETE"):
        assert http(seller, method, path, token=token, headers={
            "X-HTTP-Method-Override": "POST", "X-Rewrite-URL": path,
        }).status_code == 405
    assert http(seller, "GET", f"{SELLER}/{product}").json["status"] == "Draft"


def test_buyer_can_apply_once_and_keeps_buyer_role(app):
    client = app.test_client()
    token = sign_in(client, "buyer")
    path = "/api/v1/seller/application"
    assert http(client, "POST", path, {"store_name": "Studio", "seller_state": "verified"}, token).status_code == 400
    assert http(client, "POST", path, {"store_name": "Studio"}, token).status_code == 201
    profile = http(client, "GET", "/api/v1/auth/me").json
    assert profile["roles"] == ["buyer", "seller"] and profile["seller_state"] == "unverified"
    product = create(client, token)
    assert http(client, "POST", f"{SELLER}/{product}/publish", {}, token).status_code == 403
    assert http(client, "POST", path, {"store_name": "New studio"}, token).status_code == 409

