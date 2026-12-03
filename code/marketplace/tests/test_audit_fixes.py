"""Regression tests for the 30 November 2026 audit fixes."""
import json
import logging

import pytest

from test_checkout import shop  # noqa: F401  (fixture)

from market.accounts import password_value, weak_password
from market.http import Problem
from conftest import configure_admin, http, sign_in

ACCOUNTS = "/api/v1/admin/accounts"


def status_path(app, name):
    return f"{ACCOUNTS}/{app.config['IDS'][name]}/status"


def test_sod_policy_denies_admin_self_suspension_and_allows_others(app, caplog):
    caplog.set_level(logging.INFO, logger="market.audit")
    admin = app.test_client()
    csrf = configure_admin(admin)
    # Deny: the central SoD policy refuses an Admin changing its own status.
    for value in (True, False):
        reply = http(admin, "PATCH", status_path(app, "admin"), {"suspended": value}, csrf)
        assert reply.status_code == 403 and reply.json["error"] == "self_status"
    assert http(admin, "GET", "/api/v1/auth/me").status_code == 200
    # Allow: the same Admin can still suspend and reactivate another account.
    assert http(admin, "PATCH", status_path(app, "buyer"), {"suspended": True}, csrf).status_code == 200
    assert http(admin, "PATCH", status_path(app, "buyer"), {"suspended": False}, csrf).status_code == 200
    records = [json.loads(r.message) for r in caplog.records if r.name == "market.audit"]
    assert any(r["event"] == "authorization" and r["outcome"] == "deny" and r["policy"] == "SoD"
               for r in records)
    assert any(r["event"] == "authorization" and r["outcome"] == "allow" and r["policy"] == "SoD"
               for r in records)


def test_sod_policy_binding_is_configured_in_policy_file(app):
    assert app.config["POLICIES"]["account_status"] == {"roles": ["admin"], "policies": ["SoD"]}


def test_admin_can_find_account_by_email_and_others_cannot(app):
    admin = app.test_client()
    configure_admin(admin)
    listing = http(admin, "GET", ACCOUNTS)
    assert listing.status_code == 200
    assert {"buyer@test.example", "seller@test.example"} <= {item["email"] for item in listing.json["items"]}
    found = http(admin, "GET", ACCOUNTS + "?email=BUYER@test.example")
    assert found.status_code == 200 and len(found.json["items"]) == 1
    assert found.json["items"][0]["id"] == app.config["IDS"]["buyer"]
    assert set(found.json["items"][0]) == {"id", "email", "base_role", "seller_state", "store_name",
                                           "suspended", "bootstrap"}
    assert http(admin, "GET", ACCOUNTS + "?email=nobody@test.example").json["items"] == []
    for bad in ("?email=not-an-email", "?email=a@b.c&email=d@e.f", "?role=admin"):
        assert http(admin, "GET", ACCOUNTS + bad).status_code == 400
    for name in ("buyer", "seller", "finance"):
        other = app.test_client()
        sign_in(other, name)
        assert http(other, "GET", ACCOUNTS + "?email=buyer@test.example").status_code == 403


def test_admin_account_lookup_reaches_signed_collector_without_private_fields(app, tmp_path):
    from market.audit_store import AuditStore, verify
    store = AuditStore(tmp_path / "audit", tmp_path / "signing.key", owner="Regression test",
                       key_codec=(lambda raw, label: raw, lambda raw: raw))
    admin = app.test_client()
    configure_admin(admin)
    app.config["AUDIT_SINK"] = store
    assert http(admin, "GET", ACCOUNTS).status_code == 200
    assert http(admin, "GET", ACCOUNTS + "?email=buyer@test.example").status_code == 200
    records = [json.loads(line)["event"] for path in (tmp_path / "audit").glob("events-*.jsonl")
               for line in path.read_text().splitlines()]
    lookups = [record for record in records if record.get("action") == "list_accounts"]
    assert {record["filtered"] for record in lookups} == {False, True}
    assert all(not {"email", "phone", "full_name"}.intersection(record) for record in lookups)
    assert verify(tmp_path / "audit", (tmp_path / "audit" / "verification.pub").read_bytes())[0] > 0
    with pytest.raises(ValueError):
        store.append({"event": "admin_operation", "email": "buyer@test.example"})


@pytest.mark.parametrize("password", [
    "Password1234567!", "dragondragondragon", "Football12345678", "qwertyuiop123456",
    "iseedeadpeople", "1qaz2wsx3edc4rfv", "abcabcabcabcabc", "aaaaaaaaaaaaaaaa1", "12345678901234567",
])
def test_leaked_or_padded_passwords_are_rejected(password):
    assert weak_password(password)
    with pytest.raises(Problem):
        password_value(password, new=True)


@pytest.mark.parametrize("password", [
    "Compass Admin 2026!", "Ledger Finance 2026!", "Ledger Audit 2026!", "Olive Maker 2026!",
    "correct horse battery staple", "Sunshine Beach Walk 2026",
])
def test_reasonable_passphrases_are_accepted(password):
    assert not weak_password(password)
    assert password_value(password, new=True) == password


def test_seed_has_two_finance_officers_and_two_verified_stores():
    from seed import ACCOUNTS as SEEDED, SECOND_STORE
    roles = [row[3] for row in SEEDED]
    assert roles.count("finance") == 2
    stores = {row[5] for row in SEEDED if row[4] == "verified"}
    assert {"Cedar Workshop", "Olive Press"} <= stores
    assert any(row[4] == "unverified" for row in SEEDED)
    assert SECOND_STORE[1] and all(product[4] == "Published" for product in SECOND_STORE[1])
    assert all(not weak_password(row[2]) for row in SEEDED)


def test_order_list_names_the_item_and_store(shop):
    from test_checkout import BUY, ORDERS, SELLER_ORDERS, get_buyer, order_body, product
    item, seller, _ = product(shop)
    buyer, token = get_buyer(shop)
    assert http(buyer, "POST", BUY, order_body(item), token).status_code == 201
    for client, path in ((buyer, ORDERS), (seller, SELLER_ORDERS)):
        first = http(client, "GET", path).json["items"][0]
        assert first["item_summary"] and first["store_name"] == "seller store"
