import json
import logging
import time

import pytest

from market.accounts import COOKIE
from market.db import connect
from conftest import BASE, PASSWORD, configure_admin, get_csrf, http, sign_in

LOGIN = "/api/v1/auth/login"
ME = "/api/v1/auth/me"
LOGOUT = "/api/v1/auth/logout"
REGISTER = "/api/v1/auth/register"
CREDS = {"email": "buyer@test.example", "password": PASSWORD}


def test_registration_allowlist_and_duplicate_generic(app):
    client = app.test_client()
    csrf = get_csrf(client)
    body = {"email": "new@test.example", "password": PASSWORD, "full_name": "New Buyer", "phone": "+96170123456"}
    assert http(client, "POST", REGISTER, {**body, "role": "admin"}, csrf).status_code == 400
    first = http(client, "POST", REGISTER, body, csrf)
    second = http(client, "POST", REGISTER, body, csrf)
    assert first.status_code == second.status_code == 202
    assert first.json == second.json
    sign_in(client, "new")
    assert http(client, "GET", ME).json["roles"] == ["buyer"]


def test_auth_cookie_fixation_expiry_logout_and_forgery(app):
    client, attacker = app.test_client(), app.test_client()
    anon = get_csrf(client)
    old_cookie = client.get_cookie(COOKIE, domain="127.0.0.1").value
    login = http(client, "POST", LOGIN, CREDS, anon)
    assert login.status_code == 200
    cookie = client.get_cookie(COOKIE, domain="127.0.0.1")
    assert cookie.value != old_cookie and cookie.http_only and cookie.secure
    assert cookie.same_site == "Lax" and cookie.origin_only and cookie.path == "/"
    for forged in (old_cookie, "1", cookie.value[:-1] + ("a" if cookie.value[-1] != "a" else "b"),
                   "eyJhbGciOiJub25lIn0.eyJhZG1pbiI6dHJ1ZX0."):
        attacker.set_cookie(COOKIE, forged, domain="127.0.0.1")
        assert http(attacker, "GET", ME, headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    attacker.set_cookie(COOKIE, cookie.value, domain="127.0.0.1")
    assert http(client, "POST", LOGOUT, {}, login.json["csrf_token"]).status_code == 204
    assert http(attacker, "GET", ME).status_code == 401
    sign_in(client, "buyer")
    db = connect(app.config["DATABASE"])
    try:
        db.execute("UPDATE sessions SET expires=?", (int(time.time()) - 1,))
    finally:
        db.close()
    assert http(client, "GET", ME).status_code == 401


@pytest.mark.parametrize("headers,send_token", [
    ({}, False), ({"Origin": "https://evil.example"}, True),
    ({"Sec-Fetch-Site": "same-site"}, True), ({"Origin": "null"}, True),
])
def test_login_csrf_and_origin(app, headers, send_token):
    client = app.test_client()
    token = get_csrf(client)
    response = http(client, "POST", LOGIN, CREDS, token if send_token else None, headers)
    assert response.status_code == 403
    assert http(client, "GET", ME).status_code == 401


def test_csrf_from_other_session_fails(app):
    victim, attacker = app.test_client(), app.test_client()
    sign_in(victim, "buyer")
    assert http(victim, "POST", LOGOUT, {}, get_csrf(attacker)).status_code == 403
    assert http(victim, "GET", ME).status_code == 200


def test_login_rejects_sql_authentication_bypass(app):
    client = app.test_client()
    csrf = get_csrf(client)
    for attempt in ({**CREDS, "password": "' OR '1'='1' --"},
                    {"email": "'or'1'='1'@test.example", "password": PASSWORD}):
        assert http(client, "POST", LOGIN, attempt, csrf).json["error"] == "invalid_credentials"
    assert http(client, "GET", ME).status_code == 401


def test_password_reauth_changes_only_self_and_revokes_sessions(app):
    one, two = app.test_client(), app.test_client()
    csrf = sign_in(one, "buyer")
    sign_in(two, "buyer")
    path = "/api/v1/auth/password"
    body = {"current_password": PASSWORD, "new_password": "Changed buyer passphrase!"}
    assert http(one, "POST", path, {**body, "user_id": app.config["IDS"]["other"]}, csrf).status_code == 400
    assert http(one, "POST", path, {"new_password": body["new_password"]}, csrf).status_code == 400
    assert http(one, "POST", path, {**body, "current_password": "wrong"}, csrf).status_code == 403
    updated = http(one, "POST", path, body, csrf)
    assert updated.status_code == 200
    assert http(two, "GET", ME).status_code == 401
    assert http(one, "POST", LOGOUT, {}, csrf).status_code == 403
    assert http(one, "POST", LOGOUT, {}, updated.json["csrf_token"]).status_code == 204


def test_bootstrap_gate_role_separation_and_suspension(app, caplog):
    caplog.set_level(logging.INFO, logger="market.audit")
    admin, buyer = app.test_client(), app.test_client()
    csrf = sign_in(admin, "admin")
    token = sign_in(buyer, "buyer")
    path = f"/api/v1/admin/accounts/{app.config['IDS']['buyer']}/status"
    assert http(admin, "PATCH", path, {"suspended": True}, csrf).json["error"] == "bootstrap_required"
    csrf = configure_admin(admin, csrf)
    assert http(buyer, "PATCH", path, {"suspended": True}, token,
                {"Referer": f"{BASE}/api/v1/admin/accounts", "X-Original-URL": path}).status_code == 403
    assert http(admin, "PATCH", path, {"suspended": True, "role": "finance"}, csrf).status_code == 400
    assert http(admin, "PATCH", path, {"suspended": True}, csrf).status_code == 200
    assert http(buyer, "GET", ME).status_code == 401
    assert http(buyer, "POST", LOGIN, CREDS, get_csrf(buyer)).status_code == 401
    assert http(admin, "PATCH", path, {"suspended": False}, csrf).status_code == 200
    assert http(buyer, "GET", ME).status_code == 401
    sign_in(buyer, "buyer")
    records = [json.loads(record.message) for record in caplog.records if record.name == "market.audit"]
    assert {"suspend", "reactivate", "bootstrap"} <= {
        r["action"] for r in records if r["event"] == "admin_operation"}
    assert any(r.get("policy") == "RBAC" and r["outcome"] == "deny" for r in records)
    assert PASSWORD not in caplog.text and CREDS["email"] not in caplog.text


def test_credential_guessing_limits_shared_across_clients_and_spoofed_ips(app):
    first = app.test_client()
    assert http(first, "POST", LOGIN, {"email": "unknown@test.example", "password": "wrong"},
                get_csrf(first)).json["error"] == "invalid_credentials"
    for attempt in range(9):
        client = app.test_client()
        response = http(client, "POST", LOGIN, {**CREDS, "password": "wrong"}, get_csrf(client),
                        {"X-Forwarded-For": f"198.51.100.{attempt}"})
        assert response.status_code == (401 if attempt < 8 else 429)
    assert int(response.headers["Retry-After"]) > 0


@pytest.mark.parametrize("body,content_type,status", [
    ('[{"email":"buyer@test.example","password":"a"}]', "application/json", 400),
    ('{"email":"buyer@test.example","email":"admin@test.example","password":"a"}', "application/json", 400),
    ('{"email":"buyer@test.example","password":NaN}', "application/json", 400),
    ('<doc/>', "application/xml", 415),
    ('x' * 17000, "application/json", 413),
])
def test_auth_payload_parsing_limits(app, body, content_type, status):
    client = app.test_client()
    assert http(client, "POST", LOGIN, token=get_csrf(client),
                data=body, content_type=content_type).status_code == status


def test_at_rest_keys_are_separate_and_material_is_not_plaintext(app):
    db = connect(app.config["DATABASE"])
    try:
        row = db.execute("SELECT * FROM users WHERE id=?", (app.config["IDS"]["buyer"],)).fetchone()
        other = db.execute("SELECT password_hash FROM users WHERE id=?", (app.config["IDS"]["other"],)).fetchone()
    finally:
        db.close()
    assert b"buyer@test.example" not in row["email"]
    assert b"+96170123456" not in row["phone"]
    assert len(row["email_key"]) == 64
    assert row["password_hash"].startswith("$argon2id$v=19$m=65536,t=3,p=1$")
    assert PASSWORD not in row["password_hash"] and row["password_hash"] != other["password_hash"]

