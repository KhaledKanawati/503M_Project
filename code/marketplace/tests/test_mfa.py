import time

import pyotp
import pytest

from conftest import PASSWORD, get_csrf, http
from market.db import connect


def challenge(client, name="finance"):
    reply = http(client, "POST", "/api/v1/auth/login",
                 {"email": name + "@test.example", "password": PASSWORD}, get_csrf(client))
    assert reply.status_code == 202
    data = reply.json
    if data["enrollment_required"]:
        from market.mfa import issue_ticket
        db = connect(client.application.config["DATABASE"])
        ticket = issue_ticket(db, client.application.config["IDS"][name])
        db.close()
        enrolled = http(client, "POST", "/api/v1/auth/mfa/enroll", {"enrollment_ticket": ticket}, data["csrf_token"])
        assert enrolled.status_code == 200
        data.update(enrolled.json)
    return data


def verify(client, data, code):
    return http(client, "POST", "/api/v1/auth/mfa/verify", {"code": code}, data["csrf_token"])


@pytest.mark.parametrize("role,path", [("finance", "/finance/payments"), ("admin", "/admin/accounts")])
def test_password_only_never_grants_staff_access(app, role, path):
    client = app.test_client()
    data = challenge(client, role)
    assert http(client, "GET", "/api/v1" + path).status_code == 401
    assert http(client, "GET", "/api/v1/auth/me").status_code == 401
    code = pyotp.TOTP(data["enrollment_secret"]).now()
    assert http(client, "POST", "/api/v1/auth/mfa/verify", {"code": code}, "x" * 43).status_code == 403
    accepted = verify(client, data, code)
    assert accepted.status_code == 200 and len(accepted.json["recovery_codes"]) == 10
    assert http(client, "GET", "/api/v1/auth/me").json["roles"] == [role]
    assert accepted.json["csrf_token"] != data["csrf_token"]
    db = connect(app.config["DATABASE"])
    row = db.execute("SELECT secret FROM mfa_credentials WHERE user_id=?", (app.config["IDS"][role],)).fetchone()
    assert data["enrollment_secret"].encode() not in bytes(row["secret"])
    assert db.execute("SELECT count(*) FROM mfa_pending").fetchone()[0] == 0
    db.close()


def test_replayed_totp_and_recovery_codes_are_rejected(app):
    client = app.test_client()
    data = challenge(client)
    code = pyotp.TOTP(data["enrollment_secret"]).now()
    response = verify(client, data, code)
    recovery = response.json["recovery_codes"][0]
    data = challenge(client)
    assert "enrollment_secret" not in data
    assert verify(client, data, code).status_code == 401
    assert verify(client, data, recovery).status_code == 200
    data = challenge(client)
    assert verify(client, data, recovery).status_code == 401
    assert http(client, "GET", "/api/v1/finance/payments").status_code == 401


def test_expiry_suspension_and_wrong_cookie_fail_closed(app):
    client, other = app.test_client(), app.test_client()
    data = challenge(client)
    code = pyotp.TOTP(data["enrollment_secret"]).now()
    assert verify(other, {"csrf_token": get_csrf(other)}, code).status_code == 401
    db = connect(app.config["DATABASE"])
    db.execute("UPDATE mfa_pending SET expires=?", (int(time.time()) - 1,))
    assert verify(client, data, code).status_code == 401
    data = challenge(client)
    db.execute("UPDATE users SET suspended=1 WHERE id=?", (app.config["IDS"]["finance"],))
    assert verify(client, data, pyotp.TOTP(data["enrollment_secret"]).now()).status_code == 401
    db.close()


def test_five_bad_codes_exhaust_password_challenge(app):
    client = app.test_client()
    data = challenge(client)
    totp = pyotp.TOTP(data["enrollment_secret"])
    wrong = next(f"{n:06d}" for n in range(10) if all(
        f"{n:06d}" != totp.at(time.time() + s) for s in (-30, 0, 30)))
    for _ in range(5):
        assert verify(client, data, wrong).status_code == 401
    assert verify(client, data, totp.now()).json["error"] == "mfa_expired"


def test_known_password_cannot_enroll_without_private_operator_ticket(app):
    client = app.test_client()
    reply = http(client, "POST", "/api/v1/auth/login", {"email": "finance@test.example", "password": PASSWORD}, get_csrf(client))
    assert reply.status_code == 202 and "enrollment_secret" not in reply.json
    assert verify(client, reply.json, "123456").json["error"] == "enrollment_required"
    assert http(client, "POST", "/api/v1/auth/mfa/enroll", {"enrollment_ticket": "x" * 43}, reply.json["csrf_token"]).status_code == 401
    from market.mfa import issue_ticket
    db = connect(app.config["DATABASE"])
    ticket = issue_ticket(db, app.config["IDS"]["finance"])
    db.close()
    assert http(client, "POST", "/api/v1/auth/mfa/enroll", {"enrollment_ticket": ticket}, "x" * 43).status_code == 403
    setup = http(client, "POST", "/api/v1/auth/mfa/enroll", {"enrollment_ticket": ticket}, reply.json["csrf_token"])
    assert setup.status_code == 200 and len(setup.json["enrollment_secret"]) == 32
    assert http(client, "POST", "/api/v1/auth/mfa/enroll", {"enrollment_ticket": ticket}, reply.json["csrf_token"]).status_code == 401
    assert verify(client, reply.json, pyotp.TOTP(setup.json["enrollment_secret"]).now()).status_code == 200


def test_legacy_password_only_staff_session_is_rejected(app):
    from market.accounts import COOKIE
    from market.crypto import digest
    import secrets
    client = app.test_client()
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    db = connect(app.config["DATABASE"])
    db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (digest(token), app.config["IDS"]["finance"], csrf, int(time.time()) + 3600))
    client.set_cookie(COOKIE, token)
    assert http(client, "GET", "/api/v1/finance/payments").status_code == 401
    db.close()
