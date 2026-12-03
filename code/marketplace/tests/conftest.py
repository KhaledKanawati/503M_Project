import secrets
import shutil

import pytest
import pyotp

from market.accounts import insert_user
from market.app import create_app
from market.db import connect, transaction

BASE = "https://127.0.0.1:8443"
PASSWORD = "Demo passphrase 1234!"
USERS = {
    "buyer": ("buyer", None),
    "other": ("buyer", None),
    "seller": ("buyer", "verified"),
    "draft": ("buyer", "unverified"),
    "finance": ("finance", None),
    "admin": ("admin", None),
}


@pytest.fixture(scope="session")
def seeded_database(tmp_path_factory):
    path = tmp_path_factory.mktemp("market-template") / "market.db"
    keys = {"pii_key": secrets.token_bytes(32), "lookup_key": secrets.token_bytes(32)}
    app = create_app(path, **keys)
    ids = {}
    db = connect(path)
    try:
        with app.app_context(), transaction(db, write=True):
            for name, (role, state) in USERS.items():
                ids[name] = insert_user(
                    db, f"{name}@test.example", f"Test {name}", "+96170123456", PASSWORD,
                    role, state, f"{name} store" if state else None, name == "admin",
                )
    finally:
        db.close()
    return path, keys, ids


@pytest.fixture
def app(tmp_path, seeded_database):
    template, keys, ids = seeded_database
    path = tmp_path / "market.db"
    # The template is closed and checkpointed. Each test works on an independent copy.
    shutil.copyfile(template, path)
    app = create_app(path, **keys)
    app.config.update(TESTING=True, IDS=ids.copy())
    return app


def get_csrf(client):
    return client.get("/api/v1/auth/csrf", base_url=BASE).json["csrf_token"]


def http(client, method, url, json_body=None, token=None, headers=None, **kwargs):
    headers = dict(headers or {})
    if token:
        headers["X-CSRF-Token"] = token
    if json_body is not None:
        kwargs["json"] = json_body
    return client.open(url, method=method, base_url=BASE, headers=headers, **kwargs)


def sign_in(client, name, password=PASSWORD):
    response = http(client, "POST", "/api/v1/auth/login",
                    {"email": f"{name}@test.example", "password": password}, get_csrf(client))
    if response.status_code == 202 and response.json.get("mfa_required"):
        cache = client.application.config.setdefault("TEST_MFA_RECOVERY", {})
        if response.json["enrollment_required"]:
            from market.mfa import issue_ticket
            db = connect(client.application.config["DATABASE"])
            ticket = issue_ticket(db, client.application.config["IDS"][name])
            db.close()
            setup = http(client, "POST", "/api/v1/auth/mfa/enroll", {"enrollment_ticket": ticket}, response.json["csrf_token"])
            assert setup.status_code == 200, setup.json
            code = pyotp.TOTP(setup.json["enrollment_secret"]).now()
        else:
            code = cache[name].pop()
        response = http(client, "POST", "/api/v1/auth/mfa/verify", {"code": code}, response.json["csrf_token"])
        if response.json.get("recovery_codes"):
            cache[name] = response.json["recovery_codes"]
    assert response.status_code == 200, response.json
    return response.json["csrf_token"]


def configure_admin(client, csrf=None):
    csrf = csrf or sign_in(client, "admin")
    response = http(client, "POST", "/api/v1/admin/bootstrap",
                    {"current_password": PASSWORD, "new_email": "admin2@test.example",
                     "new_password": "New admin passphrase!"}, csrf)
    assert response.status_code == 200, response.json
    return response.json["csrf_token"]

