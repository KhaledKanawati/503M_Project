from pathlib import Path
import secrets

from cryptography import x509
import pyotp

from conftest import get_csrf, http
from market.app import create_app
from market.crypto import password_matches
from market.db import connect
from market.gateway import create_gateway
from market.local import load_secret, prepare_hardening
from market.maintenance import rotate_service_keys, rotate_tls
from market.secret_store import lookup_keys, pii_keys, unprotect
from manage import rotate_lookup, reset_account
from seed import seed
from test_checkout import TestTransport, order_body


def application(root):
    key = load_secret(root, "gateway_hmac")
    gateway = create_gateway(root / "data" / "gateway.db", key=key)
    return create_app(root / "data" / "marketplace.db", pii_key=load_secret(root, "pii"), lookup_key=load_secret(root, "lookup"),
                      pii_keyring=pii_keys(root), lookup_keyring=lookup_keys(root), payment_client=TestTransport(gateway, key))


def login(app):
    buyer = app.test_client()
    response = http(buyer, "POST", "/api/v1/auth/login", {"email": "buyer@market.example", "password": "Basket Buyer 2026!"}, get_csrf(buyer))
    assert response.status_code == 200
    return buyer, response.json["csrf_token"]


def test_lookup_rotation_preserves_login_and_existing_checkout_retry(tmp_path):
    seed(tmp_path)
    app = application(tmp_path)
    buyer, csrf = login(app)
    product = http(buyer, "GET", "/api/v1/products").json["items"][0]["id"]
    body = order_body(product)
    order = http(buyer, "POST", "/api/v1/checkout", body, csrf)
    assert order.status_code == 201
    db = connect(app.config["DATABASE"])
    old = db.execute("SELECT email_key FROM users ORDER BY id").fetchone()[0]
    assert rotate_lookup(tmp_path) == 1
    assert db.execute("SELECT email_key FROM users ORDER BY id").fetchone()[0] != old
    assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
    db.close()
    app = application(tmp_path)
    buyer, csrf = login(app)
    retried = http(buyer, "POST", "/api/v1/checkout", body, csrf)
    assert retried.status_code == 200 and retried.json["id"] == order.json["id"]
    assert http(buyer, "POST", "/api/v1/checkout", {**body, "shipping_address": "A different valid address"}, csrf).status_code == 409
    assert rotate_lookup(tmp_path) == 2
    assert set(lookup_keys(tmp_path)) == {0, 1, 2}
    login(application(tmp_path))


def test_tls_and_hmac_rotation_change_identities_and_keep_wrapped_recovery(tmp_path):
    seed(tmp_path)
    prepare_hardening(tmp_path)
    before = {name: load_secret(tmp_path, name) for name in ("gateway_hmac", "audit_hmac", "upload_hmac")}
    old_certificate = (tmp_path / "certificates" / "marketplace.pem").read_bytes()
    assert rotate_service_keys(tmp_path) == 3
    assert all(load_secret(tmp_path, name) != value for name, value in before.items())
    assert rotate_tls(tmp_path) == 4
    assert (tmp_path / "certificates" / "marketplace.pem").read_bytes() != old_certificate
    root = x509.load_pem_x509_certificate((tmp_path / "certificates" / "marketplace.pem").read_bytes())
    leaf = x509.load_pem_x509_certificate((tmp_path / "certificates" / "marketplace-server.pem").read_bytes())
    leaf.verify_directly_issued_by(root)
    retired = [unprotect(p.read_bytes()) for p in (tmp_path / "retired-secrets").glob("*.dpapi")]
    assert old_certificate in retired and all(value in retired for value in before.values())


def test_operator_recovery_resets_password_revokes_sessions_and_requires_new_staff_mfa(tmp_path):
    seed(tmp_path)
    app = application(tmp_path)
    buyer, _ = login(app)
    assert reset_account(tmp_path, "buyer@market.example", "Restored buyer passphrase 2026!") is False
    assert http(buyer, "GET", "/api/v1/auth/me").status_code == 401
    assert reset_account(tmp_path, "finance@market.example", "Restored finance passphrase 2026!") is True
    app = application(tmp_path)
    finance = app.test_client()
    proof = http(finance, "POST", "/api/v1/auth/login", {"email": "finance@market.example", "password": "Restored finance passphrase 2026!"}, get_csrf(finance))
    assert proof.status_code == 202 and proof.json["enrollment_required"]
    assert http(finance, "GET", "/api/v1/finance/payments").status_code == 401
