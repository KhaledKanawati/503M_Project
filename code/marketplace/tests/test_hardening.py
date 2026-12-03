from werkzeug.security import generate_password_hash

from conftest import PASSWORD, http, get_csrf
from market.crypto import password_hash, password_matches
from market.db import connect


def test_legacy_hash_is_upgraded_only_after_correct_password(app):
    db = connect(app.config["DATABASE"])
    old = generate_password_hash(PASSWORD, method="scrypt:32768:8:3")
    user_id = app.config["IDS"]["buyer"]
    db.execute("UPDATE users SET password_hash=? WHERE id=?", (old, user_id))
    client = app.test_client()
    token = get_csrf(client)
    assert http(client, "POST", "/api/v1/auth/login",
                {"email": "buyer@test.example", "password": "incorrect"}, token).status_code == 401
    assert db.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0] == old
    assert http(client, "POST", "/api/v1/auth/login",
                {"email": "buyer@test.example", "password": PASSWORD}, token).status_code == 200
    upgraded = db.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0]
    db.close()
    assert upgraded.startswith("$argon2id$") and password_matches(upgraded, PASSWORD)
    assert not password_matches(upgraded, "incorrect")
    assert not password_matches("corrupt hash", PASSWORD)


def test_argon2_preserves_unicode_and_whitespace_and_uses_unique_salts():
    phrase = "  مرحبا secure phrase  "
    first = password_hash(phrase)
    assert first != password_hash(phrase)
    assert password_matches(first, phrase)
    assert not password_matches(first, phrase.strip())
