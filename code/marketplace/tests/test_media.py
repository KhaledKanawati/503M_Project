from unittest.mock import patch

from conftest import BASE, http, sign_in
from market.db import connect
from market.media import photo_url
from test_catalog import create
from flask import g


def test_media_rejects_signature_encoding_aliases_and_changed_signature(app):
    import base64
    app.config["MEDIA_ORIGIN"] = "https://localhost:8444"
    seller = app.test_client()
    csrf = sign_in(seller, "seller")
    product = create(seller, csrf)
    db = connect(app.config["DATABASE"])
    try:
        db.execute("INSERT INTO product_photos VALUES (?,?)", (product, b"raster"))
        url = http(seller, "GET", "/api/v1/seller/products/" + product).json["photo_url"]
        path = url.split(":8444", 1)[1]
        prefix, signature = path.rsplit(".", 1)
        guest = app.test_client()
        assert http(guest, "GET", path).status_code == 200
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        # SHA-256 leaves two unused base64 bits: three aliases decode identically.
        last = alphabet.index(signature[-1])
        decoded = base64.urlsafe_b64decode(signature + "=")
        for offset in (1, 2, 3):
            alias = signature[:-1] + alphabet[last + offset]
            assert base64.urlsafe_b64decode(alias + "=") == decoded
            assert http(guest, "GET", prefix + "." + alias).status_code == 404
        assert http(guest, "GET", path + "=").status_code == 404
        changed = ("A" if signature[0] != "A" else "B") + signature[1:]
        assert http(guest, "GET", prefix + "." + changed).status_code == 404
        assert http(guest, "GET", path).status_code == 200
    finally:
        db.close()


def test_signed_media_expiry_publication_owner_and_session_binding(app):
    app.config["MEDIA_ORIGIN"] = "https://localhost:8444"
    seller = app.test_client()
    token = sign_in(seller, "seller")
    product = create(seller, token)
    db = connect(app.config["DATABASE"])
    db.execute("INSERT INTO product_photos VALUES (?,?)", (product, b"raster"))
    private = http(seller, "GET", "/api/v1/seller/products/" + product).json["photo_url"]
    path = private.split(":8444", 1)[1]
    guest = app.test_client()
    assert http(guest, "GET", path).status_code == 200
    with patch("itsdangerous.timed.TimestampSigner.get_timestamp", return_value=1):
        old = http(seller, "GET", "/api/v1/seller/products/" + product).json["photo_url"]
    assert http(guest, "GET", old.split(":8444", 1)[1]).status_code == 404
    with app.test_request_context(base_url=BASE):
        public = photo_url(product)
    assert http(guest, "GET", public.split(":8444", 1)[1]).status_code == 404
    assert http(seller, "POST", "/api/v1/seller/products/" + product + "/publish", {}, token).status_code == 200
    assert http(guest, "GET", public.split(":8444", 1)[1]).status_code == 200
    http(seller, "POST", "/api/v1/auth/logout", {}, token)
    assert http(guest, "GET", path).status_code == 404
    db.execute("UPDATE users SET suspended=1 WHERE id=?", (app.config["IDS"]["seller"],))
    assert http(guest, "GET", public.split(":8444", 1)[1]).status_code == 404
    db.close()
