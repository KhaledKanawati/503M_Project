from io import BytesIO
import struct
import zlib

from PIL import Image, PngImagePlugin
import pytest

from conftest import http, sign_in
from test_catalog import PUBLIC, SELLER, create
from test_slide_inputs import UPLOAD_PROBES
from market.db import connect


def picture(fmt="PNG", size=(48, 32), metadata=False):
    output = BytesIO()
    info = PngImagePlugin.PngInfo()
    if metadata:
        info.add_text("Comment", "private metadata must be removed")
    Image.new("RGB", size, "green").save(output, fmt, pnginfo=info)
    return output.getvalue()


def upload(client, token, ident, data, media="image/png", **kwargs):
    return http(client, "PUT", f"{SELLER}/{ident}/photo", token=token,
                data=data, content_type=media, **kwargs)


@pytest.mark.parametrize("fmt,media", [("PNG", "image/png"), ("JPEG", "image/jpeg")])
def test_photo_rewrite_metadata_trailing_bytes_visibility_and_removal(app, fmt, media):
    seller, guest = app.test_client(), app.test_client()
    token = sign_in(seller, "seller")
    ident = create(seller, token)
    raw = picture(fmt, metadata=True) + b"TRAILING_UNTRUSTED_CONTENT"
    result = upload(seller, token, ident, raw, media,
                    headers={"Content-Disposition": 'attachment; filename="../../assets/app.js.php"'})
    assert result.status_code == 200
    assert http(guest, "GET", f"{PUBLIC}/{ident}/photo").status_code == 404
    own = http(seller, "GET", f"{SELLER}/{ident}/photo")
    assert own.status_code == 200 and own.content_type == "image/jpeg"
    assert b"TRAILING" not in own.data and b"private metadata" not in own.data
    assert Image.open(BytesIO(own.data)).getexif() == {}
    assert http(seller, "POST", f"{SELLER}/{ident}/publish", {}, token).status_code == 200
    public = http(guest, "GET", f"{PUBLIC}/{ident}/photo")
    assert public.data == own.data and public.headers["X-Content-Type-Options"] == "nosniff"
    assert http(guest, "GET", f"{PUBLIC}/{ident}").json["photo_url"] == f"{PUBLIC}/{ident}/photo"
    assert upload(seller, token, ident, picture(size=(20, 10))).status_code == 200
    assert Image.open(BytesIO(http(guest, "GET", f"{PUBLIC}/{ident}/photo").data)).size == (20, 10)
    assert http(seller, "DELETE", f"{SELLER}/{ident}/photo", {}, token).status_code == 204
    assert http(guest, "GET", f"{PUBLIC}/{ident}/photo").status_code == 404


@pytest.mark.parametrize("role,expected", [(None, 401), ("buyer", 403), ("finance", 403), ("draft", 404)])
def test_photo_upload_and_delete_enforce_role_and_ownership(app, role, expected):
    owner, attacker = app.test_client(), app.test_client()
    ident = create(owner, sign_in(owner, "seller"))
    token = sign_in(attacker, role) if role else None
    assert upload(attacker, token, ident, picture()).status_code == expected
    assert http(attacker, "DELETE", f"{SELLER}/{ident}/photo", {}, token).status_code == expected
    assert http(attacker, "GET", f"{SELLER}/{ident}/photo").status_code == expected


@pytest.mark.parametrize("raw,media,status", [
    (b'<svg onload="alert(1)"/>', "image/svg+xml", 415),
    (b'<svg onload="alert(1)"/>', "image/png", 400),
    (b"GIF89a", "image/png", 400),
    (b"%PDF-1.7", "image/jpeg", 400),
    (b"\xff\xd8\xffbad", "image/jpeg", 400),
    (b"", "image/png", 413),
    (b"x" * (5 * 1024 * 1024 + 1), "image/png", 413),
    (picture()[:40], "image/png", 400),
    (picture(), "image/jpeg", 400),
    (b'{"url":"http://169.254.169.254/"}', "application/json", 415),
], ids=["svg-type", "svg-disguised", "gif-disguised", "pdf", "corrupt-jpeg", "empty",
        "oversize", "truncated", "mime-mismatch", "remote-url"])
def test_photo_rejects_unsafe_files_and_keeps_previous_photo(app, raw, media, status):
    owner = app.test_client()
    token = sign_in(owner, "seller")
    ident = create(owner, token)
    assert upload(owner, token, ident, picture()).status_code == 200
    baseline = http(owner, "GET", f"{SELLER}/{ident}/photo").data
    assert upload(owner, token, ident, raw, media).status_code == status
    assert http(owner, "GET", f"{SELLER}/{ident}/photo").data == baseline


def test_photo_csrf_rate_limit_and_unpublish(app):
    owner, guest = app.test_client(), app.test_client()
    token = sign_in(owner, "seller")
    ident = create(owner, token)
    assert upload(owner, None, ident, picture()).status_code == 403
    assert upload(owner, token, ident, picture(), headers={"Origin": "https://evil.example"}).status_code == 403
    for _ in range(18):
        assert upload(owner, token, ident, picture()).status_code == 200
    assert upload(owner, token, ident, picture()).status_code == 429
    assert http(owner, "POST", f"{SELLER}/{ident}/publish", {}, token).status_code == 200
    assert http(guest, "GET", f"{PUBLIC}/{ident}/photo").status_code == 200
    assert http(owner, "POST", f"{SELLER}/{ident}/unpublish", {}, token).status_code == 200
    assert http(guest, "GET", f"{PUBLIC}/{ident}/photo").status_code == 404


def test_photo_decompression_bomb_and_animation_are_rejected(app):
    owner = app.test_client()
    token = sign_in(owner, "seller")
    ident = create(owner, token)
    raw = picture()
    header = struct.pack(">IIBBBBB", 6000, 6000, 8, 2, 0, 0, 0)
    bomb = raw[:8] + struct.pack(">I", 13) + b"IHDR" + header + struct.pack(">I", zlib.crc32(b"IHDR" + header)) + raw[33:]
    assert upload(owner, token, ident, bomb).status_code == 400
    output = BytesIO()
    Image.new("RGB", (5, 5), "red").save(output, "PNG", save_all=True,
        append_images=[Image.new("RGB", (5, 5), "blue")])
    assert upload(owner, token, ident, output.getvalue()).status_code == 400


def test_catalog_sort_filters_are_validated_and_bound(app):
    owner = app.test_client()
    token = sign_in(owner, "seller")
    for name, price, stock in [("Zebra", "12.00", 0), ("Alpha", "20.00", 3)]:
        ident = create(owner, token, name=name, price=price, stock=stock)
        http(owner, "POST", f"{SELLER}/{ident}/publish", {}, token)
    guest = app.test_client()
    assert http(guest, "GET", PUBLIC + "?sort=price_asc").json["items"][0]["name"] == "Zebra"
    assert http(guest, "GET", PUBLIC + "?sort=name").json["items"][0]["name"] == "Alpha"
    assert len(http(guest, "GET", PUBLIC + "?stock=available").json["items"]) == 1
    assert http(guest, "GET", PUBLIC + "?store=%27OR%201=1--").json["items"] == []
    assert http(guest, "GET", PUBLIC + "?sort=price;DROP%20TABLE%20products").status_code == 400


@pytest.mark.parametrize("name,filename,content,media", UPLOAD_PROBES, ids=[p[0] for p in UPLOAD_PROBES])
def test_slide_upload_payloads_against_real_photo_endpoint(app, name, filename, content, media):
    owner = app.test_client()
    token = sign_in(owner, "seller")
    ident = create(owner, token)
    baseline = http(owner, "GET", "/assets/app.js").data
    result = upload(owner, token, ident, content, media,
                    headers={"Content-Disposition": 'attachment; filename="' + filename + '"'})
    assert result.status_code in {200, 400, 413, 415}
    if result.status_code == 200:
        saved = http(owner, "GET", f"{SELLER}/{ident}/photo")
        image = Image.open(BytesIO(saved.data))
        assert image.format == "JPEG" and not image.getexif()
        assert saved.data != content
    assert http(owner, "GET", "/assets/app.js").data == baseline


def test_photo_quota_and_suspended_seller_visibility(app):
    owner, guest = app.test_client(), app.test_client()
    token = sign_in(owner, "seller")
    ident = create(owner, token)
    assert upload(owner, token, ident, picture()).status_code == 200
    baseline = http(owner, "GET", f"{SELLER}/{ident}/photo").data
    db = connect(app.config["DATABASE"])
    try:
        for _ in range(4):
            extra = create(owner, token)
            db.execute("INSERT INTO product_photos VALUES (?,?)", (extra, b"x" * (5 * 1024 * 1024)))
        assert upload(owner, token, ident, picture()).status_code == 413
        assert http(owner, "GET", f"{SELLER}/{ident}/photo").data == baseline
        http(owner, "POST", f"{SELLER}/{ident}/publish", {}, token)
        assert http(guest, "GET", f"{PUBLIC}/{ident}/photo").status_code == 200
        db.execute("UPDATE users SET suspended=1 WHERE id=?", (app.config["IDS"]["seller"],))
        assert http(guest, "GET", f"{PUBLIC}/{ident}/photo").status_code == 404
        assert upload(owner, token, ident, picture()).status_code == 401
    finally:
        db.close()
