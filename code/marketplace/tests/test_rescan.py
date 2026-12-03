from market.db import connect
from market.http import Problem
from market.rescan import Rescanner
from conftest import http, sign_in
from test_catalog import create


def prepare(app):
    seller = app.test_client()
    token = sign_in(seller, "seller")
    product = create(seller, token)
    http(seller, "POST", f"/api/v1/seller/products/{product}/publish", {}, token)
    db = connect(app.config["DATABASE"])
    db.execute("INSERT INTO product_photos VALUES (?,?)", (product, b"old raster"))
    return product, db


def test_stored_malware_is_withdrawn_and_listing_unpublished(app):
    product, db = prepare(app)
    class Scanner:
        def scan(self, raw):
            raise Problem(400, "unsafe_image", "Rejected")
    assert Rescanner(app, Scanner()).once() == (1, 1)
    assert db.execute("SELECT status FROM products WHERE id=?", (product,)).fetchone()[0] == "Draft"
    assert db.execute("SELECT count(*) FROM product_photos").fetchone()[0] == 0
    db.close()


def test_scan_outage_preserves_data_and_replacement_race_preserves_new_photo(app):
    import pytest
    product, db = prepare(app)
    class Unavailable:
        def scan(self, raw):
            raise Problem(503, "scanner_unavailable", "Unavailable")
    with pytest.raises(Problem):
        Rescanner(app, Unavailable()).once()
    assert bytes(db.execute("SELECT data FROM product_photos").fetchone()[0]) == b"old raster"
    class Replaced:
        def scan(self, raw):
            db.execute("UPDATE product_photos SET data=? WHERE product_id=?", (b"new raster", product))
            raise Problem(400, "unsafe_image", "Old photo rejected")
    assert Rescanner(app, Replaced()).once() == (1, 0)
    assert bytes(db.execute("SELECT data FROM product_photos").fetchone()[0]) == b"new raster"
    assert db.execute("SELECT status FROM products WHERE id=?", (product,)).fetchone()[0] == "Published"
    db.close()
