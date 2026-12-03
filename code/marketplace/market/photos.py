from flask import Blueprint, Response, current_app, g, redirect, request

from .catalog import product_record
from .db import get_db
from .http import Problem, audit_on_commit, identifier, payload, rate_limits
from .policy import guard
from .media import photo_url

bp = Blueprint("photos", __name__, url_prefix="/api/v1")


def image_limit():
    return rate_limits([("photo_user", g.user["id"], 20, 300)])


@bp.put("/seller/products/<product_id>/photo")
@guard("edit_product", product_record, write=True, rate=image_limit)
def upload_photo(product_id):
    # Session ownership and CSRF are checked before decoding untrusted bytes.
    data = current_app.config["PHOTO_PROCESSOR"](request.get_data(), request.mimetype)
    used = get_db().execute("SELECT COALESCE(SUM(length(ph.data)),0) FROM product_photos ph "
                            "JOIN products p ON p.id=ph.product_id WHERE p.seller_id=? AND p.id!=?",
                            (g.user["id"], product_id)).fetchone()[0]
    if used + len(data) > 20 * 1024 * 1024:
        raise Problem(413, "photo_quota", "Your store photo allowance is 20 MiB. Remove a photo first.")
    get_db().execute("INSERT INTO product_photos(product_id,data) VALUES (?,?) "
                     "ON CONFLICT(product_id) DO UPDATE SET data=excluded.data", (product_id, data))
    audit_on_commit("product_photo", action="replace", product_id=product_id)
    return {"photo_url": photo_url(product_id, private=True)}


@bp.delete("/seller/products/<product_id>/photo")
@guard("edit_product", product_record, write=True)
def remove_photo(product_id):
    payload(())
    get_db().execute("DELETE FROM product_photos WHERE product_id=?", (product_id,))
    audit_on_commit("product_photo", action="remove", product_id=product_id)
    return "", 204


@bp.get("/products/<product_id>/photo")
@guard("browse")
def public_photo(product_id):
    # Hide draft photos and photos belonging to suspended sellers.
    row = get_db().execute("SELECT ph.data FROM product_photos ph JOIN products p ON p.id=ph.product_id "
                           "JOIN users u ON u.id=p.seller_id WHERE p.id=? AND p.status='Published' "
                           "AND u.suspended=0", (identifier(product_id),)).fetchone()
    if row is None:
        raise Problem(404, "not_found", "Resource not found.")
    if current_app.config.get("MEDIA_ORIGIN"):
        return redirect(photo_url(product_id), code=302)
    return Response(bytes(row["data"]), mimetype="image/jpeg",
                    headers={"Content-Disposition": 'inline; filename="product.jpg"'})


@bp.get("/seller/products/<product_id>/photo")
@guard("read_product", product_record)
def seller_photo(product_id):
    row = get_db().execute("SELECT data FROM product_photos WHERE product_id=?", (product_id,)).fetchone()
    if row is None:
        raise Problem(404, "not_found", "Resource not found.")
    if current_app.config.get("MEDIA_ORIGIN"):
        return redirect(photo_url(product_id, private=True), code=302)
    return Response(bytes(row["data"]), mimetype="image/jpeg")
