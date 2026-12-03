"""Cookie-free media URLs. Private previews expire and remain tied to a live owner session."""
import base64
import hashlib
import hmac

from flask import Blueprint, Response, current_app, g
from itsdangerous import BadData, URLSafeTimedSerializer

from .db import get_db
from .http import Problem, identifier
from .policy import guard

bp = Blueprint("media", __name__)


def signer():
    return URLSafeTimedSerializer(current_app.config["MEDIA_KEY"], salt="market.photo.v1",
                                  signer_kwargs={"digest_method": hashlib.sha256})


def photo_url(product_id, private=False):
    origin = current_app.config.get("MEDIA_ORIGIN")
    if not origin:
        return f'/api/v1/{"seller/" if private else ""}products/{product_id}/photo'
    data = {"product": product_id, "session": g.session["token_hash"] if private else None}
    return origin + "/media/" + signer().dumps(data)


@bp.get("/media/<token>")
@guard("browse")
def image(token):
    import time
    try:
        # Reject alternate base64 spellings of the same signature bytes.
        _, encoded_signature = token.rsplit(".", 1)
        signature = base64.b64decode(encoded_signature + "=", altchars=b"-_", validate=True)
        canonical = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
        if len(signature) != 32 or not hmac.compare_digest(canonical, encoded_signature):
            raise ValueError("noncanonical media signature")
        data = signer().loads(token, max_age=60)
        product_id = identifier(data["product"])
        row = get_db().execute("SELECT ph.data,p.seller_id,p.status,u.suspended FROM product_photos ph "
                               "JOIN products p ON p.id=ph.product_id JOIN users u ON u.id=p.seller_id "
                               "WHERE p.id=?", (product_id,)).fetchone()
        valid = row is not None and not row["suspended"]
        if data["session"] is None:
            valid = valid and row["status"] == "Published"
        else:
            session = get_db().execute("SELECT user_id FROM sessions WHERE token_hash=? AND expires>?",
                                       (data["session"], int(time.time()))).fetchone()
            valid = valid and session is not None and session["user_id"] == row["seller_id"]
        if not valid:
            raise ValueError("media unavailable")
    except (BadData, KeyError, ValueError, TypeError):
        raise Problem(404, "not_found", "Resource not found.") from None
    response = Response(bytes(row["data"]), mimetype="image/jpeg")
    response.headers["Content-Disposition"] = 'inline; filename="product.jpg"'
    return response
