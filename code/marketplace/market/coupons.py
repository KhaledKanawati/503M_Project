from datetime import date, datetime, timezone
import re
import sqlite3

from flask import Blueprint, g

from .db import get_db
from .http import Problem, audit_on_commit, cents, integer, invalid, page, paginated, payload, query_fields
from .policy import guard

bp = Blueprint("finance", __name__, url_prefix="/api/v1/finance")
COUPON_CODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{2,31}")
MAX_FIXED_DISCOUNT = 100_000_000


def normalize_code(value):
    if type(value) is not str or not COUPON_CODE.fullmatch(value):
        invalid("Invalid coupon code.")
    return value.upper()


def date_value(value):
    if type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    invalid("Use a valid UTC date in YYYY-MM-DD format.")


def discount_for(code, buyer_id, subtotal):
    if code is None:
        return 0
    db = get_db()
    today = datetime.now(timezone.utc).date().isoformat()
    # Enforce the active date range, total usage cap and one use per buyer.
    coupon = db.execute(
        "SELECT kind,value FROM coupons WHERE code=? AND starts<=? AND ends>=? AND used<max_uses "
        "AND NOT EXISTS(SELECT 1 FROM coupon_redemptions WHERE code=? AND buyer_id=?)",
        (code, today, today, code, buyer_id),
    ).fetchone()
    if coupon is None:
        raise Problem(409, "coupon_unavailable", "This coupon is unavailable for this order.")
    if coupon["kind"] == "fixed":
        # A fixed discount can reduce the total to zero but cannot make it negative.
        return min(subtotal, coupon["value"])
    # Percent is stored in basis points. For nonnegative values, adding half the divisor rounds half up.
    return min(subtotal, (subtotal * coupon["value"] + 5000) // 10000)


@bp.post("/coupons")
@guard("create_coupon", write=True)
def create_coupon():
    body = payload(("code", "kind", "value", "starts", "ends", "max_uses"))
    code = normalize_code(body["code"])
    kind = body["kind"]
    if kind not in ("fixed", "percentage"):
        invalid("Invalid coupon type.")
    value = cents(body["value"], MAX_FIXED_DISCOUNT if kind == "fixed" else 10000, "coupon value")
    start, end = date_value(body["starts"]), date_value(body["ends"])
    if start > end:
        invalid("The end date must be on or after the start date.")
    maximum = integer(body["max_uses"], 1, 1_000_000, "maximum uses")
    try:
        get_db().execute("INSERT INTO coupons(code,kind,value,starts,ends,max_uses) VALUES (?,?,?,?,?,?)",
                         (code, kind, value, start.isoformat(), end.isoformat(), maximum))
    except sqlite3.IntegrityError:
        if get_db().execute("SELECT 1 FROM coupons WHERE code=?", (code,)).fetchone() is None:
            raise
        raise Problem(409, "coupon_exists", "That coupon code already exists.") from None
    audit_on_commit("coupon_created", actor=g.user["id"], kind=kind, max_uses=maximum)
    return {"code": code, "kind": kind, "value": f"{value // 100}.{value % 100:02d}",
            "starts": start.isoformat(), "ends": end.isoformat(), "max_uses": maximum}, 201


@bp.get("/payments")
@guard("payments")
def list_payments():
    query_fields("page")
    index = page()
    # Show Finance the payment details it needs without exposing buyer contact data.
    rows = get_db().execute("SELECT order_id,charge_id,amount_cents,currency,decision,created_at FROM payments "
                            "ORDER BY created_at DESC,order_id LIMIT 26 OFFSET ?", ((index - 1) * 25,)).fetchall()
    return paginated(rows, index)

