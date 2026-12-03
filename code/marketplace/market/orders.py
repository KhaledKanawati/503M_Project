import re

from flask import Blueprint, g

from .crypto import decrypt
from .db import get_db
from .http import audit_on_commit, identifier, invalid, page, paginated, payload, query_fields
from .policy import guard

bp = Blueprint("orders", __name__, url_prefix="/api/v1")
SUMMARY = ("id", "status", "subtotal_cents", "discount_cents", "total_cents", "tracking_number", "created_at")
TRACKING = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{2,63}")


def summary(row):
    result = {key: row[key] for key in SUMMARY}
    # Show what was bought and from which store so order cards can be told apart.
    first = get_db().execute(
        "SELECT i.name, (SELECT count(*) FROM order_items WHERE order_id=?) AS lines, u.store_name "
        "FROM order_items i JOIN users u ON u.id=? WHERE i.order_id=? ORDER BY i.name LIMIT 1",
        (row["id"], row["seller_id"], row["id"])).fetchone()
    result["item_summary"] = (first["name"] + (f" + {first['lines'] - 1} more" if first["lines"] > 1 else "")
                              if first else None)
    result["store_name"] = first["store_name"] if first else None
    return result


def order_record(order_id):
    return get_db().execute("SELECT * FROM orders WHERE id=?", (identifier(order_id),)).fetchone()


def order_detail(row, *, seller=False):
    result = summary(row)
    # Hide coupon codes and failed-order shipping addresses from sellers.
    result["coupon_code"] = row["coupon_code"] if not seller else None
    result["shipping_address"] = (
        decrypt(row["shipping_address"], row["id"], "shipping_address")
        if not seller or row["status"] != "Failed" else None
    )
    result["items"] = [dict(item) for item in get_db().execute(
        "SELECT product_id,name,quantity,unit_price_cents FROM order_items WHERE order_id=? ORDER BY product_id",
        (row["id"],),
    )]
    return result


def scoped_orders(scope):
    query_fields("page")
    # Pick a fixed query and use the authenticated ID to scope the results.
    sql = {
        "buyer": "SELECT * FROM orders WHERE buyer_id=? ORDER BY created_at DESC,id LIMIT 26 OFFSET ?",
        "seller": "SELECT * FROM orders WHERE seller_id=? ORDER BY created_at DESC,id LIMIT 26 OFFSET ?",
    }[scope]
    return get_db().execute(sql, (g.user["id"], (page() - 1) * 25)).fetchall()


@bp.get("/orders")
@guard("buyer_orders", lambda: scoped_orders("buyer"), collection=True)
def buyer_orders():
    return paginated(g.resource, page(), summary)


@bp.get("/orders/<order_id>")
@guard("buyer_order", order_record)
def buyer_order(order_id):
    return order_detail(g.resource)


@bp.get("/seller/orders")
@guard("seller_orders", lambda: scoped_orders("seller"), collection=True)
def seller_orders():
    return paginated(g.resource, page(), summary)


@bp.get("/seller/orders/<order_id>")
@guard("seller_order", order_record)
def seller_order(order_id):
    return order_detail(g.resource, seller=True)


@bp.post("/seller/orders/<order_id>/ship")
@guard("ship", order_record, write=True)
def ship(order_id):
    # The owner and current order state have already been checked in this transaction.
    data = payload(("tracking_number",))
    tracking = data["tracking_number"]
    if type(tracking) is not str or not TRACKING.fullmatch(tracking):
        invalid("Enter a tracking number of 3 to 64 letters, digits or hyphens.")
    get_db().execute("UPDATE orders SET status='Shipped',tracking_number=? WHERE id=?",
                     (tracking, order_id))
    audit_on_commit("order_state", order_id=order_id, actor=g.user["id"], previous="Paid", current="Shipped")
    return order_detail(order_record(order_id), seller=True)


@bp.post("/orders/<order_id>/deliver")
@guard("deliver", order_record, write=True)
def deliver(order_id):
    payload(())
    get_db().execute("UPDATE orders SET status='Delivered' WHERE id=?", (order_id,))
    audit_on_commit("order_state", order_id=order_id, actor=g.user["id"], previous="Shipped", current="Delivered")
    return order_detail(order_record(order_id))

