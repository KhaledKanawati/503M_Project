from datetime import datetime, timezone
import hmac
import re
import uuid

from flask import Blueprint, current_app, g

from .accounts import ip
from .catalog import STOCK_MAX
from .coupons import discount_for, normalize_code
from .crypto import digest, encrypt
from .db import get_db
from .http import (Problem, audit, audit_on_commit, fields, identifier, integer, invalid, payload,
                   rate_limits, text)
from .orders import order_detail, order_record
from .payment import CARDS, CURRENCY, MAX_AMOUNT, PaymentError, wire_json
from .policy import guard

bp = Blueprint("checkout", __name__, url_prefix="/api/v1")
IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9_-]{16,128}")


def limits(name, account, per_ip):
    if g.user is None:
        return None
    # Throttle coupon and checkout abuse by both account and connection address.
    return rate_limits([(name + "_account", g.user["id"], account, 60), (name + "_ip", ip(), per_ip, 60)])


def cart_context(for_checkout=False):
    # Accept purchase inputs only. The server owns prices, discounts and approvals.
    required = ("items", "shipping_address", "card_label", "idempotency_key") if for_checkout else ("items",)
    body = payload(required, ("coupon_code",))
    items = body["items"]
    if type(items) is not list or not 1 <= len(items) <= 20:
        invalid("Select between 1 and 20 distinct products.")
    quantities = {}
    for line in items:
        fields(line, ("product_id", "quantity"))
        product_id = identifier(line["product_id"])
        if product_id in quantities:
            invalid("Select each product once.")
        quantities[product_id] = integer(line["quantity"], 1, STOCK_MAX, "quantity")
    g.quantities = quantities
    g.coupon_code = normalize_code(body["coupon_code"]) if "coupon_code" in body else None
    g.prior = None
    db = get_db()
    if for_checkout:
        g.shipping_address = text(body["shipping_address"], 5, 300, "shipping address")
        g.card_label = body["card_label"]
        if type(g.card_label) is not str or g.card_label not in CARDS:
            invalid("Choose a supported test card label.")
        g.idempotency_key = body["idempotency_key"]
        if type(g.idempotency_key) is not str or not IDEMPOTENCY_KEY.fullmatch(g.idempotency_key):
            invalid("Invalid idempotency key.")
        # Bind a buyer's retry key to the original checkout inputs.
        fingerprint_input = {"items": quantities, "coupon_code": g.coupon_code,
                             "shipping_address": g.shipping_address, "card_label": g.card_label}
        g.fingerprint = hmac.new(current_app.config["LOOKUP_KEY"],
                                 b"checkout-v1\x00" + wire_json(fingerprint_input), "sha256").hexdigest()
        prior = db.execute("SELECT * FROM orders WHERE buyer_id=? AND idem_key=?",
                           (g.user["id"], g.idempotency_key)).fetchone()
        if prior is not None:
            if not hmac.compare_digest(prior["fingerprint"], g.fingerprint):
                raise Problem(409, "idempotency_conflict", "That key was used for a different checkout.")
            g.prior = prior
            return [prior]

    # Load trusted product IDs, sellers and prices from the published catalog.
    products = []
    for product_id in quantities:
        product = db.execute(
            "SELECT p.id,p.seller_id,p.name,p.stock,p.price_cents FROM products p JOIN users u "
            "ON p.seller_id=u.id WHERE p.id=? AND p.status='Published' AND u.suspended=0", (product_id,)
        ).fetchone()
        if product is None:
            raise Problem(404, "not_found", "A product is unavailable.")
        products.append(product)
    return products


def totals():
    products = g.resource
    seller_id = products[0]["seller_id"]
    if any(product["seller_id"] != seller_id for product in products):
        invalid("All products in one order must be from one seller.")
    # Recalculate from current stock and stored prices, even after a quote.
    subtotal = 0
    for product in products:
        quantity = g.quantities[product["id"]]
        if quantity > product["stock"]:
            raise Problem(409, "insufficient_stock", "The requested quantity is unavailable.")
        subtotal += product["price_cents"] * quantity
    if not 1 <= subtotal <= MAX_AMOUNT:
        invalid("This order exceeds the permitted amount.")
    discount = discount_for(g.coupon_code, g.user["id"], subtotal)
    return {"subtotal_cents": subtotal, "discount_cents": discount,
            "total_cents": subtotal - discount, "currency": CURRENCY}


@bp.post("/checkout/quote")
@guard("quote", cart_context, rate=lambda: limits("quote", 12, 60))
def quote():
    return totals()


def charge(total):
    db = get_db()
    # Scope the gateway idempotency key to this buyer and checkout.
    key = digest(f"marketplace-v1:{g.user['id']}:{g.idempotency_key}")
    request_data = {"amount_cents": total, "currency": CURRENCY, "card_label": g.card_label,
                    "idempotency_key": key, "checkout_digest": g.fingerprint}
    try:
        response = current_app.config["PAYMENT_CLIENT"].charge(request_data)
        # A verified gateway charge still cannot be attached to two orders.
        if db.execute("SELECT 1 FROM payments WHERE charge_id=?", (response["charge_id"],)).fetchone():
            raise PaymentError("Duplicate charge ID")
    except PaymentError:
        audit("payment_rejected", subject=g.user["id"], outcome="deny", reason="gateway_unverified")
        raise Problem(502, "payment_unverified", "The gateway response could not be verified.") from None
    return response


def record_stock_and_coupon(db, order_id):
    # Apply each decrement only while stock and coupon capacity still allow it.
    for product in g.resource:
        quantity = g.quantities[product["id"]]
        update = db.execute("UPDATE products SET stock=stock-? WHERE id=? AND stock>=?",
                            (quantity, product["id"], quantity))
        if update.rowcount != 1:
            raise Problem(409, "insufficient_stock", "The requested quantity is unavailable.")
    if g.coupon_code is not None:
        update = db.execute("UPDATE coupons SET used=used+1 WHERE code=? AND used<max_uses", (g.coupon_code,))
        if update.rowcount != 1:
            raise Problem(409, "coupon_unavailable", "This coupon is unavailable for this order.")
        db.execute("INSERT INTO coupon_redemptions(code,buyer_id,order_id) VALUES (?,?,?)",
                   (g.coupon_code, g.user["id"], order_id))
        # Correlate committed redemption without placing the campaign code in logs.
        audit_on_commit("coupon_redemption", subject=g.user["id"], order_id=order_id)


@bp.post("/checkout")
@guard("checkout", lambda: cart_context(True), write=True, rate=lambda: limits("checkout", 8, 35))
def checkout():
    if g.prior is not None:
        audit("checkout_replay", subject=g.user["id"], order_id=g.prior["id"])
        return order_detail(g.prior), 200
    # The guard holds BEGIN IMMEDIATE across validation, payment and commit. All marketplace
    # writers serialize, so no other checkout can claim the same last item or coupon use.
    amounts = totals()
    response = charge(amounts["total_cents"])
    status = "Paid" if response["decision"] == "Approved" else "Failed"
    db = get_db()
    order_id = uuid.uuid4().hex
    now = datetime.now(timezone.utc).isoformat()
    db.execute("INSERT INTO orders(id,buyer_id,seller_id,idem_key,fingerprint,status,shipping_address,coupon_code,"
               "subtotal_cents,discount_cents,total_cents,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
               (order_id, g.user["id"], g.resource[0]["seller_id"], g.idempotency_key, g.fingerprint, status,
                encrypt(g.shipping_address, order_id, "shipping_address"), g.coupon_code, amounts["subtotal_cents"],
                amounts["discount_cents"], amounts["total_cents"], now))
    db.executemany("INSERT INTO order_items(order_id,product_id,name,quantity,unit_price_cents) VALUES (?,?,?,?,?)",
                   [(order_id, p["id"], p["name"], g.quantities[p["id"]], p["price_cents"]) for p in g.resource])
    db.execute("INSERT INTO payments(order_id,charge_id,amount_cents,currency,decision,created_at) VALUES (?,?,?,?,?,?)",
               (order_id, response["charge_id"], response["amount_cents"], response["currency"],
                response["decision"], now))
    if status == "Paid":
        # Declined payments leave stock and coupon usage unchanged.
        record_stock_and_coupon(db, order_id)
    audit_on_commit("payment", order_id=order_id, charge_id=response["charge_id"], decision=response["decision"],
                    amount_cents=response["amount_cents"], currency=CURRENCY)
    audit_on_commit("order_state", order_id=order_id, actor=g.user["id"], previous=None, current=status)
    return order_detail(order_record(order_id)), 201

