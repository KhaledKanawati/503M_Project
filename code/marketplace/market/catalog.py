import uuid

from flask import Blueprint, current_app, g, request

from .db import get_db
from .http import Problem, audit_on_commit, cents, identifier, integer, invalid, page, paginated, payload, query_fields, rate_limits, text
from .policy import guard
from .media import photo_url

bp = Blueprint("catalog", __name__, url_prefix="/api/v1")
PRICE_MAX = 10_000_000
STOCK_MAX = 1_000_000
# Public reads share one filter for published listings from active sellers.
PUBLIC_COLUMNS = """SELECT p.id,p.name,p.description,p.price_cents,p.stock,u.store_name,
                    CASE WHEN EXISTS(SELECT 1 FROM product_photos ph WHERE ph.product_id=p.id)
                    THEN '/api/v1/products/' || p.id || '/photo' END AS photo_url
                    FROM products p JOIN users u ON p.seller_id=u.id
                    WHERE p.status='Published' AND u.suspended=0"""


def public_rows(tail, parameters, *, single=False):
    dsn = current_app.config.get("CATALOG_DATABASE")
    if dsn:
        from .db import connect
        db = connect(dsn)
        try:
            cursor = db.execute("SELECT p.* FROM catalog_public p WHERE 1=1 " + tail.replace("u.store_name", "p.store_name"), parameters)
            return cursor.fetchone() if single else cursor.fetchall()
        finally:
            db.close()
    cursor = get_db().execute(PUBLIC_COLUMNS + tail, parameters)
    return cursor.fetchone() if single else cursor.fetchall()


def product_dict(row):
    result = {k: row[k] for k in ("id", "name", "description", "price_cents", "stock", "status")}
    photo = get_db().execute("SELECT 1 FROM product_photos WHERE product_id=?", (row["id"],)).fetchone()
    result["photo_url"] = photo_url(row["id"], private=True) if photo else None
    return result


def public_dict(row):
    result = dict(row)
    if result["photo_url"]:
        result["photo_url"] = photo_url(row["id"])
    return result


def product_record(product_id):
    return get_db().execute("SELECT * FROM products WHERE id=?", (identifier(product_id),)).fetchone()


def owned_products():
    query_fields("page")
    index = page()
    # Scope the list to the seller in the authenticated session.
    return get_db().execute("SELECT * FROM products WHERE seller_id=? ORDER BY id LIMIT 26 OFFSET ?",
                            (g.user["id"], (index - 1) * 25)).fetchall()


def owned_product_defaults():
    return {"seller_id": g.user["id"]}


def escape_like(value):
    # Treat search wildcards supplied by the user as literal characters.
    return value.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def catalog_limit():
    # Count public read attempts before query validation, using the trusted peer address.
    from .accounts import ip
    return rate_limits([("catalog_ip", ip(), 180, 60)])


@bp.get("/products")
@guard("browse", rate=catalog_limit)
def catalog():
    query_fields("q", "page", "sort", "stock", "store")
    index = page()
    term = text(request.args.get("q", ""), 0, 120, "search term")
    pattern = "%" + escape_like(term) + "%"
    sorts = {"default": "p.id", "price_asc": "p.price_cents,p.id",
             "price_desc": "p.price_cents DESC,p.id", "name": "p.name COLLATE NOCASE,p.id"}
    sort = request.args.get("sort", "default")
    stock = request.args.get("stock", "all")
    store = text(request.args.get("store", ""), 0, 80, "store")
    if sort not in sorts or stock not in {"all", "available"}:
        invalid("Invalid catalog filter.")
    # Bind the search text as a parameter to prevent SQL injection.
    rows = public_rows(
        " AND (p.name LIKE ? ESCAPE '!' OR p.description LIKE ? ESCAPE '!') "
        "AND (?='all' OR p.stock>0) AND (?='' OR u.store_name=?) "
        "ORDER BY " + sorts[sort] + " LIMIT 26 OFFSET ?",
        (pattern, pattern, stock, store, store, (index - 1) * 25)
    )
    return paginated(rows, index, public_dict)


@bp.get("/products/<product_id>")
@guard("browse", rate=catalog_limit)
def public_product(product_id):
    row = public_rows(" AND p.id=?", (identifier(product_id),), single=True)
    if row is None:
        raise Problem(404, "not_found", "Resource not found.")
    return public_dict(row)


@bp.get("/seller/products")
@guard("seller_products", owned_products, collection=True)
def seller_products():
    return paginated(g.resource, page(), product_dict)


@bp.get("/seller/products/<product_id>")
@guard("read_product", product_record)
def seller_product(product_id):
    return product_dict(g.resource)


def product_fields(body, defaults=None):
    validators = {
        "name": ("name", lambda x: text(x, 2, 100, "name")),
        "description": ("description", lambda x: text(x, 1, 1200, "description")),
        "price": ("price_cents", lambda x: cents(x, PRICE_MAX, "price")),
        "stock": ("stock", lambda x: integer(x, 0, STOCK_MAX, "stock")),
    }
    return tuple(validate(body[key]) if key in body else defaults[column]
                 for key, (column, validate) in validators.items())


@bp.post("/seller/products")
@guard("create_product", owned_product_defaults, write=True)
def create_product():
    body = payload(("name", "description", "price", "stock"))
    product_id = uuid.uuid4().hex
    # Set the owner from the session and let the database start the product as a draft.
    get_db().execute("INSERT INTO products(id,seller_id,name,description,price_cents,stock) "
                     "VALUES (?,?,?,?,?,?)", (product_id, g.user["id"], *product_fields(body)))
    audit_on_commit("product_change", action="create", actor=g.user["id"], product_id=product_id)
    return product_dict(product_record(product_id)), 201


@bp.patch("/seller/products/<product_id>")
@guard("edit_product", product_record, write=True)
def edit_product(product_id):
    body = payload((), ("name", "description", "price", "stock"))
    if not body:
        invalid("Supply at least one editable field.")
    get_db().execute("UPDATE products SET name=?,description=?,price_cents=?,stock=? WHERE id=?",
                     (*product_fields(body, g.resource), product_id))
    audit_on_commit("product_change", action="edit", actor=g.user["id"], product_id=product_id)
    return product_dict(product_record(product_id))


def set_publication(product_id, status):
    payload(())
    # The guarded route supplies the allowed publication state.
    if g.resource["status"] == status:
        raise Problem(409, "already_in_state", "The product already has this status.")
    get_db().execute("UPDATE products SET status=? WHERE id=?", (status, product_id))
    audit_on_commit("product_change", action="publication", actor=g.user["id"], product_id=product_id,
                    previous=g.resource["status"], current=status)
    return product_dict(product_record(product_id))


@bp.post("/seller/products/<product_id>/publish")
@guard("publish_product", product_record, write=True)
def publish_product(product_id):
    return set_publication(product_id, "Published")


@bp.post("/seller/products/<product_id>/unpublish")
@guard("unpublish_product", product_record, write=True)
def unpublish_product(product_id):
    return set_publication(product_id, "Draft")

