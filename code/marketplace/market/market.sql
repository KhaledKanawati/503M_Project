-- Only buyer accounts can have seller attributes.
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email_key TEXT NOT NULL UNIQUE,
    email BLOB NOT NULL,
    full_name BLOB NOT NULL,
    phone BLOB NOT NULL,
    password_hash TEXT NOT NULL,
    base_role TEXT NOT NULL CHECK(base_role IN ('buyer','finance','admin')),
    seller_state TEXT CHECK(seller_state IN ('unverified','verified')),
    store_name TEXT,
    suspended INTEGER NOT NULL DEFAULT 0 CHECK(suspended IN (0,1)),
    bootstrap INTEGER NOT NULL DEFAULT 0 CHECK(bootstrap IN (0,1)),
    CHECK((seller_state IS NULL AND store_name IS NULL)
        OR (base_role='buyer' AND seller_state IS NOT NULL AND store_name IS NOT NULL)),
    CHECK(bootstrap=0 OR base_role='admin')
);
-- Keep a digest of the session token in the database.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id),
    csrf TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires);
CREATE TABLE IF NOT EXISTS mfa_credentials (
    user_id TEXT PRIMARY KEY REFERENCES users(id),
    secret BLOB NOT NULL,
    last_step INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mfa_sessions (
    session_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mfa_recovery (
    user_id TEXT NOT NULL REFERENCES users(id),
    code_hash TEXT NOT NULL,
    PRIMARY KEY(user_id, code_hash)
);
CREATE TABLE IF NOT EXISTS mfa_pending (
    session_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id),
    secret BLOB,
    expires INTEGER NOT NULL,
    attempts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mfa_enrollment_tickets (
    user_id TEXT PRIMARY KEY REFERENCES users(id),
    ticket_hash TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mfa_enrollment_grants (
    session_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limits (
    bucket TEXT PRIMARY KEY,
    hits INTEGER NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_outbox (
    id TEXT PRIMARY KEY,
    event TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_expiry ON rate_limits(expires);
CREATE TABLE IF NOT EXISTS products (
    id TEXT PRIMARY KEY,
    seller_id TEXT NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    price_cents INTEGER NOT NULL CHECK(price_cents BETWEEN 1 AND 10000000),
    stock INTEGER NOT NULL CHECK(stock BETWEEN 0 AND 1000000),
    status TEXT NOT NULL DEFAULT 'Draft' CHECK(status IN ('Draft','Published'))
);
CREATE INDEX IF NOT EXISTS products_seller ON products(seller_id,id);
CREATE INDEX IF NOT EXISTS products_catalog ON products(status,id);
-- Store one rewritten photo per listing, outside the executable static directory.
CREATE TABLE IF NOT EXISTS product_photos (
    product_id TEXT PRIMARY KEY REFERENCES products(id) ON DELETE CASCADE,
    data BLOB NOT NULL CHECK(length(data) <= 5242880)
);
CREATE TABLE IF NOT EXISTS seed_metadata (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS key_state (name TEXT PRIMARY KEY, version INTEGER NOT NULL);
INSERT INTO key_state VALUES ('lookup',0) ON CONFLICT(name) DO NOTHING;
CREATE TABLE IF NOT EXISTS coupons (
    code TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('percentage','fixed')),
    value INTEGER NOT NULL CHECK(value > 0 AND (kind != 'percentage' OR value <= 10000)),
    starts TEXT NOT NULL,
    ends TEXT NOT NULL CHECK(ends >= starts),
    max_uses INTEGER NOT NULL CHECK(max_uses > 0),
    used INTEGER NOT NULL DEFAULT 0 CHECK(used BETWEEN 0 AND max_uses)
);
-- Enforce one order per buyer and retry key, with consistent totals and tracking.
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    buyer_id TEXT NOT NULL REFERENCES users(id),
    seller_id TEXT NOT NULL REFERENCES users(id) CHECK(seller_id != buyer_id),
    idem_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('Paid','Failed','Shipped','Delivered')),
    shipping_address BLOB NOT NULL,
    coupon_code TEXT REFERENCES coupons(code),
    subtotal_cents INTEGER NOT NULL CHECK(subtotal_cents > 0),
    discount_cents INTEGER NOT NULL CHECK(discount_cents BETWEEN 0 AND subtotal_cents),
    total_cents INTEGER NOT NULL CHECK(total_cents = subtotal_cents - discount_cents),
    tracking_number TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (buyer_id, idem_key),
    CHECK((status IN ('Shipped','Delivered')) = (tracking_number IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS orders_buyer ON orders(buyer_id, id);
CREATE INDEX IF NOT EXISTS orders_seller ON orders(seller_id, id);
CREATE TABLE IF NOT EXISTS order_items (
    order_id TEXT NOT NULL REFERENCES orders(id),
    product_id TEXT NOT NULL REFERENCES products(id),
    name TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK(quantity > 0),
    unit_price_cents INTEGER NOT NULL CHECK(unit_price_cents > 0),
    PRIMARY KEY(order_id,product_id)
);
-- A buyer can redeem each coupon only once.
CREATE TABLE IF NOT EXISTS coupon_redemptions (
    code TEXT NOT NULL REFERENCES coupons(code),
    buyer_id TEXT NOT NULL REFERENCES users(id),
    order_id TEXT NOT NULL UNIQUE REFERENCES orders(id),
    PRIMARY KEY(code,buyer_id)
);
-- A gateway charge ID can belong to only one order.
CREATE TABLE IF NOT EXISTS payments (
    order_id TEXT PRIMARY KEY REFERENCES orders(id),
    charge_id TEXT NOT NULL UNIQUE,
    amount_cents INTEGER NOT NULL CHECK(amount_cents >= 0),
    currency TEXT NOT NULL CHECK(currency = 'USD'),
    decision TEXT NOT NULL CHECK(decision IN ('Approved','Declined')),
    created_at TEXT NOT NULL
);

