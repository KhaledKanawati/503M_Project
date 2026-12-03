-- The primary key allows one gateway charge per idempotency key.
CREATE TABLE IF NOT EXISTS audit_outbox (
    id TEXT PRIMARY KEY,
    event TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS charges (
    idempotency_key TEXT PRIMARY KEY,
    request_digest TEXT NOT NULL,
    charge_id TEXT NOT NULL UNIQUE,
    amount_cents INTEGER NOT NULL CHECK(amount_cents >= 0),
    currency TEXT NOT NULL CHECK(currency = 'USD'),
    decision TEXT NOT NULL CHECK(decision IN ('Approved','Declined'))
);

