from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid

from market.accounts import insert_user
from market.app import create_app
from market.db import connect, transaction
from market.local import load_secret, prepare
from market.secret_store import pii_keys, lookup_keys
from market.secret_store import write_protected, unprotect
from market.crypto import decrypt
from market.mfa import issue_ticket
import json
import time

ACCOUNTS = [
    ("admin@market.example", "Default Admin", "Compass Admin 2026!", "admin", None, None),
    ("finance@market.example", "Demo Finance", "Ledger Finance 2026!", "finance", None, None),
    ("finance2@market.example", "Second Finance", "Ledger Audit 2026!", "finance", None, None),
    ("buyer@market.example", "Demo Buyer", "Basket Buyer 2026!", "buyer", None, None),
    ("buyer2@market.example", "Second Buyer", "Basket Second 2026!", "buyer", None, None),
    ("seller@market.example", "Demo Seller", "Workshop Seller 2026!", "buyer", "verified", "Cedar Workshop"),
    ("draft@market.example", "Demo Applicant", "Workshop Draft 2026!", "buyer", "unverified", "Harbor Goods"),
    ("maker@market.example", "Second Seller", "Olive Maker 2026!", "buyer", "verified", "Olive Press"),
]
PRODUCTS = [
    ("Linen market tote", "An everyday tote with a reinforced base and two inside pockets.", 2400, 12, "Published"),
    ("Stoneware cup", "Wheel-thrown cup with a warm, speckled finish. Holds 250 ml.", 1800, 8, "Published"),
    ("Walnut catchall", "A small solid-wood tray for keys and desk essentials.", 3200, 5, "Published"),
    ("Pocket notebook", "A stitched, unlined notebook for notes on the go.", 105, 15, "Published"),
    ("Canvas tool roll", "A draft listing for a compact tool organizer.", 2800, 4, "Draft"),
]
# A second verified store lets the one-seller-per-order rule be shown from the web UI.
SECOND_STORE = ("maker@market.example", [
    ("Olive oil soap", "Cold-process soap bar made with local olive oil.", 650, 20, "Published"),
])
DEMO_PHOTOS = dict(zip([product[0] for product in PRODUCTS[:4]],
                       ["tote", "cup", "tray", "notebook"]))
ROOT = Path(__file__).resolve().parent / "runtime"


def seed(root):
    prepare(root)
    path = root / "data" / "marketplace.db"
    app = create_app(path, pii_key=load_secret(root, "pii"), lookup_key=load_secret(root, "lookup"),
                     pii_keyring=pii_keys(root), lookup_keyring=lookup_keys(root))
    db = connect(path)
    try:
        with app.app_context(), transaction(db, write=True):
            if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                add_demo_photos(db)
                ensure_mfa_tickets(root, db)
                return False
            ids = {
                email: insert_user(db, email, name, "+96170000000", password, role, state, store, role == "admin")
                for email, name, password, role, state, store in ACCOUNTS
            }
            owner = ids["seller@market.example"]
            applicant = ids["draft@market.example"]
            db.executemany("INSERT INTO products(id,seller_id,name,description,price_cents,stock,status)"
                           " VALUES (?,?,?,?,?,?,?)",
                           [(uuid.uuid4().hex, owner, *product) for product in PRODUCTS]
                           + [(uuid.uuid4().hex, ids[SECOND_STORE[0]], *product) for product in SECOND_STORE[1]])
            db.execute("INSERT INTO products(id,seller_id,name,description,price_cents,stock,status)"
                       " VALUES (?,?,?,?,?,?,'Draft')",
                       (uuid.uuid4().hex, applicant, "Harbor pencil case", "Awaiting seller verification.", 800, 6))
            add_demo_photos(db)
            today = datetime.now(timezone.utc).date()
            yesterday, tomorrow = today - timedelta(days=1), today + timedelta(days=365)
            expired = today - timedelta(days=7)
            db.executemany("INSERT INTO coupons(code,kind,value,starts,ends,max_uses) VALUES (?,?,?,?,?,?)", [
                ("WELCOME10", "percentage", 1000, yesterday.isoformat(), tomorrow.isoformat(), 100),
                ("EXPIRED5", "fixed", 500, expired.isoformat(), yesterday.isoformat(), 50),
                ("SINGLEUSE", "fixed", 500, yesterday.isoformat(), tomorrow.isoformat(), 1),
                ("HALFUP", "percentage", 5000, yesterday.isoformat(), tomorrow.isoformat(), 100),
            ])
            ensure_mfa_tickets(root, db)
        return True
    finally:
        db.close()


def ensure_mfa_tickets(root, db):
    path = root / "operator-secrets" / "mfa-tickets.dpapi"
    path.parent.mkdir(exist_ok=True, mode=0o700)
    tickets = json.loads(unprotect(path.read_bytes())) if path.exists() else {}
    for user in db.execute("SELECT * FROM users WHERE base_role IN ('admin','finance')").fetchall():
        email = decrypt(user["email"], user["id"], "email")
        if db.execute("SELECT 1 FROM mfa_credentials WHERE user_id=?", (user["id"],)).fetchone():
            tickets.pop(email, None)
            continue
        current = db.execute("SELECT 1 FROM mfa_enrollment_tickets WHERE user_id=? AND expires>?",
                             (user["id"], int(time.time()))).fetchone()
        if email not in tickets or not current:
            tickets[email] = issue_ticket(db, user["id"])
    write_protected(path, json.dumps(tickets).encode(), "operator MFA enrollment tickets")


def add_demo_photos(db):
    # Populate only known seeded listings, preserving photos already supplied by sellers.
    if db.execute("SELECT 1 FROM seed_metadata WHERE name='demo_photos'").fetchone():
        return
    for row in db.execute("SELECT p.id,p.name FROM products p JOIN users u ON p.seller_id=u.id "
                          "WHERE u.store_name='Cedar Workshop' AND p.name IN (?,?,?,?)",
                          tuple(DEMO_PHOTOS)).fetchall():
        photo = Path(__file__).resolve().parent / "demo-photos" / (DEMO_PHOTOS[row["name"]] + ".jpg")
        if photo.is_file():
            db.execute("INSERT OR IGNORE INTO product_photos(product_id,data) VALUES (?,?)",
                       (row["id"], photo.read_bytes()))
    db.execute("INSERT INTO seed_metadata VALUES ('demo_photos')")


if __name__ == "__main__":
    print("Demo seed created." if seed(ROOT) else "Existing accounts and demo data preserved.")

