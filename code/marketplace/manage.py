"""Offline maintenance. Stop the stack first and keep backup passwords outside the project."""
import argparse
from getpass import getpass
from pathlib import Path
import secrets

from market.app import create_app
from market import backups
from market.crypto import decrypt, encrypt, password_hash
from market.db import connect, transaction
from market.local import load_secret
from market.nginx import runtime_lock
from market.secret_store import pii_keys, save_pii_keys, write_protected
from market.secret_store import lookup_keys, save_lookup_keys


def database(root):
    if (root / "secrets" / "marketplace_database.dpapi").exists():
        return load_secret(root, "marketplace_database").decode()
    return root / "data" / "marketplace.db"


def operator_database(root):
    location = database(root)
    if isinstance(location, str):
        from urllib.parse import quote, urlsplit, urlunsplit
        target = urlsplit(location)
        if target.hostname != "127.0.0.1":
            raise RuntimeError("Operator maintenance requires loopback PostgreSQL")
        password = getpass("PostgreSQL maintenance administrator password: ")
        return urlunsplit(target._replace(netloc=f"postgres:{quote(password, safe='')}@127.0.0.1:{target.port}"))
    return location


def rotate_pii(root, location=None):
    active, keys = pii_keys(root)
    version = max(keys) + 1
    keys[version] = secrets.token_bytes(32)
    # Persist old and new keys first. A crash before the DB commit remains recoverable.
    save_pii_keys(root, version, keys)
    app = create_app(location or database(root), pii_key=keys[0], lookup_key=load_secret(root, "lookup"),
                     pii_keyring=(version, keys), lookup_keyring=lookup_keys(root))
    db = connect(app.config["DATABASE"])
    try:
        with app.app_context(), transaction(db, write=True):
            for table, pk, fields in (("users", "id", {"email": "email", "full_name": "full_name", "phone": "phone"}),
                                      ("orders", "id", {"shipping_address": "shipping_address"}),
                                      ("mfa_credentials", "user_id", {"secret": "mfa"})):
                for row in db.execute(f"SELECT * FROM {table}").fetchall():
                    for column, purpose in fields.items():
                        value = decrypt(row[column], row[pk], purpose)
                        db.execute(f"UPDATE {table} SET {column}=? WHERE {pk}=?",
                                   (encrypt(value, row[pk], purpose), row[pk]))
            # Invalidate transient enrollment proofs and every active session during key maintenance.
            db.execute("DELETE FROM mfa_pending")
            db.execute("DELETE FROM sessions")
    finally:
        db.close()
    return version


def rotate_lookup(root, location=None):
    import hmac
    from market.payment import wire_json
    keys = lookup_keys(root)
    version = max(keys) + 1
    keys[version] = secrets.token_bytes(32)
    save_lookup_keys(root, keys)
    app = create_app(location or database(root), pii_key=load_secret(root, "pii"), lookup_key=keys[0],
                     pii_keyring=pii_keys(root), lookup_keyring=keys)
    db = connect(app.config["DATABASE"])
    try:
        with app.app_context(), transaction(db, write=True):
            old = app.config["LOOKUP_KEY"]
            for user in db.execute("SELECT id,email FROM users").fetchall():
                email = decrypt(user["email"], user["id"], "email")
                value = hmac.new(keys[version], email.encode(), "sha256").hexdigest()
                db.execute("UPDATE users SET email_key=? WHERE id=?", (value, user["id"]))
            for order in db.execute("SELECT o.*,p.decision FROM orders o JOIN payments p ON p.order_id=o.id").fetchall():
                quantities = {r["product_id"]: r["quantity"] for r in db.execute("SELECT product_id,quantity FROM order_items WHERE order_id=?", (order["id"],)).fetchall()}
                original = {"items": quantities, "coupon_code": order["coupon_code"],
                            "shipping_address": decrypt(order["shipping_address"], order["id"], "shipping_address"),
                            "card_label": "TEST-APPROVE" if order["decision"] == "Approved" else "TEST-DECLINE"}
                raw = b"checkout-v1\0" + wire_json(original)
                if not hmac.compare_digest(order["fingerprint"], hmac.new(old, raw, "sha256").hexdigest()):
                    raise RuntimeError("Order fingerprint migration needs review; no database changes were committed")
                db.execute("UPDATE orders SET fingerprint=? WHERE id=?", (hmac.new(keys[version], raw, "sha256").hexdigest(), order["id"]))
            db.execute("UPDATE key_state SET version=? WHERE name='lookup'", (version,))
            db.execute("DELETE FROM sessions")
    finally:
        db.close()
    return version


def reset_account(root, email, new_password, location=None, *, ticket_store=None):
    from market.accounts import normalize_email, password_value
    from market.crypto import email_key
    from market.mfa import issue_ticket
    from market.secret_store import unprotect
    import json
    app = create_app(location or database(root), pii_key=load_secret(root, "pii"), lookup_key=load_secret(root, "lookup"),
                     pii_keyring=pii_keys(root), lookup_keyring=lookup_keys(root))
    db = connect(app.config["DATABASE"])
    try:
        with app.app_context(), transaction(db, write=True):
            email = normalize_email(email)
            stored = password_hash(password_value(new_password, new=True))
            user = db.execute("SELECT id,base_role FROM users WHERE email_key=?", (email_key(email),)).fetchone()
            if user is None:
                raise ValueError("Account not found")
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (stored, user["id"]))
            revoke_user_db = db.execute("SELECT session_hash FROM mfa_pending WHERE user_id=?", (user["id"],)).fetchall()
            for challenge in revoke_user_db:
                db.execute("DELETE FROM sessions WHERE token_hash=?", (challenge["session_hash"],))
            db.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
            db.execute("DELETE FROM mfa_recovery WHERE user_id=?", (user["id"],))
            db.execute("DELETE FROM mfa_credentials WHERE user_id=?", (user["id"],))
            ticket = issue_ticket(db, user["id"]) if user["base_role"] in {"admin", "finance"} else None
        if ticket and ticket_store is not None:
            ticket_store(email, ticket)
        elif ticket:
            path = root / "operator-secrets" / "mfa-tickets.dpapi"
            path.parent.mkdir(exist_ok=True)
            tickets = json.loads(unprotect(path.read_bytes())) if path.exists() else {}
            tickets[email] = ticket
            write_protected(path, json.dumps(tickets).encode(), "operator MFA enrollment tickets")
        return bool(ticket)
    finally:
        db.close()


def protect_legacy(root):
    count = 0
    for name in ("pii", "lookup", "gateway_hmac"):
        raw = root / "secrets" / (name + ".key")
        if raw.exists():
            value = raw.read_bytes()
            write_protected(raw.with_suffix(".dpapi"), value, name)
            if load_secret(root, name) != value:
                raise RuntimeError("Key verification failed")
            raw.unlink()
            count += 1
    return count


def rescan(root, scanner):
    db = connect(database(root))
    checked = 0
    try:
        with transaction(db, write=True):
            for row in db.execute("SELECT product_id,data FROM product_photos").fetchall():
                # An outage aborts maintenance; detected objects are withdrawn instead of served.
                try:
                    scanner.scan(bytes(row["data"]))
                except Exception as error:
                    if getattr(error, "code", None) != "unsafe_image":
                        raise
                    db.execute("UPDATE products SET status='Draft' WHERE id=?", (row["product_id"],))
                    db.execute("DELETE FROM product_photos WHERE product_id=?", (row["product_id"],))
                checked += 1
    finally:
        db.close()
    return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, default=Path(__file__).resolve().parent / "runtime")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("protect-secrets")
    commands.add_parser("rotate-pii")
    commands.add_parser("rotate-lookup")
    commands.add_parser("rescan-photos")
    commands.add_parser("verify-logs")
    commands.add_parser("rotate-service-keys")
    commands.add_parser("rotate-tls")
    ticket = commands.add_parser("issue-mfa-ticket")
    ticket.add_argument("email")
    reset = commands.add_parser("reset-account")
    reset.add_argument("email")
    for command in ("backup", "verify-backup", "restore"):
        sub = commands.add_parser(command)
        sub.add_argument("file", type=Path)
        if command == "restore":
            sub.add_argument("destination", type=Path)
    args = parser.parse_args()
    with runtime_lock(args.runtime):
        if args.command in {"backup", "verify-backup", "restore"}:
            password = getpass("Separate backup passphrase (20+ characters): ")
            if args.command == "backup":
                if getpass("Repeat backup passphrase: ") != password:
                    raise SystemExit("Passphrases do not match.")
                print("Verified encrypted backup created.", len(backups.create(args.runtime, args.file, password)), "files")
            elif args.command == "verify-backup":
                print("Backup authentication and database integrity passed.", len(backups.inspect(args.file, password)), "files")
            else:
                print("Restored into a new runtime.", backups.restore(args.file, args.destination, password), "files")
        elif args.command == "protect-secrets":
            print("Legacy keys protected with DPAPI.", protect_legacy(args.runtime))
        elif args.command == "rotate-pii":
            print("PII encryption rotated. Old keys retained for recovery. New version", rotate_pii(args.runtime, operator_database(args.runtime)))
        elif args.command == "rotate-lookup":
            print("Lookup index and checkout fingerprints rotated. Sessions invalidated. New version", rotate_lookup(args.runtime, operator_database(args.runtime)))
        elif args.command == "reset-account":
            password = getpass("New account passphrase (14+ characters): ")
            if getpass("Repeat new account passphrase: ") != password:
                raise SystemExit("Passphrases do not match.")
            staff = reset_account(args.runtime, args.email, password, operator_database(args.runtime))
            print("Account credentials reset and sessions invalidated." + (" Staff must enroll a new authenticator using the renewed private operator ticket." if staff else ""))
        elif args.command == "rescan-photos":
            from market.upload_security import ClamAV
            print("Stored photo rescan completed.", rescan(args.runtime, ClamAV()))
        elif args.command == "issue-mfa-ticket":
            from market.accounts import normalize_email
            from market.crypto import email_key
            from market.mfa import issue_ticket
            app = create_app(database(args.runtime), pii_key=load_secret(args.runtime, "pii"),
                             lookup_key=load_secret(args.runtime, "lookup"), pii_keyring=pii_keys(args.runtime), lookup_keyring=lookup_keys(args.runtime))
            db = connect(operator_database(args.runtime))
            try:
                with app.app_context(), transaction(db, write=True):
                    user = db.execute("SELECT id,base_role FROM users WHERE email_key=?", (email_key(normalize_email(args.email)),)).fetchone()
                    if user is None or user["base_role"] not in {"admin", "finance"}:
                        raise SystemExit("Choose an existing staff account.")
                    value = issue_ticket(db, user["id"])
                print("Private one-time enrollment ticket. Give it to the account owner in person.")
                print(value)
            finally:
                db.close()
        elif args.command == "verify-logs":
            from market.audit_store import verify
            count, head = verify(args.runtime / "audit", (args.runtime / "audit" / "verification.pub").read_bytes())
            print("Signed audit history and checkpoint verified.", count, "events; checkpoint", head)
        elif args.command == "rotate-service-keys":
            from market.maintenance import rotate_service_keys
            print("Service keys rotated. Restart the complete stack together.", rotate_service_keys(args.runtime))
        elif args.command == "rotate-tls":
            from market.maintenance import rotate_tls
            print("TLS identities rotated. Restart the complete stack and review/retrust the NEW local root certificate.", rotate_tls(args.runtime))


if __name__ == "__main__":
    main()
